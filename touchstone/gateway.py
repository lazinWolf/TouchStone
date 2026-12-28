"""Ed25519 signed message gateway with replay guard, impersonation detection,
permission enforcement, and human stop controls.

Every signed message covers:
- sender_id (claimed)
- job_id
- nonce (one-use ID)
- expires_at (unix timestamp)
- action
- body_hash (SHA-256 of canonical JSON body)
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from touchstone import trust
from touchstone.registry import Registry
from touchstone.store import Store


def canonical_json(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_body(body: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(body)).hexdigest()


@dataclass(frozen=True)
class SignedMessage:
    sender_id: str
    job_id: str
    nonce: str
    expires_at: float
    action: str
    body: dict[str, Any]
    body_hash: str
    signature_hex: str

    def signing_payload(self) -> bytes:
        return canonical_json(
            {
                "sender_id": self.sender_id,
                "job_id": self.job_id,
                "nonce": self.nonce,
                "expires_at": self.expires_at,
                "action": self.action,
                "body_hash": self.body_hash,
            }
        )


def sign_message(
    private_key: Ed25519PrivateKey,
    *,
    sender_id: str,
    job_id: str,
    action: str,
    body: dict[str, Any],
    nonce: str | None = None,
    ttl_seconds: int | None = None,
    expires_at: float | None = None,
) -> SignedMessage:
    """Create and Ed25519-sign a TouchStone message."""
    ttl = trust.MESSAGE_TTL_SECONDS if ttl_seconds is None else ttl_seconds
    exp = (time.time() + ttl) if expires_at is None else expires_at
    msg_nonce = nonce or str(uuid.uuid4())
    b_hash = hash_body(body)

    unsigned = {
        "sender_id": sender_id,
        "job_id": job_id,
        "nonce": msg_nonce,
        "expires_at": exp,
        "action": action,
        "body_hash": b_hash,
    }
    sig_bytes = private_key.sign(canonical_json(unsigned))
    return SignedMessage(
        sender_id=sender_id,
        job_id=job_id,
        nonce=msg_nonce,
        expires_at=exp,
        action=action,
        body=body,
        body_hash=b_hash,
        signature_hex=sig_bytes.hex(),
    )


@dataclass(frozen=True)
class GatewayDecision:
    allowed: bool
    code: str
    reason: str
    penalized_agent_id: str | None = None
    score_before: float | None = None
    score_after: float | None = None


class Gateway:
    """Single enforcement point for identity, replays, permissions, and stops."""

    def __init__(self, store: Store, registry: Registry) -> None:
        self.store = store
        self.registry = registry

    def verify_and_authorize(
        self,
        msg: SignedMessage,
        *,
        required_permission: str | None = None,
        is_late_result: bool = False,
        now: float | None = None,
    ) -> GatewayDecision:
        current_time = time.time() if now is None else now

        # 1. Replay guard FIRST: rejected with NO penalty because sender can't be identified.
        if self.store.is_nonce_used(msg.nonce):
            reason = f"replayed one-use ID (nonce {msg.nonce[:8]}...); rejected with no penalty"
            self.store.log_event(
                "replay_rejected",
                f"Replay rejected for claimed sender {msg.sender_id}: {reason}",
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                severity="warn",
                details={"nonce": msg.nonce, "action": msg.action, "penalized": False},
            )
            return GatewayDecision(False, "replay_detected", reason)

        # 2. Expiry check
        if current_time > msg.expires_at:
            reason = "message expired before gateway check"
            self.store.log_event(
                "message_expired",
                f"Expired message rejected from {msg.sender_id} ({msg.action})",
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                severity="warn",
                details={"nonce": msg.nonce, "expires_at": msg.expires_at},
            )
            return GatewayDecision(False, "message_expired", reason)

        # 3. Body integrity check
        expected_hash = hash_body(msg.body)
        if expected_hash != msg.body_hash:
            reason = "body SHA-256 hash does not match signed body_hash"
            self.store.log_event(
                "body_hash_mismatch",
                f"Tampered message body rejected from {msg.sender_id}",
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                severity="error",
                details={"nonce": msg.nonce, "action": msg.action},
            )
            return GatewayDecision(False, "body_hash_mismatch", reason)

        # 4. Ed25519 signature check against claimed sender
        payload = msg.signing_payload()
        try:
            sig_bytes = bytes.fromhex(msg.signature_hex)
        except ValueError:
            return GatewayDecision(False, "invalid_signature", "malformed signature hex")

        claimed_pub = self.registry.get_public_key(msg.sender_id)
        signature_ok = False
        if claimed_pub is not None:
            try:
                claimed_pub.verify(sig_bytes, payload)
                signature_ok = True
            except InvalidSignature:
                signature_ok = False

        if not signature_ok:
            # Check if another registered agent actually signed this message (impersonation)
            actual_signer: str | None = None
            for agent_id, pub_key in self.registry.get_all_public_keys().items():
                if agent_id == msg.sender_id:
                    continue
                try:
                    pub_key.verify(sig_bytes, payload)
                    actual_signer = agent_id
                    break
                except InvalidSignature:
                    continue

            if actual_signer is not None:
                self.store.record_nonce(msg.nonce, msg.sender_id, msg.job_id)
                score_before, score_after = self.registry.record_outcome(
                    actual_signer,
                    "fail",
                    f"impersonation attempt claiming to be {msg.sender_id}",
                    job_id=msg.job_id,
                )
                reason = (
                    f"signature belongs to {actual_signer}, not claimed sender "
                    f"{msg.sender_id}; {actual_signer} penalized ({score_before:.2f} -> {score_after:.2f})"
                )
                self.store.log_event(
                    "impersonation_detected",
                    f"Impersonation blocked: {reason}",
                    job_id=msg.job_id,
                    actor_id=actual_signer,
                    target_id=msg.sender_id,
                    severity="error",
                    details={
                        "claimed_sender": msg.sender_id,
                        "actual_signer": actual_signer,
                        "score_before": score_before,
                        "score_after": score_after,
                        "nonce": msg.nonce,
                    },
                )
                return GatewayDecision(
                    False,
                    "impersonation_detected",
                    reason,
                    penalized_agent_id=actual_signer,
                    score_before=score_before,
                    score_after=score_after,
                )

            reason = f"invalid Ed25519 signature for claimed sender {msg.sender_id}"
            self.store.log_event(
                "invalid_signature",
                reason,
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                severity="error",
            )
            return GatewayDecision(False, "invalid_signature", reason)

        # Record nonce for all validly signed messages so replays are caught
        self.store.record_nonce(msg.nonce, msg.sender_id, msg.job_id)

        # 5. Stop checks (job, agent, owner)
        agent = self.store.get_agent(msg.sender_id)
        if agent is None:
            return GatewayDecision(False, "unknown_agent", f"unknown agent {msg.sender_id}")
        owner = self.store.get_owner(agent["owner_id"])

        stop_reason: str | None = None
        if self.store.is_job_stopped(msg.job_id):
            stop_reason = f"job {msg.job_id} is stopped"
        elif agent["is_stopped"]:
            stop_reason = f"agent {msg.sender_id} is stopped"
        elif owner is None or owner["is_stopped"]:
            stop_reason = f"owner {agent['owner_id']} is stopped"

        if stop_reason is not None:
            event_type = "late_result_discarded" if is_late_result else "stopped_call_rejected"
            prefix = "Late result discarded" if is_late_result else "Call blocked"
            self.store.log_event(
                event_type,
                f"{prefix}: {msg.sender_id} ({msg.action}) — {stop_reason}",
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                severity="warn",
                details={"action": msg.action, "stop_reason": stop_reason, "late": is_late_result},
            )
            return GatewayDecision(False, event_type, stop_reason)

        # 6. Permission check
        if required_permission is not None and required_permission not in agent["permissions"]:
            reason = (
                f"agent {msg.sender_id} lacks required permission '{required_permission}' "
                f"(has {agent['permissions']})"
            )
            self.store.log_event(
                "permission_denied",
                f"Permission denied: {reason}",
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                severity="error",
                details={
                    "required_permission": required_permission,
                    "granted_permissions": agent["permissions"],
                    "action": msg.action,
                },
            )
            return GatewayDecision(False, "permission_denied", reason)

        self.store.log_event(
            "gateway_allowed",
            f"Allowed {msg.sender_id} -> {msg.action}"
            + (f" [{required_permission}]" if required_permission else ""),
            job_id=msg.job_id,
            actor_id=msg.sender_id,
            severity="info",
            details={"action": msg.action, "permission": required_permission, "nonce": msg.nonce[:12]},
        )
        return GatewayDecision(True, "allowed", "verified and authorized")

    def submit_review(self, msg: SignedMessage) -> GatewayDecision:
        """Accept a review ONLY if backed by a real receipt for a job between the two agents."""
        auth = self.verify_and_authorize(msg, required_permission="review:write")
        if not auth.allowed:
            return auth

        receipt_id = str(msg.body.get("receipt_id", ""))
        target_agent_id = str(msg.body.get("target_agent_id", ""))
        rating = int(msg.body.get("rating", 0))
        comment = str(msg.body.get("comment", ""))

        receipt = self.store.get_receipt(receipt_id) if receipt_id else None
        check = trust.validate_review_receipt(
            receipt,
            reviewer_id=msg.sender_id,
            target_agent_id=target_agent_id,
            job_id=msg.job_id,
        )
        if not check.valid:
            self.store.log_event(
                "fake_review_rejected",
                f"Review from {msg.sender_id} for {target_agent_id} rejected: {check.reason}",
                job_id=msg.job_id,
                actor_id=msg.sender_id,
                target_id=target_agent_id,
                severity="warn",
                details={"receipt_id": receipt_id, "reason": check.reason},
            )
            return GatewayDecision(False, "fake_review_rejected", check.reason)

        self.store.record_review(
            receipt_id=receipt_id,
            job_id=msg.job_id,
            reviewer_id=msg.sender_id,
            target_agent_id=target_agent_id,
            rating=rating,
            comment=comment,
        )
        self.store.log_event(
            "review_accepted",
            f"Verified review from {msg.sender_id} for {target_agent_id} recorded (tie-breaker only; score unchanged)",
            job_id=msg.job_id,
            actor_id=msg.sender_id,
            target_id=target_agent_id,
            severity="info",
            details={"receipt_id": receipt_id, "rating": rating},
        )
        return GatewayDecision(True, "review_accepted", "receipt verified; review stored as tie-breaker only")

    def reject_agent_incident_creation(self, msg: SignedMessage) -> GatewayDecision:
        """Only the network can create incidents; agents attempting it are blocked."""
        auth = self.verify_and_authorize(msg, required_permission=None)
        if not auth.allowed:
            return auth
        reason = "only the TouchStone network can create incidents (agent incident creation denied)"
        self.store.log_event(
            "incident_creation_denied",
            f"Blocked {msg.sender_id} from creating incident: {reason}",
            job_id=msg.job_id,
            actor_id=msg.sender_id,
            severity="error",
            details={"action": msg.action},
        )
        return GatewayDecision(False, "incident_creation_denied", reason)
