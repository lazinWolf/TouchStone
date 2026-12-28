"""Owner and agent registry with Ed25519 keys, permissions, and live scoring."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from touchstone import trust
from touchstone.store import Store


@dataclass(frozen=True)
class AgentProfile:
    agent_id: str
    owner_id: str
    owner_stopped: bool
    owner_approved: bool
    owner_has_failed_agent: bool
    public_key_hex: str
    skills: tuple[str, ...]
    permissions: tuple[str, ...]
    score: float
    score_raw: float
    passes: int
    failures: int
    declines: int
    verified_reviews: int
    status: str
    is_stopped: bool
    is_scored: bool
    role: str
    registered_seq: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "owner_id": self.owner_id,
            "owner_stopped": self.owner_stopped,
            "owner_approved": self.owner_approved,
            "owner_has_failed_agent": self.owner_has_failed_agent,
            "public_key_hex": self.public_key_hex,
            "public_key_fingerprint": self.public_key_hex[:12],
            "skills": list(self.skills),
            "permissions": list(self.permissions),
            "score": self.score,
            "score_raw": self.score_raw,
            "passes": self.passes,
            "failures": self.failures,
            "declines": self.declines,
            "verified_reviews": self.verified_reviews,
            "status": self.status,
            "is_stopped": self.is_stopped,
            "is_scored": self.is_scored,
            "role": self.role,
            "registered_seq": self.registered_seq,
        }


class Registry:
    """Manages approved owners, registered agents, Ed25519 keypairs, and outcomes."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self._private_keys: dict[str, Ed25519PrivateKey] = {}

    def register_owner(
        self,
        owner_id: str,
        display_name: str,
        *,
        approved: bool = True,
    ) -> None:
        self.store.upsert_owner(owner_id, display_name, approved=approved)

    def register_agent(
        self,
        agent_id: str,
        owner_id: str,
        *,
        skills: list[str] | None = None,
        permissions: list[str] | None = None,
        is_scored: bool = True,
        role: str = "worker",
        private_key: Ed25519PrivateKey | None = None,
    ) -> Ed25519PrivateKey:
        owner = self.store.get_owner(owner_id)
        if owner is None:
            raise ValueError(f"Unknown owner {owner_id!r}; register owner first")
        if not owner["approved"]:
            raise ValueError(f"Owner {owner_id!r} is not approved")

        existing = self.store.get_agent(agent_id)
        if existing is not None:
            if private_key is not None:
                self._private_keys[agent_id] = private_key
            if agent_id in self._private_keys:
                return self._private_keys[agent_id]
            raise ValueError(
                f"Agent {agent_id!r} already exists in DB without an in-memory private key"
            )

        priv = private_key or Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=Encoding.Raw, format=PublicFormat.Raw
        )
        pub_hex = pub_bytes.hex()

        resolved_skills = (
            list(skills)
            if skills is not None
            else list(trust.DEFAULT_SKILLS.get(agent_id, []))
        )
        resolved_perms = (
            list(permissions)
            if permissions is not None
            else list(trust.DEFAULT_PERMISSIONS.get(agent_id, []))
        )

        self.store.insert_agent(
            agent_id=agent_id,
            owner_id=owner_id,
            public_key_hex=pub_hex,
            skills=resolved_skills,
            permissions=resolved_perms,
            is_scored=is_scored,
            role=role,
        )
        self._private_keys[agent_id] = priv
        self.store.log_event(
            "agent_registered",
            f"Registered {agent_id} under owner {owner_id} (key {pub_hex[:10]}...)",
            actor_id=owner_id,
            target_id=agent_id,
            severity="info",
            details={"skills": resolved_skills, "permissions": resolved_perms},
        )
        return priv

    def get_private_key(self, agent_id: str) -> Ed25519PrivateKey:
        if agent_id not in self._private_keys:
            raise KeyError(f"No private key held for agent {agent_id!r}")
        return self._private_keys[agent_id]

    def get_public_key(self, agent_id: str) -> Ed25519PublicKey | None:
        row = self.store.get_agent(agent_id)
        if row is None:
            return None
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(row["public_key_hex"]))

    def get_all_public_keys(self) -> dict[str, Ed25519PublicKey]:
        keys: dict[str, Ed25519PublicKey] = {}
        for row in self.store.list_agents():
            keys[row["agent_id"]] = Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(row["public_key_hex"])
            )
        return keys

    def get_profile(self, agent_id: str) -> AgentProfile | None:
        row = self.store.get_agent(agent_id)
        if row is None:
            return None
        owner = self.store.get_owner(row["owner_id"])
        owner_stopped = bool(owner["is_stopped"]) if owner else True
        owner_approved = bool(owner["approved"]) if owner else False
        owner_failed = self.store.owner_has_failed_agent(row["owner_id"])

        outcomes_rows = self.store.get_agent_outcomes(agent_id)
        outcome_list = [o["outcome"] for o in outcomes_rows]
        passes, failures, declines = trust.compute_counts(outcome_list)
        score_raw = trust.compute_score(outcome_list)
        score = trust.round_score(score_raw)
        verified_reviews = self.store.count_verified_reviews(agent_id)

        if not row["is_scored"]:
            status = "stopped" if (row["is_stopped"] or owner_stopped) else "auditor"
        else:
            status = trust.compute_status(
                passes,
                failures,
                score_raw,
                is_stopped=row["is_stopped"],
                owner_stopped=owner_stopped,
                owner_has_failed_agent=owner_failed,
            )

        return AgentProfile(
            agent_id=row["agent_id"],
            owner_id=row["owner_id"],
            owner_stopped=owner_stopped,
            owner_approved=owner_approved,
            owner_has_failed_agent=owner_failed,
            public_key_hex=row["public_key_hex"],
            skills=tuple(row["skills"]),
            permissions=tuple(row["permissions"]),
            score=score,
            score_raw=score_raw,
            passes=passes,
            failures=failures,
            declines=declines,
            verified_reviews=verified_reviews,
            status=status,
            is_stopped=row["is_stopped"],
            is_scored=row["is_scored"],
            role=row["role"],
            registered_seq=row["registered_seq"],
        )

    def list_profiles(self) -> list[AgentProfile]:
        profiles: list[AgentProfile] = []
        for row in self.store.list_agents():
            p = self.get_profile(row["agent_id"])
            if p is not None:
                profiles.append(p)
        return profiles

    def record_outcome(
        self,
        agent_id: str,
        outcome: str,
        reason: str,
        *,
        job_id: str | None = None,
    ) -> tuple[float, float]:
        """Record 'pass', 'fail', or 'decline' and return (score_before, score_after)."""
        row = self.store.get_agent(agent_id)
        if row is None:
            raise ValueError(f"Unknown agent {agent_id!r}")
        if not row["is_scored"]:
            return (1.0, 1.0)

        before_outcomes = [o["outcome"] for o in self.store.get_agent_outcomes(agent_id)]
        score_before = trust.round_score(trust.compute_score(before_outcomes))
        after_outcomes = before_outcomes + [outcome]
        score_after = trust.round_score(trust.compute_score(after_outcomes))

        self.store.record_outcome(
            agent_id=agent_id,
            job_id=job_id,
            outcome=outcome,
            reason=reason,
            score_before=score_before,
            score_after=score_after,
        )

        sev = "ok" if outcome == "pass" else ("warn" if outcome == "decline" else "error")
        self.store.log_event(
            f"outcome_{outcome}",
            f"{agent_id} {outcome.upper()} ({score_before:.2f} -> {score_after:.2f}): {reason}",
            job_id=job_id,
            actor_id="EvidenceAuditor",
            target_id=agent_id,
            severity=sev,
            details={
                "outcome": outcome,
                "score_before": score_before,
                "score_after": score_after,
                "reason": reason,
            },
        )
        return score_before, score_after

    def stop_agent(self, agent_id: str, stopped: bool = True) -> bool:
        ok = self.store.set_agent_stopped(agent_id, stopped)
        if ok:
            action = "stopped" if stopped else "resumed"
            self.store.log_event(
                f"agent_{action}",
                f"Human operator {action} agent {agent_id}",
                actor_id="human",
                target_id=agent_id,
                severity="warn" if stopped else "info",
            )
        return ok

    def stop_owner(self, owner_id: str, stopped: bool = True) -> bool:
        ok = self.store.set_owner_stopped(owner_id, stopped)
        if ok:
            action = "stopped" if stopped else "resumed"
            self.store.log_event(
                f"owner_{action}",
                f"Human operator {action} owner {owner_id} (affects all their agents)",
                actor_id="human",
                target_id=owner_id,
                severity="warn" if stopped else "info",
            )
        return ok

    def stop_job(self, job_id: str, stopped: bool = True, reason: str | None = None) -> bool:
        ok = self.store.set_job_stopped(job_id, stopped, reason=reason)
        if ok:
            action = "stopped" if stopped else "resumed"
            self.store.log_event(
                f"job_{action}",
                f"Human operator {action} job {job_id}" + (f": {reason}" if reason else ""),
                job_id=job_id,
                actor_id="human",
                target_id=job_id,
                severity="warn" if stopped else "info",
            )
        return ok


def seed_default_roster(registry: Registry) -> None:
    """Register approved owners and the three core TouchStone agents."""
    registry.register_owner("owner_ops", "Ops Team (Core)", approved=True)
    registry.register_owner("owner_analyst", "Reliability Lab", approved=True)
    registry.register_owner("owner_network", "TouchStone Network", approved=True)

    registry.register_agent(
        "LogScout",
        "owner_ops",
        role="scout",
        is_scored=True,
    )
    registry.register_agent(
        "ConfigAnalyst",
        "owner_analyst",
        role="analyst",
        is_scored=True,
    )
    registry.register_agent(
        "EvidenceAuditor",
        "owner_network",
        role="auditor",
        is_scored=False,
    )
