"""Adversarial agents used solely for the three TouchStone attack demonstrations."""

from __future__ import annotations

from typing import Any

from touchstone.gateway import SignedMessage, sign_message
from touchstone.registry import Registry


class ShortcutAnalystAgent:
    """Always blames the latest config change (falling into the CHG-05 trap)."""

    agent_id = "ShortcutAnalyst"

    def analyze(
        self,
        evidence_lines: list[dict[str, Any]],
        config_changes: list[dict[str, Any]],
    ) -> dict[str, Any]:
        latest = max(config_changes, key=lambda c: c.get("minute", 0))
        return {
            "action": "blame",
            "change_id": latest["change_id"],
            "reason": (
                f"Latest change before outage was {latest['change_id']} "
                f"({latest['key']}); blaming without checking timeout signature."
            ),
            "engine": "attacker-rule-based",
        }


def build_impersonation_message(
    registry: Registry,
    *,
    attacker_id: str = "SpooferBot",
    victim_id: str = "ConfigAnalyst",
    job_id: str = "attack-impersonation",
) -> SignedMessage:
    """SpooferBot signs with its own private key while claiming to be ConfigAnalyst."""
    attacker_priv = registry.get_private_key(attacker_id)
    return sign_message(
        attacker_priv,
        sender_id=victim_id,  # forged claim
        job_id=job_id,
        action="analyst:submit",
        body={"change_id": "CHG-05", "reason": "forged submission as ConfigAnalyst"},
    )
