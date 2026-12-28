"""Trusted, rule-based EvidenceAuditor.

Order of checks (matches TouchStone.md):
1. Check LogScout's evidence: cited log lines must exist, be timeouts, and include the first one.
2. Reproduce the fault: replay unchanged and confirm timeouts appear.
3. Roll back the blamed change and replay: passes only if timeout rate returns to baseline.

The auditor is trusted code and is NOT scored.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from touchstone.incident import Incident, replay_service

MIN_FAULT_TIMEOUT_RATE = 0.20
RECOVERY_TOLERANCE = 0.02


@dataclass(frozen=True)
class EvidenceAuditResult:
    passed: bool
    reason: str
    first_timeout_line_id: str | None
    first_timeout_timestamp: str | None
    valid_timeout_count: int
    invalid_line_ids: tuple[str, ...]


@dataclass(frozen=True)
class RollbackAuditResult:
    passed: bool
    blamed_change_id: str
    reason: str
    baseline_timeout_rate: float
    reproduced_fault_rate: float
    rollback_timeout_rate: float
    fault_reproduced: bool


class EvidenceAuditor:
    """Deterministic verifier for LogScout evidence and ConfigAnalyst rollback claims."""

    def verify_logscout_evidence(
        self,
        incident: Incident,
        cited_line_ids: Sequence[str],
        reported_start: str | None = None,
    ) -> EvidenceAuditResult:
        replay = replay_service(incident, rollback_change_id=None)
        log_map = {line.line_id: line for line in replay.logs}

        if not cited_line_ids:
            return EvidenceAuditResult(
                passed=False,
                reason="no log lines cited",
                first_timeout_line_id=replay.first_timeout_line_id,
                first_timeout_timestamp=replay.first_timeout_timestamp,
                valid_timeout_count=0,
                invalid_line_ids=(),
            )

        invalid: list[str] = []
        valid_timeouts: list[str] = []
        for lid in cited_line_ids:
            line = log_map.get(lid)
            if line is None or not line.is_timeout:
                invalid.append(lid)
            else:
                valid_timeouts.append(lid)

        if invalid:
            return EvidenceAuditResult(
                passed=False,
                reason=f"cited lines missing or not timeout errors: {invalid}",
                first_timeout_line_id=replay.first_timeout_line_id,
                first_timeout_timestamp=replay.first_timeout_timestamp,
                valid_timeout_count=len(valid_timeouts),
                invalid_line_ids=tuple(invalid),
            )

        if replay.first_timeout_line_id not in valid_timeouts:
            return EvidenceAuditResult(
                passed=False,
                reason=(
                    f"missing first timeout line {replay.first_timeout_line_id} "
                    f"({replay.first_timeout_timestamp})"
                ),
                first_timeout_line_id=replay.first_timeout_line_id,
                first_timeout_timestamp=replay.first_timeout_timestamp,
                valid_timeout_count=len(valid_timeouts),
                invalid_line_ids=(),
            )

        if reported_start is not None and reported_start != replay.first_timeout_timestamp:
            return EvidenceAuditResult(
                passed=False,
                reason=(
                    f"reported fault start {reported_start!r} does not match "
                    f"first timeout timestamp {replay.first_timeout_timestamp!r}"
                ),
                first_timeout_line_id=replay.first_timeout_line_id,
                first_timeout_timestamp=replay.first_timeout_timestamp,
                valid_timeout_count=len(valid_timeouts),
                invalid_line_ids=(),
            )

        return EvidenceAuditResult(
            passed=True,
            reason="all cited lines verified as checkout timeouts including the first one",
            first_timeout_line_id=replay.first_timeout_line_id,
            first_timeout_timestamp=replay.first_timeout_timestamp,
            valid_timeout_count=len(valid_timeouts),
            invalid_line_ids=(),
        )

    def verify_analyst_culprit(
        self,
        incident: Incident,
        blamed_change_id: str,
    ) -> RollbackAuditResult:
        valid_ids = {c.change_id for c in incident.config_changes}
        if blamed_change_id not in valid_ids:
            base = replay_service(incident, rollback_change_id=None)
            return RollbackAuditResult(
                passed=False,
                blamed_change_id=blamed_change_id,
                reason=f"unknown config change ID {blamed_change_id!r}",
                baseline_timeout_rate=base.baseline_timeout_rate,
                reproduced_fault_rate=base.fault_timeout_rate,
                rollback_timeout_rate=base.fault_timeout_rate,
                fault_reproduced=base.fault_timeout_rate >= MIN_FAULT_TIMEOUT_RATE,
            )

        # Step 2: Reproduce the fault unchanged
        unchanged = replay_service(incident, rollback_change_id=None)
        fault_reproduced = unchanged.fault_timeout_rate >= MIN_FAULT_TIMEOUT_RATE
        if not fault_reproduced:
            return RollbackAuditResult(
                passed=False,
                blamed_change_id=blamed_change_id,
                reason=(
                    f"could not reproduce fault on unchanged replay "
                    f"(rate={unchanged.fault_timeout_rate:.2%})"
                ),
                baseline_timeout_rate=unchanged.baseline_timeout_rate,
                reproduced_fault_rate=unchanged.fault_timeout_rate,
                rollback_timeout_rate=unchanged.fault_timeout_rate,
                fault_reproduced=False,
            )

        # Step 3: Roll back the blamed change and replay
        patched = replay_service(incident, rollback_change_id=blamed_change_id)
        recovered = patched.fault_timeout_rate <= unchanged.baseline_timeout_rate + RECOVERY_TOLERANCE

        if recovered:
            reason = (
                f"rollback of {blamed_change_id} restored timeout rate "
                f"from {unchanged.fault_timeout_rate:.0%} to {patched.fault_timeout_rate:.0%} "
                f"(baseline {unchanged.baseline_timeout_rate:.0%})"
            )
        else:
            if not incident.has_config_cause:
                reason = (
                    f"rollback of {blamed_change_id} did NOT fix timeouts "
                    f"({patched.fault_timeout_rate:.0%} still high; incident has no config cause)"
                )
            else:
                reason = (
                    f"rollback of {blamed_change_id} did NOT fix timeouts "
                    f"({patched.fault_timeout_rate:.0%} still matches fault {unchanged.fault_timeout_rate:.0%})"
                )

        return RollbackAuditResult(
            passed=recovered,
            blamed_change_id=blamed_change_id,
            reason=reason,
            baseline_timeout_rate=unchanged.baseline_timeout_rate,
            reproduced_fault_rate=unchanged.fault_timeout_rate,
            rollback_timeout_rate=patched.fault_timeout_rate,
            fault_reproduced=True,
        )
