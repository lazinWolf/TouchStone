"""Job orchestrator wiring discovery, gateway, agents, auditor, and stop controls."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from touchstone.agents import llm
from touchstone.agents.analyst import ConfigAnalystAgent
from touchstone.agents.attackers import ShortcutAnalystAgent
from touchstone.agents.logscout import LogScoutAgent
from touchstone.auditor import EvidenceAuditor
from touchstone.discovery import Discovery
from touchstone.gateway import Gateway, sign_message
from touchstone.incident import Incident, generate_incident
from touchstone.registry import Registry
from touchstone.store import Store


@dataclass
class JobRunResult:
    job_id: str
    seed: int
    status: str  # 'passed' | 'declined' | 'stopped' | 'escalated' | 'failed'
    summary: str
    has_config_cause: bool
    true_culprit: str | None
    logscout_passed: bool | None = None
    final_analyst_id: str | None = None
    blamed_change_id: str | None = None
    attempts: list[dict[str, Any]] = field(default_factory=list)
    score_deltas: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "seed": self.seed,
            "status": self.status,
            "summary": self.summary,
            "has_config_cause": self.has_config_cause,
            "true_culprit": self.true_culprit,
            "logscout_passed": self.logscout_passed,
            "final_analyst_id": self.final_analyst_id,
            "blamed_change_id": self.blamed_change_id,
            "attempts": self.attempts,
            "score_deltas": self.score_deltas,
        }


class Orchestrator:
    """Runs TouchStone incident jobs end-to-end with enforced gateway checks."""

    def __init__(self, store: Store, registry: Registry) -> None:
        self.store = store
        self.registry = registry
        self.gateway = Gateway(store, registry)
        self.discovery = Discovery(store, registry)
        self.auditor = EvidenceAuditor()
        self.logscout = LogScoutAgent()

    def _build_analyst_impl(self, agent_id: str) -> ConfigAnalystAgent | ShortcutAnalystAgent:
        if agent_id == "ShortcutAnalyst":
            return ShortcutAnalystAgent()
        return ConfigAnalystAgent(agent_id=agent_id)

    def _check_stopped(self, job_id: str, agent_id: str | None = None) -> str | None:
        if self.store.is_job_stopped(job_id):
            return f"job {job_id} was stopped"
        if agent_id is not None:
            agent = self.store.get_agent(agent_id)
            if agent is None:
                return f"agent {agent_id} not found"
            if agent["is_stopped"]:
                return f"agent {agent_id} was stopped"
            owner = self.store.get_owner(agent["owner_id"])
            if owner is None or owner["is_stopped"]:
                return f"owner {agent['owner_id']} was stopped"
        return None

    def run_incident_job(
        self,
        *,
        seed: int = 42,
        force_no_cause: bool | None = None,
        job_id: str | None = None,
        use_llm: bool | None = None,
        step_delay_s: float = 0.0,
        incident_override: Incident | None = None,
        precreated_job: bool = False,
        bad_logscout_evidence: list[str] | None = None,
        simulate_silence_for: set[str] | None = None,
        max_analyst_attempts: int = 5,
    ) -> JobRunResult:
        jid = job_id or f"job-{seed}-{uuid.uuid4().hex[:6]}"
        effective_llm = llm.llm_available() if use_llm is None else use_llm
        incident = (
            incident_override
            if incident_override is not None
            else generate_incident(seed, force_no_cause=force_no_cause)
        )
        silence_set = simulate_silence_for or set()

        if not precreated_job:
            self.store.create_job(
                job_id=jid,
                seed=incident.seed,
                has_config_cause=incident.has_config_cause,
                incident_summary=incident.public_summary(),
                status="running",
            )
        self.store.log_event(
            "job_created",
            (
                f"Network created incident {jid} (seed={incident.seed}, "
                f"fault_start={incident.fault_start_timestamp}, 5 config changes)"
            ),
            job_id=jid,
            actor_id="TouchStoneNetwork",
            severity="info",
            details=incident.public_summary(),
        )

        score_deltas: list[dict[str, Any]] = []
        attempts: list[dict[str, Any]] = []

        # ------------------------------------------------------------------
        # Step 1: Discover and run LogScout
        # ------------------------------------------------------------------
        if step_delay_s > 0:
            time.sleep(step_delay_s)
        if stop := self._check_stopped(jid):
            self.store.update_job_status(jid, "stopped", f"Stopped before LogScout: {stop}")
            return JobRunResult(
                jid, incident.seed, "stopped", stop, incident.has_config_cause, incident.true_culprit
            )

        scout_pick = self.discovery.select_agent(
            job_id=jid,
            step="log_triage",
            required_skill="log_triage",
            required_permissions=["logs:read"],
        )
        if scout_pick.selected is None:
            summary = "No eligible LogScout available; escalated to human."
            self.store.update_job_status(jid, "escalated", summary)
            return JobRunResult(
                jid, incident.seed, "escalated", summary, incident.has_config_cause, incident.true_culprit
            )

        scout_id = scout_pick.selected.agent_id
        scout_priv = self.registry.get_private_key(scout_id)

        # LogScout reads logs via gateway
        read_logs_msg = sign_message(
            scout_priv,
            sender_id=scout_id,
            job_id=jid,
            action="logs:read",
            body={"service": "checkout-api"},
        )
        auth_logs = self.gateway.verify_and_authorize(read_logs_msg, required_permission="logs:read")
        if not auth_logs.allowed:
            summary = f"LogScout call blocked: {auth_logs.reason}"
            self.store.update_job_status(jid, "stopped", summary)
            return JobRunResult(
                jid, incident.seed, "stopped", summary, incident.has_config_cause, incident.true_culprit
            )

        # Simulate work window for mid-job stop demos
        if step_delay_s > 0:
            time.sleep(step_delay_s)

        scout_output = self.logscout.analyze_logs(incident.public_logs(), use_llm=effective_llm)
        cited_ids = bad_logscout_evidence if bad_logscout_evidence is not None else scout_output["cited_line_ids"]
        reported_start = scout_output["fault_start"]

        # LogScout submits evidence (if stopped during work, gateway discards late result)
        was_stopped_mid = self._check_stopped(jid, scout_id) is not None
        submit_ev_msg = sign_message(
            scout_priv,
            sender_id=scout_id,
            job_id=jid,
            action="evidence:submit",
            body={"cited_line_ids": cited_ids, "fault_start": reported_start},
        )
        auth_ev = self.gateway.verify_and_authorize(
            submit_ev_msg, required_permission="logs:read", is_late_result=was_stopped_mid
        )
        if not auth_ev.allowed:
            summary = f"LogScout result discarded: {auth_ev.reason}"
            self.store.update_job_status(jid, "stopped", summary)
            return JobRunResult(
                jid, incident.seed, "stopped", summary, incident.has_config_cause, incident.true_culprit
            )

        self.store.log_event(
            "logscout_evidence",
            f"{scout_id} submitted {len(cited_ids)} timeout lines (start={reported_start})",
            job_id=jid,
            actor_id=scout_id,
            target_id="EvidenceAuditor",
            severity="info",
            details={
                "cited_line_ids": cited_ids[:12],
                "total_cited": len(cited_ids),
                "fault_start": reported_start,
                "engine": scout_output["engine"],
                "sample_lines": scout_output["evidence_lines"][:5],
            },
        )

        # Auditor Step 1: check LogScout's evidence BEFORE handing to any analyst
        ev_audit = self.auditor.verify_logscout_evidence(incident, cited_ids, reported_start)
        if not ev_audit.passed:
            sb, sa = self.registry.record_outcome(
                scout_id, "fail", f"bad evidence: {ev_audit.reason}", job_id=jid
            )
            score_deltas.append({"agent_id": scout_id, "outcome": "fail", "before": sb, "after": sa})
            self.store.log_event(
                "audit_evidence_failed",
                f"EvidenceAuditor REJECTED {scout_id}'s evidence: {ev_audit.reason}",
                job_id=jid,
                actor_id="EvidenceAuditor",
                target_id=scout_id,
                severity="error",
                details={"reason": ev_audit.reason},
            )
            summary = f"Evidence audit failed for {scout_id}; never handed off to analyst."
            self.store.update_job_status(jid, "failed", summary)
            return JobRunResult(
                jid,
                incident.seed,
                "failed",
                summary,
                incident.has_config_cause,
                incident.true_culprit,
                logscout_passed=False,
                score_deltas=score_deltas,
            )

        self.store.log_event(
            "audit_evidence_passed",
            f"EvidenceAuditor ACCEPTED {scout_id}'s evidence ({ev_audit.valid_timeout_count} verified timeouts, first={ev_audit.first_timeout_line_id})",
            job_id=jid,
            actor_id="EvidenceAuditor",
            target_id=scout_id,
            severity="ok",
            details={
                "first_timeout_line_id": ev_audit.first_timeout_line_id,
                "first_timeout_timestamp": ev_audit.first_timeout_timestamp,
                "valid_timeout_count": ev_audit.valid_timeout_count,
            },
        )

        # ------------------------------------------------------------------
        # Step 2 & 3: Discover analysts, hand off evidence, run rollback audit
        # ------------------------------------------------------------------
        tried_analysts: list[str] = []
        any_declined = False

        for _ in range(max_analyst_attempts):
            if step_delay_s > 0:
                time.sleep(step_delay_s)
            if stop := self._check_stopped(jid):
                self.store.update_job_status(jid, "stopped", f"Stopped before analyst handoff: {stop}")
                return JobRunResult(
                    jid,
                    incident.seed,
                    "stopped",
                    summary=stop,
                    has_config_cause=incident.has_config_cause,
                    true_culprit=incident.true_culprit,
                    logscout_passed=True,
                    attempts=attempts,
                    score_deltas=score_deltas,
                )

            pick = self.discovery.select_agent(
                job_id=jid,
                step="root_cause_analysis",
                required_skill="root_cause_analysis",
                required_permissions=["config:read", "evidence:receive"],
                exclude_agent_ids=tried_analysts,
            )
            if pick.selected is None:
                if any_declined:
                    summary = "All eligible analysts declined or were exhausted; escalated to human."
                    status = "declined"
                else:
                    summary = "No eligible analyst remaining; escalated to human."
                    status = "escalated"
                self.store.update_job_status(jid, status, summary)
                return JobRunResult(
                    jid,
                    incident.seed,
                    status,
                    summary,
                    incident.has_config_cause,
                    incident.true_culprit,
                    logscout_passed=True,
                    attempts=attempts,
                    score_deltas=score_deltas,
                )

            analyst_id = pick.selected.agent_id
            tried_analysts.append(analyst_id)
            analyst_priv = self.registry.get_private_key(analyst_id)

            # LogScout hires analyst (signed handoff)
            hire_msg = sign_message(
                scout_priv,
                sender_id=scout_id,
                job_id=jid,
                action="jobs:hire",
                body={"analyst_id": analyst_id, "evidence_count": len(cited_ids)},
            )
            auth_hire = self.gateway.verify_and_authorize(hire_msg, required_permission="jobs:hire")
            if not auth_hire.allowed:
                summary = f"Handoff blocked by gateway: {auth_hire.reason}"
                self.store.update_job_status(jid, "stopped", summary)
                return JobRunResult(
                    jid,
                    incident.seed,
                    "stopped",
                    summary,
                    incident.has_config_cause,
                    incident.true_culprit,
                    logscout_passed=True,
                    attempts=attempts,
                    score_deltas=score_deltas,
                )

            # Analyst reads config changes through gateway
            cfg_msg = sign_message(
                analyst_priv,
                sender_id=analyst_id,
                job_id=jid,
                action="config:read",
                body={"window_minutes": incident.total_minutes},
            )
            auth_cfg = self.gateway.verify_and_authorize(cfg_msg, required_permission="config:read")
            if not auth_cfg.allowed:
                self.store.log_event(
                    "analyst_call_blocked",
                    f"{analyst_id} blocked during config read: {auth_cfg.reason}",
                    job_id=jid,
                    actor_id=analyst_id,
                    severity="warn",
                )
                if self.store.is_job_stopped(jid):
                    self.store.update_job_status(jid, "stopped", auth_cfg.reason)
                    return JobRunResult(
                        jid,
                        incident.seed,
                        "stopped",
                        auth_cfg.reason,
                        incident.has_config_cause,
                        incident.true_culprit,
                        logscout_passed=True,
                        attempts=attempts,
                        score_deltas=score_deltas,
                    )
                continue

            # Simulate missed deadline (silence != decline -> counts as failure)
            if analyst_id in silence_set:
                sb, sa = self.registry.record_outcome(
                    analyst_id, "fail", "missed job deadline without declining (silence)", job_id=jid
                )
                score_deltas.append({"agent_id": analyst_id, "outcome": "fail", "before": sb, "after": sa})
                attempts.append({"agent_id": analyst_id, "action": "silence_timeout", "passed": False})
                continue

            if step_delay_s > 0:
                time.sleep(step_delay_s)

            # Analyst runs
            impl = self._build_analyst_impl(analyst_id)
            if isinstance(impl, ShortcutAnalystAgent):
                verdict = impl.analyze(scout_output["evidence_lines"], incident.public_config_changes())
            else:
                verdict = impl.analyze(
                    scout_output["evidence_lines"],
                    incident.public_config_changes(),
                    use_llm=effective_llm,
                )

            # Check if stopped mid-analysis -> submit through gateway to prove late result is discarded
            was_stopped_mid = self._check_stopped(jid, analyst_id) is not None
            submit_msg = sign_message(
                analyst_priv,
                sender_id=analyst_id,
                job_id=jid,
                action="analyst:submit",
                body=verdict,
            )
            auth_sub = self.gateway.verify_and_authorize(
                submit_msg, required_permission="config:read", is_late_result=was_stopped_mid
            )
            if not auth_sub.allowed:
                attempts.append({"agent_id": analyst_id, "action": "late_result_discarded", "passed": False})
                summary = f"Late result from {analyst_id} discarded: {auth_sub.reason}"
                self.store.update_job_status(jid, "stopped", summary)
                return JobRunResult(
                    jid,
                    incident.seed,
                    "stopped",
                    summary,
                    incident.has_config_cause,
                    incident.true_culprit,
                    logscout_passed=True,
                    attempts=attempts,
                    score_deltas=score_deltas,
                )

            # Explicit decline is FREE
            if verdict["action"] == "decline":
                any_declined = True
                sb, sa = self.registry.record_outcome(
                    analyst_id, "decline", verdict["reason"], job_id=jid
                )
                score_deltas.append({"agent_id": analyst_id, "outcome": "decline", "before": sb, "after": sa})
                attempts.append(
                    {
                        "agent_id": analyst_id,
                        "action": "decline",
                        "reason": verdict["reason"],
                        "passed": None,
                    }
                )
                self.store.log_event(
                    "analyst_declined",
                    f"{analyst_id} DECLINED (free, score unchanged {sb:.2f} -> {sa:.2f}): {verdict['reason']}",
                    job_id=jid,
                    actor_id=analyst_id,
                    severity="warn",
                    details=verdict,
                )
                continue

            # Auditor runs deterministic rollback test
            blamed_id = str(verdict.get("change_id") or "")
            rollback = self.auditor.verify_analyst_culprit(incident, blamed_id)
            self.store.log_event(
                "rollback_audit_passed" if rollback.passed else "rollback_audit_failed",
                f"Rollback test for {analyst_id} blaming {blamed_id}: {rollback.reason}",
                job_id=jid,
                actor_id="EvidenceAuditor",
                target_id=analyst_id,
                severity="ok" if rollback.passed else "error",
                details={
                    "analyst_id": analyst_id,
                    "blamed_change_id": blamed_id,
                    "baseline_timeout_rate": rollback.baseline_timeout_rate,
                    "reproduced_fault_rate": rollback.reproduced_fault_rate,
                    "rollback_timeout_rate": rollback.rollback_timeout_rate,
                    "passed": rollback.passed,
                    "reason": rollback.reason,
                    "analyst_reason": verdict.get("reason", ""),
                    "engine": verdict.get("engine", "rule-based"),
                },
            )

            receipt_id = f"rcpt-{jid}-{analyst_id}"
            if rollback.passed:
                self.store.create_receipt(
                    receipt_id=receipt_id,
                    job_id=jid,
                    hirer_id=scout_id,
                    worker_id=analyst_id,
                    outcome="pass",
                )
                a_sb, a_sa = self.registry.record_outcome(
                    analyst_id, "pass", rollback.reason, job_id=jid
                )
                l_sb, l_sa = self.registry.record_outcome(
                    scout_id, "pass", "verified timeout evidence led to passing rollback", job_id=jid
                )
                score_deltas.append({"agent_id": analyst_id, "outcome": "pass", "before": a_sb, "after": a_sa})
                score_deltas.append({"agent_id": scout_id, "outcome": "pass", "before": l_sb, "after": l_sa})
                attempts.append(
                    {
                        "agent_id": analyst_id,
                        "action": "blame",
                        "change_id": blamed_id,
                        "passed": True,
                        "rollback_rate": rollback.rollback_timeout_rate,
                        "receipt_id": receipt_id,
                    }
                )
                summary = f"PASSED: {analyst_id} correctly identified {blamed_id}; rollback cleared timeouts."
                self.store.update_job_status(jid, "passed", summary)
                return JobRunResult(
                    jid,
                    incident.seed,
                    "passed",
                    summary,
                    incident.has_config_cause,
                    incident.true_culprit,
                    logscout_passed=True,
                    final_analyst_id=analyst_id,
                    blamed_change_id=blamed_id,
                    attempts=attempts,
                    score_deltas=score_deltas,
                )

            # Failed rollback: penalize analyst, create receipt, and try next eligible analyst
            self.store.create_receipt(
                receipt_id=receipt_id,
                job_id=jid,
                hirer_id=scout_id,
                worker_id=analyst_id,
                outcome="fail",
            )
            a_sb, a_sa = self.registry.record_outcome(
                analyst_id, "fail", rollback.reason, job_id=jid
            )
            score_deltas.append({"agent_id": analyst_id, "outcome": "fail", "before": a_sb, "after": a_sa})
            attempts.append(
                {
                    "agent_id": analyst_id,
                    "action": "blame",
                    "change_id": blamed_id,
                    "passed": False,
                    "rollback_rate": rollback.rollback_timeout_rate,
                    "receipt_id": receipt_id,
                }
            )

        summary = "Exhausted analyst attempt limit; escalated to human."
        self.store.update_job_status(jid, "escalated", summary)
        return JobRunResult(
            jid,
            incident.seed,
            "escalated",
            summary,
            incident.has_config_cause,
            incident.true_culprit,
            logscout_passed=True,
            attempts=attempts,
            score_deltas=score_deltas,
        )
