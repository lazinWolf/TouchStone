"""FastAPI server serving TouchStone's API and single plain HTML dashboard."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from touchstone import trust
from touchstone.agents import llm
from touchstone.incident import generate_incident
from touchstone.orchestrator import Orchestrator
from touchstone.registry import Registry, seed_default_roster
from touchstone.run_attacks import (
    run_all_attacks,
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
)
from touchstone.store import Store

PAGE_PATH = Path(__file__).resolve().parent / "page.html"
EXPERIMENT_PATH = Path(__file__).resolve().parent.parent / "experiment_results.json"

DEFAULT_POLICY = {
    "FAILURE_WEIGHT": trust.FAILURE_WEIGHT,
    "HIRING_BAR": trust.HIRING_BAR,
    "SCORE_WINDOW": trust.SCORE_WINDOW,
    "MESSAGE_TTL_SECONDS": trust.MESSAGE_TTL_SECONDS,
}

app = FastAPI(title="TouchStone", version="0.1.0")

# Runtime state (reset via /api/demo/reset)
_store = Store()
_registry = Registry(_store)
if _store.list_agents():
    # Private keys live only in memory per runtime; restart with a clean demo DB
    _store.reset()
seed_default_roster(_registry)
_orchestrator = Orchestrator(_store, _registry)
_last_attack_results: list[dict[str, Any]] = []
_seed_counter = 42
_state_lock = threading.Lock()
_llm_call_timestamps: deque[float] = deque()
_LLM_MAX_PER_HOUR = int(os.getenv("TOUCHSTONE_LLM_MAX_PER_HOUR", "30"))


def _consume_llm_quota(job_id: str) -> bool:
    """Allow up to TOUCHSTONE_LLM_MAX_PER_HOUR live LLM runs per rolling hour.

    Persistent across /api/demo/reset so public visitors cannot bypass it.
    """
    now = time.monotonic()
    cutoff = now - 3600.0
    with _state_lock:
        while _llm_call_timestamps and _llm_call_timestamps[0] < cutoff:
            _llm_call_timestamps.popleft()
        if len(_llm_call_timestamps) >= _LLM_MAX_PER_HOUR:
            _store.log_event(
                "llm_rate_limited",
                f"Live LLM hourly limit ({_LLM_MAX_PER_HOUR}/hr) reached; running {job_id} in offline rule-based mode",
                job_id=job_id,
                actor_id="system",
                severity="warn",
                details={"limit_per_hour": _LLM_MAX_PER_HOUR},
            )
            return False
        _llm_call_timestamps.append(now)
        return True


class RunDemoRequest(BaseModel):
    seed: int | None = None
    force_no_cause: bool = False
    use_llm: bool | None = None
    step_delay_s: float = 0.0
    async_run: bool = False


class StopRequest(BaseModel):
    reason: str | None = None


class PolicyUpdateRequest(BaseModel):
    FAILURE_WEIGHT: int | None = None
    HIRING_BAR: float | None = None
    SCORE_WINDOW: int | None = None
    MESSAGE_TTL_SECONDS: int | None = None


def _build_state_payload() -> dict[str, Any]:
    owners = _store.list_owners()
    for owner in owners:
        owner["is_stopped"] = bool(owner["is_stopped"])
        owner["approved"] = bool(owner["approved"])
        owner["has_failed_agent"] = _store.owner_has_failed_agent(owner["owner_id"])

    agents = [p.to_dict() for p in _registry.list_profiles()]
    owners_by_id = {o["owner_id"]: o for o in owners}
    for a in agents:
        owner = owners_by_id.get(a["owner_id"])
        a["owner_name"] = owner["display_name"] if owner else a["owner_id"]

    agents_by_id = {a["agent_id"]: a for a in agents}
    jobs = _store.list_jobs(limit=40)
    for j in jobs:
        jid = j["job_id"]
        j_disc = _store.get_job_discovery(jid)
        j_events = _store.get_job_events(jid)
        j_outcomes = _store.get_job_outcomes(jid)
        j["selected_agents"] = [
            d["candidate_agent_id"] for d in j_disc if d["decision"] == "selected"
        ]
        j["excluded_count"] = sum(1 for d in j_disc if d["decision"] == "excluded")
        j["outcomes"] = j_outcomes

        # Rich plain-English feed summary for collaboration threads
        changes_by_id = {
            c["change_id"]: c for c in (j.get("incident", {}).get("config_changes") or [])
        }
        logscout_info: dict[str, Any] | None = None
        analyst_disc: dict[str, Any] | None = None
        discovery_picks: list[dict[str, Any]] = []
        signed_calls_count = 0
        attempts: list[dict[str, Any]] = []
        stopped_reason: str | None = j.get("stop_reason")

        for ev in j_events:
            et = ev["event_type"]
            dt = ev.get("details") or {}
            if et == "gateway_allowed":
                signed_calls_count += 1
            elif et == "logscout_evidence":
                aid = ev.get("actor_id") or "LogScout"
                logscout_info = {
                    "agent_id": aid,
                    "owner_name": agents_by_id.get(aid, {}).get("owner_name", "Ops Team"),
                    "cited_count": dt.get("total_cited", len(dt.get("cited_line_ids") or [])),
                    "fault_start": dt.get("fault_start"),
                    "passed": None,
                }
            elif et == "audit_evidence_passed" and logscout_info is not None:
                logscout_info["passed"] = True
            elif et == "audit_evidence_failed" and logscout_info is not None:
                logscout_info["passed"] = False
            elif et == "discovery_selected" and dt.get("step") == "root_cause_analysis":
                sel_id = ev.get("target_id") or ""
                excluded_for_step = sum(
                    1
                    for d in j_disc
                    if d["step"] == "root_cause_analysis" and d["decision"] == "excluded"
                )
                pick_obj = {
                    "agent_id": sel_id,
                    "selected_analyst": sel_id,
                    "score": dt.get("score"),
                    "selected_score": dt.get("score"),
                    "rule": dt.get("rule", ""),
                    "excluded_count": excluded_for_step,
                }
                analyst_disc = pick_obj
                discovery_picks.append(pick_obj)
            elif et == "analyst_declined":
                aid = ev.get("actor_id") or "ConfigAnalyst"
                attempts.append(
                    {
                        "agent_id": aid,
                        "owner_name": agents_by_id.get(aid, {}).get("owner_name", "Reliability Lab"),
                        "action": "decline",
                        "change_id": None,
                        "change_key": None,
                        "reason": dt.get("reason") or ev["message"],
                        "passed": None,
                    }
                )
            elif et in ("rollback_audit_passed", "rollback_audit_failed"):
                aid = dt.get("analyst_id") or ev.get("target_id") or "ConfigAnalyst"
                cid = dt.get("blamed_change_id")
                attempts.append(
                    {
                        "agent_id": aid,
                        "owner_name": agents_by_id.get(aid, {}).get("owner_name", "Reliability Lab"),
                        "action": "blame",
                        "change_id": cid,
                        "change_key": changes_by_id.get(cid, {}).get("key"),
                        "reason": dt.get("analyst_reason") or dt.get("reason") or ev["message"],
                        "passed": bool(dt.get("passed")),
                        "baseline_rate": dt.get("baseline_timeout_rate", 0.0),
                        "fault_rate": dt.get("reproduced_fault_rate", 0.0),
                        "rollback_rate": dt.get("rollback_timeout_rate", 0.0),
                    }
                )
            elif et in ("job_stopped", "late_result_discarded") and not stopped_reason:
                stopped_reason = ev["message"]

        j["feed"] = {
            "logscout": logscout_info,
            "discovery": analyst_disc,
            "discovery_picks": discovery_picks,
            "signed_calls_count": signed_calls_count,
            "attempts": attempts,
            "stopped_reason": stopped_reason,
        }

    events = _store.list_recent_events(limit=80)

    experiment_summary: dict[str, Any] | None = None
    if EXPERIMENT_PATH.exists():
        try:
            raw_exp = json.loads(EXPERIMENT_PATH.read_text(encoding="utf-8"))
            experiment_summary = {
                "mode": raw_exp.get("mode"),
                "engine": raw_exp.get("engine"),
                "total_incidents": raw_exp.get("total_incidents"),
                "with_config_cause": raw_exp.get("with_config_cause"),
                "without_config_cause": raw_exp.get("without_config_cause"),
                "conditions": {
                    name: data.get("stats", {})
                    for name, data in (raw_exp.get("conditions") or {}).items()
                },
            }
        except Exception:
            experiment_summary = None

    blocked_types = {
        "impersonation_detected",
        "replay_rejected",
        "fake_review_rejected",
        "incident_creation_denied",
        "permission_denied",
        "stopped_call_rejected",
        "late_result_discarded",
        "body_hash_mismatch",
        "message_expired",
        "invalid_signature",
    }
    kpis = {
        "proven_agents": sum(1 for a in agents if a["status"] == "proven"),
        "scored_agents": sum(1 for a in agents if a["is_scored"]),
        "jobs_total": len(jobs),
        "jobs_passed": sum(1 for j in jobs if j["status"] == "passed"),
        "jobs_declined": sum(1 for j in jobs if j["status"] == "declined"),
        "jobs_stopped": sum(1 for j in jobs if j["status"] == "stopped"),
        "blocked_calls": sum(1 for e in events if e["event_type"] in blocked_types),
        "total_declines": sum(int(a["declines"]) for a in agents),
    }

    return {
        "policy": trust.policy_snapshot(),
        "llm_provider": llm.llm_provider_name(),
        "llm_available": llm.llm_available(),
        "owners": owners,
        "agents": agents,
        "jobs": jobs,
        "events": events,
        "last_attacks": _last_attack_results,
        "experiment": experiment_summary,
        "kpis": kpis,
    }


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse(PAGE_PATH.read_text(encoding="utf-8"))


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "agents": len(_store.list_agents())}


@app.get("/api/state")
def get_state() -> dict[str, Any]:
    return _build_state_payload()


@app.get("/api/agents/{agent_id}")
def get_agent_detail(agent_id: str) -> dict[str, Any]:
    profile = _registry.get_profile(agent_id)
    if profile is None:
        raise HTTPException(status_code=404, detail=f"Agent {agent_id!r} not found")
    owner = _store.get_owner(profile.owner_id)
    if owner is not None:
        owner = dict(owner)
        owner["is_stopped"] = bool(owner["is_stopped"])
        owner["approved"] = bool(owner["approved"])
        owner["has_failed_agent"] = _store.owner_has_failed_agent(profile.owner_id)
    outcomes = _store.get_agent_outcomes(agent_id)
    expanded = trust.expand_entries([o["outcome"] for o in outcomes])
    window_entries = expanded[-trust.SCORE_WINDOW:] if trust.SCORE_WINDOW > 0 else []
    reviews = [r for r in _store.list_reviews() if r["target_agent_id"] == agent_id]
    events = [
        e for e in _store.list_recent_events(limit=120)
        if e.get("actor_id") == agent_id or e.get("target_id") == agent_id
    ][:25]
    return {
        "profile": profile.to_dict(),
        "owner": owner,
        "outcomes": outcomes,
        "window_entries": window_entries,
        "policy": trust.policy_snapshot(),
        "reviews": reviews,
        "events": events,
    }


@app.get("/api/jobs/{job_id}")
def get_job_timeline(job_id: str) -> dict[str, Any]:
    job = _store.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")
    return {
        "job": job,
        "discovery": _store.get_job_discovery(job_id),
        "outcomes": _store.get_job_outcomes(job_id),
        "events": _store.get_job_events(job_id),
    }


@app.post("/api/demo/run")
def run_demo_job(req: RunDemoRequest) -> dict[str, Any]:
    global _seed_counter
    with _state_lock:
        seed = req.seed if req.seed is not None else _seed_counter
        if req.seed is None:
            _seed_counter += 1
    job_id = f"job-{seed}-{uuid.uuid4().hex[:6]}"
    requested_llm = llm.llm_available() if req.use_llm is None else bool(req.use_llm)
    effective_llm = requested_llm and llm.llm_available() and _consume_llm_quota(job_id)

    if req.async_run or req.step_delay_s > 0:
        # Pre-create the job row synchronously so /api/jobs/{job_id} and /api/stop/job/{job_id}
        # work immediately with zero race condition.
        incident = generate_incident(seed, force_no_cause=req.force_no_cause)
        _store.create_job(
            job_id=job_id,
            seed=incident.seed,
            has_config_cause=incident.has_config_cause,
            incident_summary=incident.public_summary(),
            status="running",
        )

        def _worker() -> None:
            _orchestrator.run_incident_job(
                seed=seed,
                force_no_cause=req.force_no_cause,
                job_id=job_id,
                use_llm=effective_llm,
                step_delay_s=req.step_delay_s,
                incident_override=incident,
                precreated_job=True,
            )

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return {"started": True, "job_id": job_id, "seed": seed, "step_delay_s": req.step_delay_s}

    res = _orchestrator.run_incident_job(
        seed=seed,
        force_no_cause=req.force_no_cause,
        job_id=job_id,
        use_llm=effective_llm,
        step_delay_s=0.0,
    )
    return {"started": True, "result": res.to_dict(), "job_id": res.job_id}


@app.post("/api/demo/attacks")
def run_attacks_endpoint() -> dict[str, Any]:
    global _last_attack_results
    trust.FAILURE_WEIGHT = int(DEFAULT_POLICY["FAILURE_WEIGHT"])
    trust.HIRING_BAR = float(DEFAULT_POLICY["HIRING_BAR"])
    trust.SCORE_WINDOW = int(DEFAULT_POLICY["SCORE_WINDOW"])
    trust.MESSAGE_TTL_SECONDS = int(DEFAULT_POLICY["MESSAGE_TTL_SECONDS"])
    _store.reset()
    _registry._private_keys.clear()
    seed_default_roster(_registry)
    results = run_all_attacks(_store, _registry, seed=100)
    _last_attack_results = results
    return {"attacks": results, "state": _build_state_payload()}


@app.post("/api/policy")
def update_policy(req: PolicyUpdateRequest) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if req.FAILURE_WEIGHT is not None:
        if not (1 <= req.FAILURE_WEIGHT <= 10):
            raise HTTPException(status_code=400, detail="FAILURE_WEIGHT must be between 1 and 10")
        trust.FAILURE_WEIGHT = req.FAILURE_WEIGHT
        changes["FAILURE_WEIGHT"] = req.FAILURE_WEIGHT
    if req.HIRING_BAR is not None:
        if not (0.10 <= req.HIRING_BAR <= 0.99):
            raise HTTPException(status_code=400, detail="HIRING_BAR must be between 0.10 and 0.99")
        trust.HIRING_BAR = round(float(req.HIRING_BAR), 2)
        changes["HIRING_BAR"] = trust.HIRING_BAR
    if req.SCORE_WINDOW is not None:
        if not (2 <= req.SCORE_WINDOW <= 50):
            raise HTTPException(status_code=400, detail="SCORE_WINDOW must be between 2 and 50")
        trust.SCORE_WINDOW = req.SCORE_WINDOW
        changes["SCORE_WINDOW"] = req.SCORE_WINDOW
    if req.MESSAGE_TTL_SECONDS is not None:
        if not (5 <= req.MESSAGE_TTL_SECONDS <= 3600):
            raise HTTPException(status_code=400, detail="MESSAGE_TTL_SECONDS must be between 5 and 3600")
        trust.MESSAGE_TTL_SECONDS = req.MESSAGE_TTL_SECONDS
        changes["MESSAGE_TTL_SECONDS"] = req.MESSAGE_TTL_SECONDS

    if changes:
        _store.log_event(
            "policy_updated",
            "Live policy updated: " + ", ".join(f"{k}={v}" for k, v in changes.items()),
            actor_id="human",
            severity="warn",
            details=changes,
        )
    return {"updated": changes, "state": _build_state_payload()}


@app.post("/api/demo/attack/{attack_name}")
def run_single_attack(attack_name: str) -> dict[str, Any]:
    global _last_attack_results
    if attack_name == "impersonation":
        res = run_impersonation_attack(_store, _registry)
    elif attack_name == "fake-reviews":
        res = run_fake_reviews_attack(_store, _registry)
    elif attack_name == "bad-work":
        # Restore baseline hiring bar so the newcomer vs proven fallback scenario stays faithful
        if trust.HIRING_BAR > float(DEFAULT_POLICY["HIRING_BAR"]):
            trust.HIRING_BAR = float(DEFAULT_POLICY["HIRING_BAR"])
            _store.log_event(
                "policy_updated",
                f"Restored HIRING_BAR={trust.HIRING_BAR:.2f} for bad-work scenario",
                actor_id="system",
                severity="info",
                details={"HIRING_BAR": trust.HIRING_BAR},
            )
        prof = _registry.get_profile("ConfigAnalyst")
        need_prereq = prof is None or prof.status != "proven"
        res = run_bad_work_attack(_store, _registry, seed=100, run_prereq_honest=need_prereq)
    else:
        raise HTTPException(status_code=404, detail=f"Unknown attack {attack_name!r}")

    _last_attack_results = [a for a in _last_attack_results if a["attack"] != res["attack"]] + [res]
    return {"attack": res, "state": _build_state_payload()}


@app.post("/api/demo/reset")
def reset_demo() -> dict[str, Any]:
    global _last_attack_results, _seed_counter
    trust.FAILURE_WEIGHT = int(DEFAULT_POLICY["FAILURE_WEIGHT"])
    trust.HIRING_BAR = float(DEFAULT_POLICY["HIRING_BAR"])
    trust.SCORE_WINDOW = int(DEFAULT_POLICY["SCORE_WINDOW"])
    trust.MESSAGE_TTL_SECONDS = int(DEFAULT_POLICY["MESSAGE_TTL_SECONDS"])
    _store.reset()
    _registry._private_keys.clear()
    seed_default_roster(_registry)
    _last_attack_results = []
    _seed_counter = 42
    return {"reset": True, "state": _build_state_payload()}


@app.post("/api/stop/job/{job_id}")
def stop_job(job_id: str, req: StopRequest | None = None) -> dict[str, Any]:
    reason = req.reason if req and req.reason else "Stopped via dashboard"
    ok = _registry.stop_job(job_id, True, reason=reason)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Job {job_id!r} not found")
    return {"stopped": True, "job_id": job_id}


@app.post("/api/stop/agent/{agent_id}")
def stop_agent(agent_id: str) -> dict[str, Any]:
    ok = _registry.stop_agent(agent_id, True)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Agent {agent_id!r} not found")
    return {"stopped": True, "agent_id": agent_id}


@app.post("/api/resume/agent/{agent_id}")
def resume_agent(agent_id: str) -> dict[str, Any]:
    ok = _registry.stop_agent(agent_id, False)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Agent {agent_id!r} not found")
    return {"stopped": False, "agent_id": agent_id}


@app.post("/api/stop/owner/{owner_id}")
def stop_owner(owner_id: str) -> dict[str, Any]:
    ok = _registry.stop_owner(owner_id, True)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Owner {owner_id!r} not found")
    return {"stopped": True, "owner_id": owner_id}


@app.post("/api/resume/owner/{owner_id}")
def resume_owner(owner_id: str) -> dict[str, Any]:
    ok = _registry.stop_owner(owner_id, False)
    if not ok:
        raise HTTPException(status_code=404, detail=f"Owner {owner_id!r} not found")
    return {"stopped": False, "owner_id": owner_id}
