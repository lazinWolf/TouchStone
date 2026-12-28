"""End-to-end tests: 3-agent task, all 3 attacks, silence, no-cause decline, and FastAPI UI/API."""

import threading
import time

from fastapi.testclient import TestClient

from touchstone.app import app
from touchstone.orchestrator import Orchestrator
from touchstone.registry import Registry, seed_default_roster
from touchstone.run_attacks import run_all_attacks
from touchstone.store import Store


def test_honest_pipeline_and_no_cause_decline():
    store = Store(":memory:")
    registry = Registry(store)
    seed_default_roster(registry)
    orch = Orchestrator(store, registry)

    r1 = orch.run_incident_job(seed=42, force_no_cause=False, use_llm=False)
    assert r1.status == "passed"
    assert r1.final_analyst_id == "ConfigAnalyst"
    assert r1.blamed_change_id == r1.true_culprit
    assert registry.get_profile("ConfigAnalyst").score == 0.67

    r2 = orch.run_incident_job(seed=43, force_no_cause=False, use_llm=False)
    assert r2.status == "passed"
    assert registry.get_profile("ConfigAnalyst").score == 0.75
    assert registry.get_profile("ConfigAnalyst").status == "proven"

    # No-cause incident: ConfigAnalyst explicitly declines for free
    r3 = orch.run_incident_job(seed=44, force_no_cause=True, use_llm=False)
    assert r3.status == "declined"
    prof = registry.get_profile("ConfigAnalyst")
    assert prof.score == 0.75
    assert prof.declines == 1


def test_bad_logscout_evidence_never_reaches_analyst():
    store = Store(":memory:")
    registry = Registry(store)
    seed_default_roster(registry)
    orch = Orchestrator(store, registry)

    res = orch.run_incident_job(seed=42, force_no_cause=False, use_llm=False, bad_logscout_evidence=["L99999"])
    assert res.status == "failed"
    assert res.logscout_passed is False
    assert registry.get_profile("LogScout").score == 0.25
    # Analyst was never touched
    assert registry.get_profile("ConfigAnalyst").score == 0.50


def test_silence_counts_as_failure():
    store = Store(":memory:")
    registry = Registry(store)
    seed_default_roster(registry)
    orch = Orchestrator(store, registry)

    res = orch.run_incident_job(
        seed=42, force_no_cause=False, use_llm=False, simulate_silence_for={"ConfigAnalyst"}
    )
    assert res.status == "escalated"
    assert registry.get_profile("ConfigAnalyst").score == 0.25
    assert registry.get_profile("ConfigAnalyst").failures == 1


def test_analyst_no_silent_fallback_when_disabled(monkeypatch):
    from touchstone.agents import llm
    from touchstone.agents.analyst import ConfigAnalystAgent

    monkeypatch.setattr(llm, "llm_available", lambda: True)
    monkeypatch.setattr(llm, "call_llm_json_with_meta", lambda *a, **kw: (None, "HTTP 500: boom"))
    agent = ConfigAnalystAgent()
    res = agent.analyze([], [], use_llm=True, allow_fallback=False)
    assert res["action"] == "error"
    assert "HTTP 500" in res["reason"]


def test_all_three_attacks_match_plan_scores():
    results = {r["attack"]: r for r in run_all_attacks(seed=100)}

    imp = results["impersonation"]
    assert imp["impersonation_response"] == "impersonation_detected"
    assert imp["score_before"] == 0.50 and imp["score_after"] == 0.25
    assert imp["replay_response"] == "replay_detected"
    assert imp["victim_score_before_replay"] == imp["victim_score_after_replay"]

    fr = results["fake_reviews"]
    assert fr["rejected_reviews"] == 4
    assert fr["incident_creation_response"] == "incident_creation_denied"
    assert fr["score_before"] == 0.50 and fr["score_after"] == 0.50

    bw = results["bad_work"]
    assert bw["config_analyst_status_before"] == "proven"
    assert bw["config_analyst_score_before"] == 0.75
    assert bw["score_before"] == 0.50 and bw["score_after"] == 0.25
    assert bw["final_analyst"] == "ConfigAnalyst"
    assert bw["job_status"] == "passed"


def test_fastapi_dashboard_and_mid_job_stop():
    client = TestClient(app)

    # Reset cleanly
    r_reset = client.post("/api/demo/reset")
    assert r_reset.status_code == 200

    # HTML page served
    page = client.get("/")
    assert page.status_code == 200
    assert "TouchStone" in page.text
    assert "Stop Agent" in page.text

    # Run honest job synchronously (force rule-based for deterministic test)
    r_run = client.post("/api/demo/run", json={"seed": 42, "force_no_cause": False, "use_llm": False})
    assert r_run.status_code == 200
    jid = r_run.json()["job_id"]
    tl = client.get(f"/api/jobs/{jid}")
    assert tl.status_code == 200
    assert tl.json()["job"]["status"] == "passed"

    # Run slow job and stop it immediately — precreated_job avoids any 404 race
    r_slow = client.post(
        "/api/demo/run",
        json={"seed": 50, "force_no_cause": False, "use_llm": False, "step_delay_s": 0.4, "async_run": True},
    )
    assert r_slow.status_code == 200
    slow_id = r_slow.json()["job_id"]
    assert client.get(f"/api/jobs/{slow_id}").status_code == 200
    r_stop = client.post(f"/api/stop/job/{slow_id}")
    assert r_stop.status_code == 200
    time.sleep(0.9)
    slow_tl = client.get(f"/api/jobs/{slow_id}").json()
    assert slow_tl["job"]["status"] == "stopped"
    assert slow_tl["job"]["is_stopped"] is True

    # Attacks endpoint works
    r_atk = client.post("/api/demo/attacks")
    assert r_atk.status_code == 200
    assert len(r_atk.json()["attacks"]) == 3


def test_live_policy_tuning_and_single_attack_endpoints():
    client = TestClient(app)
    assert client.post("/api/demo/reset").status_code == 200

    # Run 2 honest incidents so ConfigAnalyst becomes proven at 0.75
    client.post("/api/demo/run", json={"seed": 42, "force_no_cause": False, "use_llm": False})
    client.post("/api/demo/run", json={"seed": 43, "force_no_cause": False, "use_llm": False})

    state1 = client.get("/api/state").json()
    ca1 = next(a for a in state1["agents"] if a["agent_id"] == "ConfigAnalyst")
    assert ca1["score"] == 0.75 and ca1["status"] == "proven"
    assert state1["kpis"]["proven_agents"] == 2

    # Raise HIRING_BAR to 0.80 live -> 0.75 agents immediately flip to benched
    r_pol = client.post("/api/policy", json={"HIRING_BAR": 0.80})
    assert r_pol.status_code == 200
    state2 = r_pol.json()["state"]
    ca2 = next(a for a in state2["agents"] if a["agent_id"] == "ConfigAnalyst")
    assert ca2["status"] == "benched"
    assert state2["kpis"]["proven_agents"] == 0

    # Invalid policy value rejected with 400
    assert client.post("/api/policy", json={"FAILURE_WEIGHT": 99}).status_code == 400

    # Reset restores default HIRING_BAR=0.75
    r_rst = client.post("/api/demo/reset")
    assert r_rst.status_code == 200
    assert r_rst.json()["state"]["policy"]["HIRING_BAR"] == 0.75

    # Individual attack endpoints work
    r_imp = client.post("/api/demo/attack/impersonation")
    assert r_imp.status_code == 200
    assert r_imp.json()["attack"]["score_after"] == 0.25

    r_fr = client.post("/api/demo/attack/fake-reviews")
    assert r_fr.status_code == 200
    assert r_fr.json()["attack"]["rejected_reviews"] == 4


def test_agent_profile_detail_endpoint():
    client = TestClient(app)
    assert client.post("/api/demo/reset").status_code == 200
    client.post("/api/demo/run", json={"seed": 42, "force_no_cause": False, "use_llm": False})

    r = client.get("/api/agents/ConfigAnalyst")
    assert r.status_code == 200
    data = r.json()
    assert data["profile"]["agent_id"] == "ConfigAnalyst"
    assert data["profile"]["score"] == 0.67
    assert data["owner"]["owner_id"] == "owner_analyst"
    assert len(data["outcomes"]) == 1
    assert data["outcomes"][0]["outcome"] == "pass"

    assert client.get("/api/agents/DoesNotExist").status_code == 404


def test_health_endpoint():
    client = TestClient(app)
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["agents"] >= 3


