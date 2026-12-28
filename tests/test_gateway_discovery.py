"""Tests for Ed25519 gateway, replay guard, impersonation, permissions, stops, and discovery."""

import time

from touchstone.agents.attackers import build_impersonation_message
from touchstone.discovery import Discovery
from touchstone.gateway import Gateway, SignedMessage, sign_message
from touchstone.registry import Registry, seed_default_roster
from touchstone.store import Store


def _setup():
    store = Store(":memory:")
    registry = Registry(store)
    seed_default_roster(registry)
    gateway = Gateway(store, registry)
    discovery = Discovery(store, registry)
    return store, registry, gateway, discovery


def test_impersonation_penalizes_actual_signer_and_replay_penalizes_nobody():
    store, registry, gateway, _ = _setup()
    registry.register_owner("owner_evil", "Evil Co", approved=True)
    registry.register_agent("SpooferBot", "owner_evil", role="attacker", is_scored=True)

    assert registry.get_profile("SpooferBot").score == 0.50

    forged = build_impersonation_message(registry, attacker_id="SpooferBot", victim_id="ConfigAnalyst")
    res = gateway.verify_and_authorize(forged, required_permission="config:read")
    assert not res.allowed
    assert res.code == "impersonation_detected"
    assert res.penalized_agent_id == "SpooferBot"
    assert registry.get_profile("SpooferBot").score == 0.25
    assert registry.get_profile("ConfigAnalyst").score == 0.50

    # Replay a valid captured message -> rejected, nobody penalized
    analyst_priv = registry.get_private_key("ConfigAnalyst")
    valid = sign_message(
        analyst_priv,
        sender_id="ConfigAnalyst",
        job_id="j-replay",
        action="config:read",
        body={"window": 10},
    )
    assert gateway.verify_and_authorize(valid, required_permission="config:read").allowed
    replay = gateway.verify_and_authorize(valid, required_permission="config:read")
    assert not replay.allowed
    assert replay.code == "replay_detected"
    assert replay.penalized_agent_id is None
    assert registry.get_profile("ConfigAnalyst").score == 0.50


def test_expired_and_tampered_and_unpermitted_calls_rejected():
    store, registry, gateway, _ = _setup()
    scout_priv = registry.get_private_key("LogScout")

    # Expired
    expired = sign_message(
        scout_priv,
        sender_id="LogScout",
        job_id="j1",
        action="logs:read",
        body={"x": 1},
        expires_at=time.time() - 10,
    )
    res_exp = gateway.verify_and_authorize(expired, required_permission="logs:read")
    assert not res_exp.allowed and res_exp.code == "message_expired"

    # Tampered body
    good = sign_message(
        scout_priv,
        sender_id="LogScout",
        job_id="j1",
        action="logs:read",
        body={"x": 1},
    )
    tampered = SignedMessage(
        sender_id=good.sender_id,
        job_id=good.job_id,
        nonce=good.nonce,
        expires_at=good.expires_at,
        action=good.action,
        body={"x": 999},
        body_hash=good.body_hash,
        signature_hex=good.signature_hex,
    )
    res_tamp = gateway.verify_and_authorize(tampered, required_permission="logs:read")
    assert not res_tamp.allowed and res_tamp.code == "body_hash_mismatch"

    # Permission denied (LogScout does not have config:read)
    no_perm = sign_message(
        scout_priv,
        sender_id="LogScout",
        job_id="j1",
        action="config:read",
        body={},
    )
    res_perm = gateway.verify_and_authorize(no_perm, required_permission="config:read")
    assert not res_perm.allowed and res_perm.code == "permission_denied"


def test_stop_controls_block_calls_and_discard_late_results():
    store, registry, gateway, _ = _setup()
    store.create_job(job_id="j-stop", seed=1, has_config_cause=True, incident_summary={})
    analyst_priv = registry.get_private_key("ConfigAnalyst")

    # Stop job
    registry.stop_job("j-stop", True)
    msg1 = sign_message(analyst_priv, sender_id="ConfigAnalyst", job_id="j-stop", action="analyst:submit", body={})
    r1 = gateway.verify_and_authorize(msg1, required_permission="config:read", is_late_result=True)
    assert not r1.allowed and r1.code == "late_result_discarded"

    # Stop agent
    store.create_job(job_id="j-stop-2", seed=2, has_config_cause=True, incident_summary={})
    registry.stop_agent("ConfigAnalyst", True)
    msg2 = sign_message(analyst_priv, sender_id="ConfigAnalyst", job_id="j-stop-2", action="config:read", body={})
    r2 = gateway.verify_and_authorize(msg2, required_permission="config:read")
    assert not r2.allowed and r2.code == "stopped_call_rejected"

    # Resume agent, stop owner
    registry.stop_agent("ConfigAnalyst", False)
    registry.stop_owner("owner_analyst", True)
    msg3 = sign_message(analyst_priv, sender_id="ConfigAnalyst", job_id="j-stop-2", action="config:read", body={})
    r3 = gateway.verify_and_authorize(msg3, required_permission="config:read")
    assert not r3.allowed and r3.code == "stopped_call_rejected"


def test_discovery_newcomer_trial_and_proven_ranking_and_tiebreak():
    store, registry, _, discovery = _setup()
    # Make ConfigAnalyst proven (2 passes -> 0.75)
    registry.record_outcome("ConfigAnalyst", "pass", "p1")
    registry.record_outcome("ConfigAnalyst", "pass", "p2")

    # Add a new analyst under a fresh owner -> gets newcomer trial ahead of proven ConfigAnalyst
    registry.register_owner("owner_new", "New Lab", approved=True)
    registry.register_agent(
        "NewAnalyst",
        "owner_new",
        skills=["root_cause_analysis"],
        permissions=["config:read", "evidence:receive"],
    )
    pick = discovery.select_agent(
        job_id="j-disc-1",
        step="root_cause_analysis",
        required_skill="root_cause_analysis",
        required_permissions=["config:read", "evidence:receive"],
    )
    assert pick.selected is not None and pick.selected.agent_id == "NewAnalyst"

    # If NewAnalyst has a decline, still eligible newcomer until failure or 2 passes
    # Make NewAnalyst fail -> owner tainted, benched
    registry.record_outcome("NewAnalyst", "fail", "wrong")
    pick2 = discovery.select_agent(
        job_id="j-disc-2",
        step="root_cause_analysis",
        required_skill="root_cause_analysis",
        required_permissions=["config:read", "evidence:receive"],
    )
    assert pick2.selected is not None and pick2.selected.agent_id == "ConfigAnalyst"
