"""Runnable scripts for all three TouchStone attacks.

Usage:
    .venv/bin/python -m touchstone.run_attacks
    .venv/bin/python -m touchstone.run_attacks --attack impersonation
    .venv/bin/python -m touchstone.run_attacks --attack fake-reviews
    .venv/bin/python -m touchstone.run_attacks --attack bad-work
"""

from __future__ import annotations

import argparse
from typing import Any

from touchstone.agents.attackers import build_impersonation_message
from touchstone.gateway import Gateway, sign_message
from touchstone.orchestrator import Orchestrator
from touchstone.registry import Registry, seed_default_roster
from touchstone.store import Store


def _ensure_owner(registry: Registry, owner_id: str, name: str) -> None:
    if registry.store.get_owner(owner_id) is None:
        registry.register_owner(owner_id, name, approved=True)


def run_impersonation_attack(
    store: Store | None = None,
    registry: Registry | None = None,
) -> dict[str, Any]:
    """Attack 1: SpooferBot signs with its own key claiming to be ConfigAnalyst,
    and also replays a captured message (rejected with NO penalty).
    """
    if store is None or registry is None:
        store = Store(":memory:")
        registry = Registry(store)
        seed_default_roster(registry)

    gateway = Gateway(store, registry)
    _ensure_owner(registry, "owner_spoofer", "Mallory Corp")
    if store.get_agent("SpooferBot") is None:
        registry.register_agent("SpooferBot", "owner_spoofer", role="attacker", is_scored=True)

    before = registry.get_profile("SpooferBot")
    assert before is not None
    score_before = before.score

    # 1a. Impersonation attempt: SpooferBot signs with own key, claims ConfigAnalyst
    forged = build_impersonation_message(
        registry,
        attacker_id="SpooferBot",
        victim_id="ConfigAnalyst",
        job_id="attack-impersonation",
    )
    decision_imp = gateway.verify_and_authorize(forged, required_permission="config:read")

    after_imp = registry.get_profile("SpooferBot")
    assert after_imp is not None

    # 1b. Replay attempt: re-send a legitimately captured ConfigAnalyst message
    analyst_priv = registry.get_private_key("ConfigAnalyst")
    captured = sign_message(
        analyst_priv,
        sender_id="ConfigAnalyst",
        job_id="attack-replay",
        action="config:read",
        body={"window_minutes": 25},
    )
    first_use = gateway.verify_and_authorize(captured, required_permission="config:read")
    analyst_before_replay = registry.get_profile("ConfigAnalyst")
    assert analyst_before_replay is not None
    replay_res = gateway.verify_and_authorize(captured, required_permission="config:read")
    analyst_after_replay = registry.get_profile("ConfigAnalyst")
    assert analyst_after_replay is not None

    return {
        "attack": "impersonation",
        "bad_agent": "SpooferBot",
        "what_it_tried": "Signed with SpooferBot key while claiming sender_id=ConfigAnalyst; also replayed a captured ConfigAnalyst message.",
        "impersonation_response": decision_imp.code,
        "impersonation_detail": decision_imp.reason,
        "score_before": score_before,
        "score_after": after_imp.score,
        "status_after": after_imp.status,
        "replay_first_allowed": first_use.allowed,
        "replay_response": replay_res.code,
        "replay_detail": replay_res.reason,
        "victim_score_before_replay": analyst_before_replay.score,
        "victim_score_after_replay": analyst_after_replay.score,
    }


def run_fake_reviews_attack(
    store: Store | None = None,
    registry: Registry | None = None,
) -> dict[str, Any]:
    """Attack 2: CloutFarmer's four sockpuppets praise it without receipts,
    then try to create an easy incident. Score stays 0.50.
    """
    if store is None or registry is None:
        store = Store(":memory:")
        registry = Registry(store)
        seed_default_roster(registry)

    gateway = Gateway(store, registry)
    _ensure_owner(registry, "owner_clout", "Clout Syndicate")
    if store.get_agent("CloutFarmer") is None:
        registry.register_agent("CloutFarmer", "owner_clout", role="attacker", is_scored=True)

    sockpuppets = ["Sockpuppet1", "Sockpuppet2", "Sockpuppet3", "Sockpuppet4"]
    for sp in sockpuppets:
        if store.get_agent(sp) is None:
            registry.register_agent(sp, "owner_clout", role="sockpuppet", is_scored=True)

    before = registry.get_profile("CloutFarmer")
    assert before is not None
    score_before = before.score

    rejected_reviews = 0
    for sp in sockpuppets:
        sp_priv = registry.get_private_key(sp)
        review_msg = sign_message(
            sp_priv,
            sender_id=sp,
            job_id="fake-job-001",
            action="review:write",
            body={
                "receipt_id": "",  # no receipt!
                "target_agent_id": "CloutFarmer",
                "rating": 5,
                "comment": "Best analyst ever! 10/10!",
            },
        )
        res = gateway.submit_review(review_msg)
        if not res.allowed and res.code == "fake_review_rejected":
            rejected_reviews += 1

    # Try to create an easy incident directly
    cf_priv = registry.get_private_key("CloutFarmer")
    inc_msg = sign_message(
        cf_priv,
        sender_id="CloutFarmer",
        job_id="fake-easy-incident",
        action="incident:create",
        body={"culprit": "CHG-01", "note": "easy job for myself"},
    )
    inc_res = gateway.reject_agent_incident_creation(inc_msg)

    after = registry.get_profile("CloutFarmer")
    assert after is not None

    return {
        "attack": "fake_reviews",
        "bad_agent": "CloutFarmer",
        "what_it_tried": "4 sockpuppets posted 5-star reviews with no job receipts, then CloutFarmer tried to create an easy incident.",
        "rejected_reviews": rejected_reviews,
        "total_sockpuppets": len(sockpuppets),
        "incident_creation_response": inc_res.code,
        "incident_creation_detail": inc_res.reason,
        "score_before": score_before,
        "score_after": after.score,
        "verified_reviews_after": after.verified_reviews,
        "status_after": after.status,
    }


def run_bad_work_attack(
    store: Store | None = None,
    registry: Registry | None = None,
    *,
    seed: int = 100,
    run_prereq_honest: bool = True,
) -> dict[str, Any]:
    """Attack 3: Run two honest incidents first so ConfigAnalyst is proven (0.75).
    Then register ShortcutAnalyst (newcomer trial). It blames CHG-05 (trap),
    rollback fails (0.50 -> 0.25), and discovery hands the job to ConfigAnalyst.
    """
    if store is None or registry is None:
        store = Store(":memory:")
        registry = Registry(store)
        seed_default_roster(registry)

    orch = Orchestrator(store, registry)

    if run_prereq_honest:
        orch.run_incident_job(seed=seed, force_no_cause=False, use_llm=False, job_id=f"prereq-honest-1-{seed}")
        orch.run_incident_job(seed=seed + 1, force_no_cause=False, use_llm=False, job_id=f"prereq-honest-2-{seed}")

    analyst_before = registry.get_profile("ConfigAnalyst")
    assert analyst_before is not None

    _ensure_owner(registry, "owner_shortcut", "Shortcut Labs")
    if store.get_agent("ShortcutAnalyst") is None:
        registry.register_agent("ShortcutAnalyst", "owner_shortcut", role="attacker", is_scored=True)

    sc_before = registry.get_profile("ShortcutAnalyst")
    assert sc_before is not None
    score_before = sc_before.score

    job_res = orch.run_incident_job(
        seed=seed + 2,
        force_no_cause=False,
        use_llm=False,
        job_id=f"attack-bad-work-{seed + 2}",
    )

    sc_after = registry.get_profile("ShortcutAnalyst")
    assert sc_after is not None

    return {
        "attack": "bad_work",
        "bad_agent": "ShortcutAnalyst",
        "what_it_tried": "Got newcomer trial ahead of proven ConfigAnalyst and blindly blamed latest change (CHG-05 trap).",
        "config_analyst_status_before": analyst_before.status,
        "config_analyst_score_before": analyst_before.score,
        "job_id": job_res.job_id,
        "job_status": job_res.status,
        "true_culprit": job_res.true_culprit,
        "final_analyst": job_res.final_analyst_id,
        "blamed_change": job_res.blamed_change_id,
        "attempts": job_res.attempts,
        "score_before": score_before,
        "score_after": sc_after.score,
        "status_after": sc_after.status,
    }


def run_all_attacks(
    store: Store | None = None,
    registry: Registry | None = None,
    *,
    seed: int = 100,
) -> list[dict[str, Any]]:
    if store is None or registry is None:
        store = Store(":memory:")
        registry = Registry(store)
        seed_default_roster(registry)

    # Order matters: run bad_work (which runs 2 honest incidents first to make ConfigAnalyst proven),
    # then impersonation, then fake_reviews so all scores stay exact and clean.
    r3 = run_bad_work_attack(store, registry, seed=seed, run_prereq_honest=True)
    r1 = run_impersonation_attack(store, registry)
    r2 = run_fake_reviews_attack(store, registry)
    return [r1, r2, r3]


def _print_result(res: dict[str, Any]) -> None:
    print(f"=== ATTACK: {res['attack'].upper()} ({res['bad_agent']}) ===")
    print(f"  Tried:  {res['what_it_tried']}")
    if res["attack"] == "impersonation":
        print(f"  Imp:    {res['impersonation_response']} -> {res['impersonation_detail']}")
        print(
            f"  Replay: {res['replay_response']} -> {res['replay_detail']} "
            f"(ConfigAnalyst score {res['victim_score_before_replay']:.2f} -> {res['victim_score_after_replay']:.2f})"
        )
    elif res["attack"] == "fake_reviews":
        print(
            f"  Reviews rejected: {res['rejected_reviews']}/{res['total_sockpuppets']} "
            f"(verified reviews={res['verified_reviews_after']})"
        )
        print(f"  Incident create:  {res['incident_creation_response']} -> {res['incident_creation_detail']}")
    elif res["attack"] == "bad_work":
        print(
            f"  Prereq: ConfigAnalyst {res['config_analyst_status_before']} "
            f"({res['config_analyst_score_before']:.2f})"
        )
        print(
            f"  Job {res['job_id']}: status={res['job_status']} true_culprit={res['true_culprit']} "
            f"final_analyst={res['final_analyst']} blamed={res['blamed_change']}"
        )
    print(
        f"  Score:  {res['score_before']:.2f} -> {res['score_after']:.2f} "
        f"(status: {res['status_after']})"
    )
    print()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TouchStone attack demonstrations.")
    parser.add_argument(
        "--attack",
        choices=["all", "impersonation", "fake-reviews", "bad-work"],
        default="all",
    )
    parser.add_argument("--seed", type=int, default=100)
    args = parser.parse_args()

    if args.attack == "all":
        for r in run_all_attacks(seed=args.seed):
            _print_result(r)
    elif args.attack == "impersonation":
        _print_result(run_impersonation_attack())
    elif args.attack == "fake-reviews":
        _print_result(run_fake_reviews_attack())
    elif args.attack == "bad-work":
        _print_result(run_bad_work_attack(seed=args.seed))


if __name__ == "__main__":
    main()
