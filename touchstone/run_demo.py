"""CLI runner for a single seeded TouchStone incident demo.

Auto-uses Gemini/OpenAI from .env when configured, with automatic rule-based fallback.

Usage:
    .venv/bin/python -m touchstone.run_demo --seed 42
    .venv/bin/python -m touchstone.run_demo --seed 42 --no-cause
    .venv/bin/python -m touchstone.run_demo --seed 42 --rule-based
"""

from __future__ import annotations

import argparse

from touchstone.agents import llm
from touchstone.orchestrator import Orchestrator
from touchstone.registry import Registry, seed_default_roster
from touchstone.store import Store


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a single seeded TouchStone incident demo.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic incident seed.")
    parser.add_argument("--no-cause", action="store_true", help="Force an incident with no config cause.")
    parser.add_argument("--llm", action="store_true", help="Explicitly enable LLM (default when .env key is set).")
    parser.add_argument("--rule-based", action="store_true", help="Force deterministic rule-based agents.")
    parser.add_argument("--runs", type=int, default=1, help="Number of consecutive incidents to run.")
    args = parser.parse_args()

    use_llm = False if args.rule_based else (True if args.llm else llm.llm_available())
    engine_label = llm.llm_provider_name() if use_llm else "rule-based"

    store = Store(":memory:")
    registry = Registry(store)
    seed_default_roster(registry)
    orch = Orchestrator(store, registry)

    print(f"TouchStone Demo | Engine: {engine_label}")
    print("-" * 72)

    for i in range(args.runs):
        seed = args.seed + i
        force_no = True if args.no_cause else False
        res = orch.run_incident_job(seed=seed, force_no_cause=force_no, use_llm=use_llm)
        print(f"Job: {res.job_id} | seed={seed} | status={res.status.upper()}")
        print(f"  Summary: {res.summary}")
        if res.score_deltas:
            for d in res.score_deltas:
                print(
                    f"  Score delta: {d['agent_id']} [{d['outcome']}] "
                    f"{d['before']:.2f} -> {d['after']:.2f}"
                )
        for ev in store.get_job_events(res.job_id):
            if ev["event_type"] in (
                "discovery_selected",
                "logscout_evidence",
                "audit_evidence_passed",
                "audit_evidence_failed",
                "rollback_audit_passed",
                "rollback_audit_failed",
                "analyst_declined",
            ):
                eng = (ev.get("details") or {}).get("engine")
                eng_suffix = f" [engine={eng}]" if eng else ""
                print(f"  - [{ev['event_type']}] {ev['message']}{eng_suffix}")
        print("-" * 72)

    print("Final agent profiles:")
    for p in registry.list_profiles():
        score_str = f"{p.score:.2f}" if p.is_scored else "unscored"
        print(
            f"  {p.agent_id:16s} status={p.status:8s} score={score_str:8s} "
            f"(P={p.passes}, F={p.failures}, D={p.declines}) perms={list(p.permissions)}"
        )


if __name__ == "__main__":
    main()
