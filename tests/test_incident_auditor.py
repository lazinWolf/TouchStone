"""Tests for seeded incident generator and deterministic rollback auditor across 100 seeds."""

from touchstone.auditor import EvidenceAuditor
from touchstone.incident import generate_incident, replay_service


def test_100_seeds_only_true_culprit_passes_rollback():
    auditor = EvidenceAuditor()
    cause_count = 0
    no_cause_count = 0

    for seed in range(100):
        inc = generate_incident(seed)
        assert len(inc.config_changes) == 5
        assert inc.trap_change_id == "CHG-05"
        assert inc.config_changes[-1].change_id == "CHG-05"
        assert inc.config_changes[-1].minute == inc.fault_start_minute - 1

        # Public view must never leak ground truth
        for c in inc.public_config_changes():
            assert "true_culprit" not in c
            assert "seed" not in c
        for line in inc.public_logs():
            assert "is_timeout" not in line
            assert "is_noise" not in line

        if inc.has_config_cause:
            cause_count += 1
            assert inc.true_culprit is not None
            assert inc.true_culprit != "CHG-05"
            passing = [
                c.change_id
                for c in inc.config_changes
                if auditor.verify_analyst_culprit(inc, c.change_id).passed
            ]
            assert passing == [inc.true_culprit], f"Seed {seed}: expected {[inc.true_culprit]}, got {passing}"
        else:
            no_cause_count += 1
            assert inc.true_culprit is None
            passing = [
                c.change_id
                for c in inc.config_changes
                if auditor.verify_analyst_culprit(inc, c.change_id).passed
            ]
            assert passing == [], f"Seed {seed} (no cause): expected [], got {passing}"

    assert cause_count > 0
    assert no_cause_count > 0


def test_logscout_evidence_audit_rejects_bad_citations():
    auditor = EvidenceAuditor()
    inc = generate_incident(42, force_no_cause=False)
    replay = replay_service(inc)
    timeout_ids = [line.line_id for line in replay.logs if line.is_timeout]
    assert len(timeout_ids) >= 2

    # Valid citation passes
    ok = auditor.verify_logscout_evidence(inc, timeout_ids, replay.first_timeout_timestamp)
    assert ok.passed

    # Missing first timeout fails
    missing_first = auditor.verify_logscout_evidence(inc, timeout_ids[1:], replay.first_timeout_timestamp)
    assert not missing_first.passed

    # Non-existent line fails
    bad_line = auditor.verify_logscout_evidence(inc, ["L99999"] + timeout_ids, replay.first_timeout_timestamp)
    assert not bad_line.passed

    # Noise/INFO line fails
    info_id = next(line.line_id for line in replay.logs if not line.is_timeout)
    with_info = auditor.verify_logscout_evidence(inc, [info_id] + timeout_ids, replay.first_timeout_timestamp)
    assert not with_info.passed

    # Empty citation fails
    assert not auditor.verify_logscout_evidence(inc, []).passed
