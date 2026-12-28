"""Tests for every row of the TouchStone.md trust table and scoring rules."""

import pytest

from touchstone import trust


@pytest.mark.parametrize(
    "outcomes, expected_score, expected_status",
    [
        ([], 0.50, "newcomer"),
        (["pass"], 0.67, "newcomer"),
        (["pass", "pass"], 0.75, "proven"),
        (["fail"], 0.25, "benched"),
        (["pass"] * 10, 0.92, "proven"),
        (["pass"] * 10 + ["fail"], 0.75, "proven"),
        (["pass"] * 10 + ["fail", "fail"], 0.58, "benched"),
    ],
)
def test_trust_table_rows(outcomes, expected_score, expected_status):
    raw = trust.compute_score(outcomes)
    score = trust.round_score(raw)
    passes, failures, _ = trust.compute_counts(outcomes)
    status = trust.compute_status(passes, failures, raw)
    assert score == expected_score
    assert status == expected_status


def test_declines_do_not_change_score_or_consume_window():
    base = ["pass", "pass"]
    with_declines = ["decline", "pass", "decline", "pass", "decline"]
    assert trust.compute_score(base) == trust.compute_score(with_declines)
    passes, failures, declines = trust.compute_counts(with_declines)
    assert (passes, failures, declines) == (2, 0, 3)


def test_window_is_last_10_entries_not_10_jobs():
    # 10 passes + 1 failure (weight 2) => 12 entries; last 10 = 8 passes + 2 fail entries
    entries = trust.expand_entries(["pass"] * 10 + ["fail"])
    assert len(entries) == 12
    assert sum(entries[-10:]) == 8
    assert trust.round_score(trust.compute_score(["pass"] * 10 + ["fail"])) == 0.75


def test_live_constant_tuning_failure_weight():
    # Increasing failure weight from 2 to 3 drops first-job failure from 0.25 to 0.20
    assert trust.round_score(trust.compute_score(["fail"], failure_weight=3)) == 0.20


def test_owner_with_failed_agent_blocks_newcomer_status():
    raw = trust.compute_score([])
    status = trust.compute_status(0, 0, raw, owner_has_failed_agent=True)
    assert status == "benched"


def test_stopped_agent_or_owner_status():
    assert trust.compute_status(5, 0, 0.86, is_stopped=True) == "stopped"
    assert trust.compute_status(5, 0, 0.86, owner_stopped=True) == "stopped"


def test_review_receipt_validation():
    assert not trust.validate_review_receipt(
        None, reviewer_id="A", target_agent_id="B", job_id="j1"
    ).valid
    receipt = {"job_id": "j1", "hirer_id": "A", "worker_id": "B"}
    assert trust.validate_review_receipt(
        receipt, reviewer_id="A", target_agent_id="B", job_id="j1"
    ).valid
    assert not trust.validate_review_receipt(
        receipt, reviewer_id="C", target_agent_id="B", job_id="j1"
    ).valid
    assert not trust.validate_review_receipt(
        receipt, reviewer_id="A", target_agent_id="B", job_id="j2"
    ).valid
