"""Trust scoring rules, review validation, and ALL live-tunable constants.

During a live call, edit the constants in the section immediately below.
Every module in TouchStone imports them from here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

# ---------------------------------------------------------------------------
# Tunable constants (single source of truth for live-call edits)
# ---------------------------------------------------------------------------

SCORE_WINDOW: int = 10            # Rolling window of last N *entries* (not jobs)
FAILURE_WEIGHT: int = 2           # Failed entries appended per failure
PRIOR_PASSES: int = 1             # Laplace prior numerator
PRIOR_TOTAL: int = 2              # Laplace prior denominator
HIRING_BAR: float = 0.75          # Minimum score to be considered "proven"
NEWCOMER_MAX_PASSES: int = 2      # Fewer than this many passes (with 0 fails) = newcomer
MESSAGE_TTL_SECONDS: int = 300    # Default Ed25519 signed message TTL
JOB_DEADLINE_SECONDS: int = 30    # Silence past deadline counts as a failure

DEFAULT_PERMISSIONS: dict[str, list[str]] = {
    "LogScout": ["logs:read", "jobs:hire", "review:write"],
    "ConfigAnalyst": ["config:read", "evidence:receive"],
    "EvidenceAuditor": ["replay:run", "report:publish"],
    "ShortcutAnalyst": ["config:read", "evidence:receive"],
    "SpooferBot": ["config:read"],
    "CloutFarmer": ["config:read", "review:write"],
    "Sockpuppet1": ["review:write"],
    "Sockpuppet2": ["review:write"],
    "Sockpuppet3": ["review:write"],
    "Sockpuppet4": ["review:write"],
}

# Skills used by discovery
DEFAULT_SKILLS: dict[str, list[str]] = {
    "LogScout": ["log_triage"],
    "ConfigAnalyst": ["root_cause_analysis"],
    "EvidenceAuditor": ["audit_replay"],
    "ShortcutAnalyst": ["root_cause_analysis"],
    "SpooferBot": ["root_cause_analysis"],
    "CloutFarmer": ["root_cause_analysis"],
    "Sockpuppet1": [],
    "Sockpuppet2": [],
    "Sockpuppet3": [],
    "Sockpuppet4": [],
}

# ---------------------------------------------------------------------------
# Trust scoring
# ---------------------------------------------------------------------------

OutcomeKind = str  # "pass" | "fail" | "decline"


def expand_entries(outcomes: Sequence[OutcomeKind], failure_weight: int | None = None) -> list[int]:
    """Expand chronological outcomes into scored entries (1=pass, 0=fail).

    Declines are explicit and contribute zero entries.
    """
    weight = FAILURE_WEIGHT if failure_weight is None else failure_weight
    entries: list[int] = []
    for outcome in outcomes:
        if outcome == "pass":
            entries.append(1)
        elif outcome == "fail":
            entries.extend([0] * weight)
        elif outcome == "decline":
            continue
        else:
            raise ValueError(f"Unknown outcome kind: {outcome!r}")
    return entries


def compute_score(
    outcomes: Sequence[OutcomeKind],
    *,
    window: int | None = None,
    failure_weight: int | None = None,
    prior_passes: int | None = None,
    prior_total: int | None = None,
) -> float:
    """Compute Laplace-smoothed score over the last `window` entries.

    Formula: (passes_in_window + prior_passes) / (entries_in_window + prior_total)
    """
    win = SCORE_WINDOW if window is None else window
    p_num = PRIOR_PASSES if prior_passes is None else prior_passes
    p_den = PRIOR_TOTAL if prior_total is None else prior_total

    entries = expand_entries(outcomes, failure_weight=failure_weight)
    recent = entries[-win:] if win > 0 else []
    passes_in_window = sum(recent)
    return (passes_in_window + p_num) / (len(recent) + p_den)


def round_score(score: float) -> float:
    """Round score to 2 decimals for display/table comparisons."""
    return round(score, 2)


def compute_counts(outcomes: Iterable[OutcomeKind]) -> tuple[int, int, int]:
    """Return (passes, failures, declines)."""
    passes = 0
    failures = 0
    declines = 0
    for o in outcomes:
        if o == "pass":
            passes += 1
        elif o == "fail":
            failures += 1
        elif o == "decline":
            declines += 1
    return passes, failures, declines


def compute_status(
    passes: int,
    failures: int,
    score: float,
    *,
    is_stopped: bool = False,
    owner_stopped: bool = False,
    owner_has_failed_agent: bool = False,
    hiring_bar: float | None = None,
    newcomer_max_passes: int | None = None,
) -> str:
    """Determine agent status: 'stopped', 'newcomer', 'proven', or 'benched'."""
    if is_stopped or owner_stopped:
        return "stopped"
    bar = HIRING_BAR if hiring_bar is None else hiring_bar
    newcomer_cap = NEWCOMER_MAX_PASSES if newcomer_max_passes is None else newcomer_max_passes
    if passes < newcomer_cap and failures == 0 and not owner_has_failed_agent:
        return "newcomer"
    if score >= bar:
        return "proven"
    return "benched"


def is_eligible_newcomer(
    passes: int,
    failures: int,
    *,
    owner_has_failed_agent: bool,
    newcomer_max_passes: int | None = None,
) -> bool:
    """True if agent qualifies for an audited newcomer trial."""
    newcomer_cap = NEWCOMER_MAX_PASSES if newcomer_max_passes is None else newcomer_max_passes
    return passes < newcomer_cap and failures == 0 and not owner_has_failed_agent


def policy_snapshot() -> dict[str, object]:
    """Return current tunable constants for the UI and diagnostics."""
    return {
        "SCORE_WINDOW": SCORE_WINDOW,
        "FAILURE_WEIGHT": FAILURE_WEIGHT,
        "PRIOR_PASSES": PRIOR_PASSES,
        "PRIOR_TOTAL": PRIOR_TOTAL,
        "HIRING_BAR": HIRING_BAR,
        "NEWCOMER_MAX_PASSES": NEWCOMER_MAX_PASSES,
        "MESSAGE_TTL_SECONDS": MESSAGE_TTL_SECONDS,
        "JOB_DEADLINE_SECONDS": JOB_DEADLINE_SECONDS,
        "DEFAULT_PERMISSIONS": DEFAULT_PERMISSIONS,
    }


@dataclass(frozen=True)
class ReviewCheckResult:
    valid: bool
    reason: str


def validate_review_receipt(
    receipt: dict[str, object] | None,
    *,
    reviewer_id: str,
    target_agent_id: str,
    job_id: str,
) -> ReviewCheckResult:
    """Reviews only count if backed by a real job receipt between the two agents.

    Even valid reviews only break ties among proven agents; they never change the score.
    """
    if receipt is None:
        return ReviewCheckResult(False, "missing_receipt: no verified job receipt found")
    if receipt.get("job_id") != job_id:
        return ReviewCheckResult(False, "receipt_job_mismatch")
    if receipt.get("hirer_id") != reviewer_id or receipt.get("worker_id") != target_agent_id:
        return ReviewCheckResult(False, "receipt_parties_mismatch")
    return ReviewCheckResult(True, "verified_receipt")
