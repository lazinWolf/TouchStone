"""Permission-checked, record-based agent discovery.

Exact rules from TouchStone.md:
1. Exclude agents lacking the skill or permissions, stopped, stopped/unapproved owner,
   or already tried on this job.
2. If an eligible newcomer is waiting, give it an audited trial (passes < 2, failures == 0,
   owner has no failed agent). Earliest registered goes first.
3. Otherwise pick the highest score >= HIRING_BAR (0.75). Break ties by fewer declines,
   then more verified reviews from past hirers, then earliest registered.
4. If nobody is left, return None (escalate to a human).

Every considered agent and exclusion/selection rule is logged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

from touchstone import trust
from touchstone.registry import AgentProfile, Registry
from touchstone.store import Store


@dataclass(frozen=True)
class DiscoveryDecision:
    selected: AgentProfile | None
    reason: str
    considered_count: int
    excluded_count: int


class Discovery:
    """Selects agents solely by permissions and verified track records."""

    def __init__(self, store: Store, registry: Registry) -> None:
        self.store = store
        self.registry = registry

    def select_agent(
        self,
        *,
        job_id: str,
        step: str,
        required_skill: str,
        required_permissions: Sequence[str],
        exclude_agent_ids: Iterable[str] = (),
        hiring_bar: float | None = None,
    ) -> DiscoveryDecision:
        bar = trust.HIRING_BAR if hiring_bar is None else hiring_bar
        excluded_ids = set(exclude_agent_ids)
        req_perms = list(required_permissions)

        profiles = self.registry.list_profiles()
        eligible_newcomers: list[AgentProfile] = []
        eligible_proven: list[AgentProfile] = []
        excluded_count = 0

        for p in profiles:
            # Skip non-scored trusted system components (e.g., EvidenceAuditor) for worker roles
            if not p.is_scored and required_skill != "audit_replay":
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule="non_worker_auditor",
                    score=p.score,
                )
                excluded_count += 1
                continue

            if p.agent_id in excluded_ids:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule="already_tried_on_job",
                    score=p.score,
                )
                excluded_count += 1
                continue

            if required_skill not in p.skills:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule=f"missing_skill:{required_skill}",
                    score=p.score,
                )
                excluded_count += 1
                continue

            missing_perms = [perm for perm in req_perms if perm not in p.permissions]
            if missing_perms:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule=f"missing_permissions:{','.join(missing_perms)}",
                    score=p.score,
                )
                excluded_count += 1
                continue

            if not p.owner_approved:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule="owner_not_approved",
                    score=p.score,
                )
                excluded_count += 1
                continue

            if p.owner_stopped:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule="owner_stopped",
                    score=p.score,
                )
                excluded_count += 1
                continue

            if p.is_stopped:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=p.agent_id,
                    decision="excluded",
                    rule="agent_stopped",
                    score=p.score,
                )
                excluded_count += 1
                continue

            # Rule 2: Newcomer trial eligibility
            if trust.is_eligible_newcomer(
                p.passes,
                p.failures,
                owner_has_failed_agent=p.owner_has_failed_agent,
            ):
                eligible_newcomers.append(p)
                continue

            # Rule 3: Proven agent >= hiring bar
            if p.score_raw >= bar:
                eligible_proven.append(p)
                continue

            # Below bar or tainted owner with <2 passes
            rule = (
                "owner_has_failed_agent"
                if (p.passes < trust.NEWCOMER_MAX_PASSES and p.failures == 0 and p.owner_has_failed_agent)
                else f"score_below_bar:{p.score:.2f}<{bar:.2f}"
            )
            self.store.record_discovery(
                job_id=job_id,
                step=step,
                required_skill=required_skill,
                required_permissions=req_perms,
                candidate_agent_id=p.agent_id,
                decision="excluded",
                rule=rule,
                score=p.score,
            )
            excluded_count += 1

        chosen: AgentProfile | None = None
        chosen_rule = ""

        if eligible_newcomers:
            eligible_newcomers.sort(key=lambda a: a.registered_seq)
            chosen = eligible_newcomers[0]
            chosen_rule = "newcomer_trial_earliest_registered"
            for other in eligible_newcomers[1:]:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=other.agent_id,
                    decision="not_chosen",
                    rule="later_newcomer_in_queue",
                    score=other.score,
                )
            for other in eligible_proven:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=other.agent_id,
                    decision="not_chosen",
                    rule="deferred_for_newcomer_trial",
                    score=other.score,
                )
        elif eligible_proven:
            eligible_proven.sort(
                key=lambda a: (-a.score_raw, a.declines, -a.verified_reviews, a.registered_seq)
            )
            chosen = eligible_proven[0]
            chosen_rule = (
                f"proven_top_ranked(score={chosen.score:.2f},declines={chosen.declines},"
                f"reviews={chosen.verified_reviews})"
            )
            for other in eligible_proven[1:]:
                self.store.record_discovery(
                    job_id=job_id,
                    step=step,
                    required_skill=required_skill,
                    required_permissions=req_perms,
                    candidate_agent_id=other.agent_id,
                    decision="not_chosen",
                    rule="outranked_by_score_or_tiebreak",
                    score=other.score,
                )

        if chosen is not None:
            self.store.record_discovery(
                job_id=job_id,
                step=step,
                required_skill=required_skill,
                required_permissions=req_perms,
                candidate_agent_id=chosen.agent_id,
                decision="selected",
                rule=chosen_rule,
                score=chosen.score,
            )
            self.store.log_event(
                "discovery_selected",
                f"Selected {chosen.agent_id} for {step} ({chosen_rule})",
                job_id=job_id,
                actor_id="Discovery",
                target_id=chosen.agent_id,
                severity="info",
                details={
                    "step": step,
                    "skill": required_skill,
                    "permissions": req_perms,
                    "rule": chosen_rule,
                    "score": chosen.score,
                },
            )
            return DiscoveryDecision(
                selected=chosen,
                reason=chosen_rule,
                considered_count=len(profiles),
                excluded_count=excluded_count,
            )

        self.store.log_event(
            "discovery_escalated",
            f"No eligible agent left for {step} (skill={required_skill}); escalating to human",
            job_id=job_id,
            actor_id="Discovery",
            severity="warn",
            details={"step": step, "skill": required_skill, "permissions": req_perms},
        )
        return DiscoveryDecision(
            selected=None,
            reason="no_eligible_agent_escalate_to_human",
            considered_count=len(profiles),
            excluded_count=excluded_count,
        )
