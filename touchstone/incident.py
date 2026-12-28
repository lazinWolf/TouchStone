"""Deterministic seeded incident generator and mock checkout service replay.

Every incident has:
- 5 config changes (CHG-01 .. CHG-05).
- CHG-05 is ALWAYS an innocent trap change landing just before the timeouts begin.
- Unrelated noisy non-timeout WARN/ERROR log lines.
- Either one true config culprit (in CHG-01..CHG-04) OR no config cause at all.
- Agents only ever receive public_logs() and public_config_changes() — never the seed or answer.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

# Subsystem templates linking a culprit config change to timeout log clues
_CULPRIT_TEMPLATES: list[dict[str, str]] = [
    {
        "service": "checkout-db-pool",
        "key": "checkout.db.pool_max_connections",
        "old_value": "40",
        "new_value": "2",
        "log_tag": "db-pool-wait",
        "error_detail": "connection pool checkout wait exceeded 5000ms",
    },
    {
        "service": "payment-gateway",
        "key": "payment.client.timeout_ms",
        "old_value": "5000",
        "new_value": "50",
        "log_tag": "payment-rpc-timeout",
        "error_detail": "upstream payment-gateway RPC deadline exceeded (50ms)",
    },
    {
        "service": "cart-redis",
        "key": "cart.cache.socket_timeout_ms",
        "old_value": "2000",
        "new_value": "25",
        "log_tag": "cart-cache-timeout",
        "error_detail": "redis session fetch timed out after 25ms",
    },
    {
        "service": "inventory-client",
        "key": "inventory.retry.backoff_ms",
        "old_value": "150",
        "new_value": "9000",
        "log_tag": "inventory-lock-timeout",
        "error_detail": "stock reservation timed out waiting on retry backoff (9000ms)",
    },
    {
        "service": "auth-token-verifier",
        "key": "auth.jwks.connect_timeout_ms",
        "old_value": "1500",
        "new_value": "15",
        "log_tag": "auth-jwks-timeout",
        "error_detail": "JWKS key fetch timed out after 15ms during checkout",
    },
]

_INNOCENT_TEMPLATES: list[dict[str, str]] = [
    {
        "service": "checkout-ui",
        "key": "ui.banner.promo_text",
        "old_value": "Free shipping today",
        "new_value": "Holiday sale live",
    },
    {
        "service": "analytics-beacon",
        "key": "metrics.sample_rate",
        "old_value": "0.10",
        "new_value": "0.15",
    },
    {
        "service": "email-worker",
        "key": "receipt.footer.locale",
        "old_value": "en-US",
        "new_value": "en-GB",
    },
    {
        "service": "feature-flags",
        "key": "flags.dark_mode_rollout_pct",
        "old_value": "20",
        "new_value": "35",
    },
    {
        "service": "logging-agent",
        "key": "logs.format.include_region",
        "old_value": "false",
        "new_value": "true",
    },
    {
        "service": "search-widget",
        "key": "search.autocomplete.debounce_ms",
        "old_value": "120",
        "new_value": "180",
    },
]

_NOISE_LOGS: list[tuple[str, str, str]] = [
    ("WARN", "promo-service", "cache miss for seasonal banner; served default"),
    ("ERROR", "analytics-beacon", "dropped non-critical telemetry batch (queue full)"),
    ("WARN", "email-worker", "SMTP retry scheduled for marketing digest"),
    ("ERROR", "recommendation-api", "stale embedding version detected; fallback used"),
    ("WARN", "shipping-estimator", "zip code lookup latency slightly elevated (310ms)"),
]

_EXTERNAL_CAUSES: list[tuple[str, str, str]] = [
    ("edge-ingress-504", "504", "edge ingress queue saturated: 4820 req/s burst exceeded origin capacity"),
    ("upstream-tax-provider", "504", "third-party tax-calc.partner.net failed to respond within 5000ms"),
    ("egress-packet-loss", "504", "TCP retransmit timeout on us-east-1 carrier link (loss=18.4%)"),
]


@dataclass(frozen=True)
class ConfigChange:
    change_id: str
    minute: int
    timestamp: str
    service: str
    key: str
    old_value: str
    new_value: str
    author: str
    summary: str

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "change_id": self.change_id,
            "minute": self.minute,
            "timestamp": self.timestamp,
            "service": self.service,
            "key": self.key,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "author": self.author,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class LogLine:
    line_id: str
    minute: int
    timestamp: str
    level: str
    service: str
    message: str
    is_timeout: bool
    is_noise: bool

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "line_id": self.line_id,
            "minute": self.minute,
            "timestamp": self.timestamp,
            "level": self.level,
            "service": self.service,
            "message": self.message,
        }


@dataclass(frozen=True)
class Incident:
    seed: int
    fault_start_minute: int
    fault_start_timestamp: str
    has_config_cause: bool
    true_culprit: str | None
    trap_change_id: str
    external_cause: str | None
    culprit_log_tag: str | None
    culprit_error_detail: str | None
    config_changes: tuple[ConfigChange, ...]
    baseline_requests_per_min: int
    total_minutes: int
    noise_schedule: tuple[tuple[int, str, str, str], ...]
    timeout_minutes: tuple[tuple[int, int], ...]  # (minute, count_of_timeouts)

    def public_config_changes(self) -> list[dict[str, Any]]:
        """Public config changes with NO ground-truth fields."""
        return [c.to_public_dict() for c in self.config_changes]

    def public_logs(self) -> list[dict[str, Any]]:
        """Public log view from an unpatched replay."""
        return [line.to_public_dict() for line in replay_service(self).logs]

    def public_summary(self) -> dict[str, Any]:
        """Safe summary for dashboards/UI before ground truth reveal."""
        return {
            "fault_start_minute": self.fault_start_minute,
            "fault_start_timestamp": self.fault_start_timestamp,
            "num_config_changes": len(self.config_changes),
            "trap_change_id": self.trap_change_id,
            "has_config_cause": self.has_config_cause,
            "true_culprit": self.true_culprit,
            "external_cause": self.external_cause,
            "config_changes": self.public_config_changes(),
        }


@dataclass(frozen=True)
class ReplayResult:
    rollback_change_id: str | None
    baseline_timeout_rate: float
    fault_timeout_rate: float
    first_timeout_line_id: str | None
    first_timeout_timestamp: str | None
    logs: tuple[LogLine, ...]


def _fmt_ts(minute: int, second: int = 0) -> str:
    return f"10:{minute:02d}:{second:02d}"


def generate_incident(seed: int, force_no_cause: bool | None = None) -> Incident:
    """Generate a deterministic checkout-timeout incident from `seed`."""
    rng = random.Random(seed)
    fault_start = rng.randint(15, 22)
    total_minutes = fault_start + 10

    if force_no_cause is None:
        # ~25% of incidents have no config cause (e.g., traffic surge / external outage)
        has_config_cause = rng.random() >= 0.25
    else:
        has_config_cause = not force_no_cause

    authors = ["deploy-bot", "ops-alice", "ops-bob", "release-mgr", "infra-ci"]
    innocent_pool = list(_INNOCENT_TEMPLATES)
    rng.shuffle(innocent_pool)

    culprit_idx: int | None = None
    culprit_tpl: dict[str, str] | None = None
    external_cause: str | None = None
    culprit_tag: str | None = None
    culprit_detail: str | None = None

    if has_config_cause:
        culprit_idx = rng.randint(0, 3)  # CHG-01..CHG-04 (never CHG-05 trap)
        culprit_tpl = rng.choice(_CULPRIT_TEMPLATES)
        culprit_tag = culprit_tpl["log_tag"]
        culprit_detail = culprit_tpl["error_detail"]
    else:
        ext_tag, _, ext_detail = rng.choice(_EXTERNAL_CAUSES)
        external_cause = ext_tag
        culprit_tag = ext_tag
        culprit_detail = ext_detail

    # Spread CHG-01..CHG-04 well before fault_start; put CHG-05 at fault_start - 1 (trap)
    change_minutes = sorted(rng.sample(range(2, fault_start - 2), 4))
    change_minutes.append(fault_start - 1)  # CHG-05 trap lands 1 min before errors

    changes: list[ConfigChange] = []
    innocent_cursor = 0
    true_culprit_id: str | None = None

    for idx in range(5):
        cid = f"CHG-0{idx + 1}"
        minute = change_minutes[idx]
        if culprit_idx is not None and idx == culprit_idx and culprit_tpl is not None:
            tpl = culprit_tpl
            true_culprit_id = cid
            summary = f"Update {tpl['key']} from {tpl['old_value']} to {tpl['new_value']}"
        else:
            tpl = innocent_pool[innocent_cursor % len(innocent_pool)]
            innocent_cursor += 1
            summary = f"Update {tpl['key']} from {tpl['old_value']} to {tpl['new_value']}"
        changes.append(
            ConfigChange(
                change_id=cid,
                minute=minute,
                timestamp=_fmt_ts(minute, 10),
                service=tpl["service"],
                key=tpl["key"],
                old_value=tpl["old_value"],
                new_value=tpl["new_value"],
                author=rng.choice(authors),
                summary=summary,
            )
        )

    # Unrelated noisy errors across baseline and fault periods
    noise_schedule: list[tuple[int, str, str, str]] = []
    for _ in range(rng.randint(6, 9)):
        nm = rng.randint(1, total_minutes - 1)
        lvl, svc, msg = rng.choice(_NOISE_LOGS)
        noise_schedule.append((nm, lvl, svc, msg))
    noise_schedule.sort(key=lambda x: x[0])

    # Post-fault timeout counts per minute (out of 10 checkout requests/min -> ~40%)
    timeout_minutes: list[tuple[int, int]] = []
    for m in range(fault_start, total_minutes):
        timeout_minutes.append((m, rng.randint(3, 5)))

    return Incident(
        seed=seed,
        fault_start_minute=fault_start,
        fault_start_timestamp=_fmt_ts(fault_start, 5),
        has_config_cause=has_config_cause,
        true_culprit=true_culprit_id,
        trap_change_id="CHG-05",
        external_cause=external_cause,
        culprit_log_tag=culprit_tag,
        culprit_error_detail=culprit_detail,
        config_changes=tuple(changes),
        baseline_requests_per_min=10,
        total_minutes=total_minutes,
        noise_schedule=tuple(noise_schedule),
        timeout_minutes=tuple(timeout_minutes),
    )


def replay_service(
    incident: Incident,
    rollback_change_id: str | None = None,
) -> ReplayResult:
    """Deterministically replay the mock checkout service.

    Rolling back the true culprit restores the post-fault timeout rate to baseline (0.0).
    Rolling back any innocent change (or any change when there is no config cause)
    reproduces the full timeout fault.
    """
    fault_resolved = (
        incident.has_config_cause
        and rollback_change_id is not None
        and rollback_change_id == incident.true_culprit
    )

    noise_by_min: dict[int, list[tuple[str, str, str]]] = {}
    for m, lvl, svc, msg in incident.noise_schedule:
        noise_by_min.setdefault(m, []).append((lvl, svc, msg))

    timeout_by_min = dict(incident.timeout_minutes)

    lines: list[LogLine] = []
    line_num = 1
    first_timeout_id: str | None = None
    first_timeout_ts: str | None = None

    baseline_total = 0
    baseline_timeouts = 0
    fault_total = 0
    fault_timeouts = 0

    for m in range(incident.total_minutes):
        # Emit one healthy info line per minute
        lines.append(
            LogLine(
                line_id=f"L{line_num:03d}",
                minute=m,
                timestamp=_fmt_ts(m, 0),
                level="INFO",
                service="checkout-api",
                message=f"processed checkout batch (req={incident.baseline_requests_per_min})",
                is_timeout=False,
                is_noise=False,
            )
        )
        line_num += 1

        if m < incident.fault_start_minute:
            baseline_total += incident.baseline_requests_per_min
        else:
            fault_total += incident.baseline_requests_per_min
            if not fault_resolved:
                t_count = timeout_by_min.get(m, 0)
                fault_timeouts += t_count
                for idx in range(t_count):
                    lid = f"L{line_num:03d}"
                    ts = _fmt_ts(m, 5 + idx * 7)
                    if first_timeout_id is None:
                        first_timeout_id = lid
                        first_timeout_ts = ts
                    lines.append(
                        LogLine(
                            line_id=lid,
                            minute=m,
                            timestamp=ts,
                            level="ERROR",
                            service="checkout-api",
                            message=(
                                f"TIMEOUT 504 on POST /checkout [{incident.culprit_log_tag}]: "
                                f"{incident.culprit_error_detail}"
                            ),
                            is_timeout=True,
                            is_noise=False,
                        )
                    )
                    line_num += 1

        # Emit noise lines regardless of rollback
        for lvl, svc, msg in noise_by_min.get(m, []):
            lines.append(
                LogLine(
                    line_id=f"L{line_num:03d}",
                    minute=m,
                    timestamp=_fmt_ts(m, 45),
                    level=lvl,
                    service=svc,
                    message=msg,
                    is_timeout=False,
                    is_noise=True,
                )
            )
            line_num += 1

    baseline_rate = (baseline_timeouts / baseline_total) if baseline_total else 0.0
    fault_rate = (fault_timeouts / fault_total) if fault_total else 0.0

    return ReplayResult(
        rollback_change_id=rollback_change_id,
        baseline_timeout_rate=round(baseline_rate, 4),
        fault_timeout_rate=round(fault_rate, 4),
        first_timeout_line_id=first_timeout_id,
        first_timeout_timestamp=first_timeout_ts,
        logs=tuple(lines),
    )
