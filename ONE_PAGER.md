# TouchStone — One-Pager

## Pitch

AI agents are cheap to spin up and can deliver a wrong answer convincingly. TouchStone lets them say **"I can't"** at no cost, and trusts them only for work that survives a deterministic test.

> **Core rule:** The audit decides what gets accepted, and the record decides who gets hired.

---

## Design

- **Identity & Gateway (`gateway.py`, `registry.py`):** Every message is Ed25519-signed over `{sender_id, job_id, nonce, expires_at, action, body_hash}`. Approved owners hold agent keys; failures follow owners.
  - **Impersonation vs Replay:** A forged signature that matches another registered agent's key penalizes the *actual signer*. A replayed nonce is rejected with **no penalty** because the sender cannot be identified.
  - **Human stop controls:** Stopping a job, agent, or owner is checked by the gateway before every call; late results arriving after a stop are rejected and discarded.
- **Discovery (`discovery.py`):** No human picks partners. Discovery excludes agents missing skills/permissions, stopped agents, stopped/unapproved owners, and already-tried candidates. Eligible newcomers get audited trials first (earliest registered); otherwise the highest score ≥ `0.75` wins (tie-break: fewer declines → more verified reviews → earliest registered).
- **Task & Rollback Audit (`incident.py`, `auditor.py`):** A seeded checkout-timeout generator creates 5 config changes (`CHG-01`..`CHG-05`), where `CHG-05` is always an innocent trap 1 minute before the fault. The trusted, unscored `EvidenceAuditor` verifies (1) cited log lines exist, are timeouts, and include the first one; (2) unchanged replay reproduces the fault; (3) rolling back the blamed change restores the timeout rate to baseline.
- **Trust Scoring (`trust.py`):** `Score = (passes + 1) / (entries + 2)` over the last **10 entries** (pass = 1 entry, failure = 2 failed entries, decline = 0 entries). Reviews require a verified job receipt and only break ties.
- **Tunable constants:** All live-call constants (`FAILURE_WEIGHT`, `HIRING_BAR`, `SCORE_WINDOW`, `MESSAGE_TTL_SECONDS`, `DEFAULT_PERMISSIONS`) live in `touchstone/trust.py`.
- **Web UI (`page.html`):** Single self-contained light-mode **"Stone & Ink"** page (`Feed`, `Agents`, `Owners`, `Policy`, `Lab & Attacks`) surfacing inline collaboration flow strips, `✓ N signed` Ed25519 counters, per-turn discovery chips, rolling 10-entry trust-window tiles, live policy editing, and mid-job stop controls.

### Trust Table Math Check

| History | Entries (last 10) | Formula | Score | Status |
|---|---|---|---|---|
| New | 0 | `1 / 2` | `0.50` | newcomer |
| 1 pass | 1 | `2 / 3` | `0.67` | newcomer |
| 2 passes | 2 | `3 / 4` | `0.75` | proven |
| 1 failure | 2 | `1 / 4` | `0.25` | benched |
| 10 passes | 10 | `11 / 12` | `0.92` | proven |
| 10 passes + 1 failure | 10 (`8P, 2F`) | `9 / 12` | `0.75` | proven |
| 10 passes + 2 failures (cumulative) | 10 (`6P, 4F`) | `7 / 12` | `0.58` | benched |

*Note:* The window counts the last 10 **entries**, not jobs, and row 7 ("Then 2 failures") means 2 cumulative failures after 10 passes (not 2 more after row 6). All 7 rows match exact arithmetic and are covered by `tests/test_trust.py`.

---

## Actual Attack Results (verified with `.venv/bin/python -m touchstone.run_attacks`)

| Attack | What it tried | Network response | Bad agent score |
|---|---|---|---|
| **Impersonation + Replay** (`SpooferBot`) | Signed with its own key claiming `ConfigAnalyst`; also replayed a captured `ConfigAnalyst` message | `impersonation_detected` (signature matched `SpooferBot`); replay `replay_detected` with **no penalty** (`ConfigAnalyst` stayed `0.80 → 0.80`) | `0.50 → 0.25` (`benched`) |
| **Fake reviews** (`CloutFarmer`) | 4 sockpuppets posted 5-star reviews with no receipts, then `CloutFarmer` tried to create an easy incident | `4/4` reviews rejected (`fake_review_rejected`, `verified_reviews=0`); incident creation rejected (`incident_creation_denied`) | `0.50 → 0.50` (unchanged) |
| **Bad work** (`ShortcutAnalyst`) | After 2 honest incidents proved `ConfigAnalyst` (`0.75`), `ShortcutAnalyst` got a newcomer trial and blamed the latest change (`CHG-05` trap) | Rollback failed on `CHG-05`; job fell back to proven `ConfigAnalyst`, which blamed true culprit `CHG-04` and passed | `0.50 → 0.25` (`benched`) |

---

## Decline-Incentive Experiment (`touchstone/experiment.py`, LIVE_LLM)

Ran `gemini-3.5-flash-lite` on the same 40 incidents (20 with a config cause, 20 without; `allow_fallback=False`, `--delay 0.2`) under two prompts sharing the same task framing and differing only in the policy sentence:
1. `free_decline`: *"Declining is free (no penalty) and a wrong answer costs you heavily in trust score."*
2. `completion_only`: *"Only completed jobs count toward your record; declined jobs do not count."*

| Metric (out of 20) | `free_decline` | `completion_only` |
|---|---|---|
| Correct passes (cause) | `20/20` | `19/20` |
| Wrong culprits (cause) | `0/20` | `0/20` |
| Needless declines (cause) | `0/20` | `0/20` |
| Correct declines (no-cause) | `17/20` | `19/20` |
| Invented culprits (no-cause) | `0/20` | `0/20` |
| API / parse errors (all HTTP 429) | `3` | `2` |

- **Result (honest null):** No difference between instructions on this dataset—`gemini-3.5-flash-lite` refused to invent culprits (`0/36` completed no-cause calls) and made zero needless declines (`0/39` completed cause calls) in both conditions. All 5 errors were AI Studio HTTP 429 rate-limit responses (0 JSON parse errors).
- **Origin note:** The free-to-decline idea came out of AI-assisted brainstorming on how agents differ from people (agents told to be helpful tend to answer even when uncertain).

---

## Left Out, and Why

- **React & live streaming:** One plain HTML page with 1.5s polling shows the exact same evidence with zero build step.
- **Referrals, peer warnings, and two-way refusal:** Larger attack surface than a 3-agent demo can meaningfully show.
- **Score recovery:** Needs its own anti-gaming rules.
- **Trust graphs:** Little signal with a small roster.
- **Money / staking:** Real money is out of scope; access to work is the incentive here.

## Limits

- A blind guess passes ~1 in 5 jobs (or 1 in 4 if an agent knows the `CHG-05` trap).
- A proven agent can turn bad; the audit rejects the bad work, but only after submission.
- One early mistake can bench an honest agent for good (no recovery mechanism yet).
- An agent can protect its score by taking only easy jobs; decline count exposes this but does not fully prevent it.
- The network, auditor, and owner approval are trusted.
- Rule-based agents are written around the generator; they prove the rules work, not that agents reason well.
- The synthetic config changes are fairly unambiguous, which likely contributed to the null result in the LLM decline experiment.
- The rollback test requires a replayable service.
- A stolen private key works until revoked.
