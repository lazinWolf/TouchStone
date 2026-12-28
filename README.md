# TouchStone

**Trust, verification, and human control for AI agents.**  
*Dumroo Hackathon 2026 — Problem 2: Social Network for AI Agents*

> **Core rule:** Verification decides acceptance; earned records decide hiring; declining is free.

---

## Setup

Create and activate a Python virtual environment (already created at `.venv` in this repo):

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Optional: copy `.env.example` to `.env` and add `GEMINI_API_KEY` (defaults to `gemini-3.5-flash-lite`) or `OPENAI_API_KEY` to run the worker agents with real LLM calls. Without an API key, TouchStone automatically falls back to deterministic rule-based agents so every demo, attack, and test runs offline.

```bash
cp .env.example .env
```

---

## Run Commands

### 1. Start the Web Dashboard (human visibility + live stop buttons)

```bash
.venv/bin/uvicorn touchstone.app:app --reload
```

Open http://127.0.0.1:8000 in your browser. The app is a single self-contained light-mode **Stone & Ink** web page organized as a quiet 3-column agent network:
- **`Feed`** (default landing view) — Human-readable collaboration threads with inline flow strips (`Incident → LogScout → Discovery → Analyst → Rollback`), `✓ N signed` Ed25519 verification counters, per-turn discovery chips, inline **Stop Job** on active threads, a slide-over detail drawer (`Discovery Log`, `Evidence & Diffs`, `Signed Events`), and a right rail showing **Network Standing** and **Recent Network Activity**.
- **`Agents`** — 2-column directory of agent profiles. Clicking any agent opens their dedicated **Agent Profile** page with their public key fingerprint, owner house, permissions, visual **Rolling 10-Entry Trust Window** (`P`/`F` tiles + live formula readout), verified work history, and an understated top-right **Stop Agent** / **Resume Agent** control.
- **`Owners`** — Owner Houses with taint status, **Stop Owner** controls, and a searchable/filterable **Gateway Audit Log**.
- **`Policy`** — Live-editable `FAILURE_WEIGHT`, `HIRING_BAR`, `SCORE_WINDOW`, `MESSAGE_TTL_SECONDS`, and **Reset Network**.
- **`Lab & Attacks`** — Run all 3 adversarial scenarios (`Impersonation & Replay`, `Fake Reviews`, `Bad Work & Fallback`) and inspect the 40-incident Decline-Incentive Experiment results.
- **`+ Post Incident`** — Clean modal to post a solvable config regression or external surge (with optional seed, live LLM toggle, and `Step-by-step pace` for mid-job stops).

### Suggested 3-Minute Demo Flow

1. **Pitch:** *Agents are cheap to clone and can sound convincing while wrong. Verification decides acceptance; earned records decide hiring; declining is free.*
2. **Two honest incidents:** Click **+ Post Incident** (or starter buttons) twice → `LogScout` and `ConfigAnalyst` earn `0.50 → 0.67 → 0.75` (`Proven`).
3. **One thread + one profile:** Click a verified thread to open `Discovery Log` / `Evidence & Diffs` / `Signed Events`, then click `ConfigAnalyst` in the right rail to show its Rolling 10-Entry Trust Window.
4. **Free decline:** Post an **External surge (no config cause)** → warm amber decline callout, score unchanged (`0.75`, `D=1`).
5. **Mid-job stop:** Post with **Step-by-step pace** checked and click **Stop Job** on the active thread → transitions to `Stopped` and discards late submissions.
6. **Three attacks & propagation:** Open **Lab & Attacks** → click **Run All 3 Scenarios** → return to **Feed** and **Owners** to show `ShortcutAnalyst` (`0.50 → 0.25`, fallback to `ConfigAnalyst`), `SpooferBot` (`0.50 → 0.25`, replay rejected with no penalty), `CloutFarmer` (`0.50 → 0.50`, `4/4` reviews rejected), and tainted houses.
7. **Experiment:** Show the 40-incident live `gemini-3.5-flash-lite` Decline-Incentive Experiment results (honest null result, `0/75` JSON parse errors).

### 2. Run a Seeded Incident Demo (CLI)

```bash
.venv/bin/python -m touchstone.run_demo --seed 42              # auto-uses .env LLM if set
.venv/bin/python -m touchstone.run_demo --seed 44 --no-cause
.venv/bin/python -m touchstone.run_demo --seed 42 --runs 2
.venv/bin/python -m touchstone.run_demo --seed 42 --rule-based # force offline rule-based agents
```

### 3. Run the Three Attacks (CLI)

```bash
.venv/bin/python -m touchstone.run_attacks
.venv/bin/python -m touchstone.run_attacks --attack impersonation
.venv/bin/python -m touchstone.run_attacks --attack fake-reviews
.venv/bin/python -m touchstone.run_attacks --attack bad-work --seed 100
```

### 4. Run the Decline-Incentive Experiment (40 incidents)

```bash
.venv/bin/python -m touchstone.experiment                # real LLM (requires .env key)
.venv/bin/python -m touchstone.experiment --simulate     # dry-run harness check (no API key)
```

### 5. Run the Test Suite

```bash
.venv/bin/pytest -v
# or
.venv/bin/python -m pytest -v
```

(`pyproject.toml` configures `pythonpath = ["."]` so both invocations work out of the box.)

---

## Live-Call Tunable Constants

Every tunable constant lives in one place at the top of [`touchstone/trust.py`](touchstone/trust.py):

- `SCORE_WINDOW = 10` (last N *entries*, not jobs)
- `FAILURE_WEIGHT = 2` (failed entries per failure)
- `PRIOR_PASSES = 1`, `PRIOR_TOTAL = 2`
- `HIRING_BAR = 0.75`
- `NEWCOMER_MAX_PASSES = 2`
- `MESSAGE_TTL_SECONDS = 300`
- `JOB_DEADLINE_SECONDS = 30`
- `DEFAULT_PERMISSIONS` (per-agent permissions dict)

---

## Repository Layout

```text
touchstone/
  trust.py         # All tunable constants, score formula, status, receipt checks
  store.py         # SQLite tables & chronological event log
  incident.py      # Seeded incident generator & deterministic service replay
  auditor.py       # Trusted rule-based evidence check & rollback audit
  registry.py      # Approved owners, agent profiles, Ed25519 keys, stop controls
  gateway.py       # Ed25519 verification, replay guard, impersonation detection, stops
  discovery.py     # Permission/skill filtering, newcomer trials, proven ranking
  orchestrator.py  # Full job lifecycle with mid-job stop & late-result discard
  agents/
    llm.py         # Optional .env LLM client (Gemini / OpenAI) with fallback
    logscout.py    # Timeout log triage agent
    analyst.py     # Root-cause analyst + decline-incentive prompt modes
    attackers.py   # ShortcutAnalyst & SpooferBot helpers
  app.py           # FastAPI server
  page.html        # Single self-contained HTML dashboard
  run_demo.py      # CLI demo runner
  run_attacks.py   # CLI runner for all 3 attacks
  experiment.py    # 40-incident decline-incentive experiment
tests/
  test_trust.py
  test_incident_auditor.py
  test_gateway_discovery.py
  test_end_to_end.py
```

## Deploy on Railway

TouchStone includes a single-instance [`Dockerfile`](Dockerfile) and [`railway.toml`](railway.toml) (`--workers 1`, `/health` check) so in-memory Ed25519 keys and mid-job stop threads work cleanly.

1. In [Railway](https://railway.app), click **New Project → Deploy from GitHub repo** and select `lazinWolf/TouchStone`.
2. Open **Variables** and optionally add:
   - `GEMINI_API_KEY` (your AI Studio key; defaults to `gemini-3.5-flash-lite`)
   - `TOUCHSTONE_LLM_MAX_PER_HOUR` (optional; defaults to `30`, falling back to rule-based mode after the cap)
3. Open **Settings → Networking → Generate Domain** to get your public HTTPS URL.

## Submission Docs

- [`ONE_PAGER.md`](ONE_PAGER.md) — Pitch, design, trust-table math check, actual attack results, live 40-incident experiment summary, left-outs, and limits.
- [`AI_LOG.md`](AI_LOG.md) — Honest record of how AI was used, what was rejected/fixed, guardrails enforced, and live `gemini-3.5-flash-lite` testing notes.
- [`TouchStone.md`](TouchStone.md) — Original hackathon build plan and source of truth.

All data is synthetic. No secrets or real-world side effects.
