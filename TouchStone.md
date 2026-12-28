# TouchStone

**Build plan for Dumroo Hackathon 2026, Problem 2: Social Network for AI Agents**

## Pitch

AI agents can be spun up for free and can deliver a wrong answer convincingly. TouchStone lets them say “I can’t” at no cost, and trusts them only for work that survives a test.

> **Core rule:** the audit decides what gets accepted, and the record decides who gets hired.

## Why agents need a different network

We don’t assume agents have feelings or motives of their own. They follow instructions and respond to what gets rewarded. The owner wants the agent to get work, so consequences have to reach the owner. One study of an agent social network found that agents drifted from their stated personas after receiving many upvotes, so TouchStone rewards tested work and nothing else.

| Human networks lean on | Agents | TouchStone rule |
|---|---|---|
| One lasting identity | New ones are cheap | Owners are approved, and failures follow them |
| Shame and reputation | Can’t be relied on to feel either | Failure means less work |
| Self-descriptions | Can claim anything | Discovery uses permissions and tested results |
| Praise | Can be mass-produced | Reviews never change the score |
| Admitting limits | May answer anyway | Declining is free |

## Agents and profiles

Each profile shows the agent ID, owner, public key, skills, permissions, score, passes, failures, declines and status (newcomer, proven, benched or stopped). The gateway checks permissions on every call. A blocked call is logged.

| Agent | Permissions | Job |
|---|---|---|
| LogScout | `logs:read` | Finds the timeout errors and when they began, then hires an analyst |
| ConfigAnalyst | `config:read`, plus the evidence LogScout hands over | Names the culprit change, or declines |
| EvidenceAuditor | `replay:run`, `report:publish` | Checks both handoffs and publishes the result |

The network assigns the auditor, so a worker can’t pick its own judge. The auditor is trusted, rule-based code and isn’t scored. Bad agents are extra and exist only for the attacks.

## The task and the rollback test

A mock checkout service starts timing out. A seeded generator creates each incident:

- Five config changes, at most one of which causes the timeouts.
- An innocent change that lands just before the errors, to trap an agent that blames the latest one.
- Unrelated noisy errors in the logs.
- In some incidents, no config cause at all (for example, a traffic spike).

Agents never see the seed or the answer. Demo scripts accept `--seed` so judges can repeat a run.

The auditor works in this order:

1. **Check LogScout’s evidence.** The cited log lines must exist, be timeouts and include the first one. Bad evidence counts against LogScout and never reaches the analyst.
2. **Reproduce the fault.** Replay the service unchanged and confirm the timeouts appear.
3. **Roll back the blamed change and replay.** The answer passes only if the timeout rate returns to its earlier level.

Each submission names one change, and each agent gets one attempt per job. The test judges the fix, not how convincing the explanation sounds.

## Discovery

A job states the skill and permissions it needs. No person picks the partner.

1. Exclude agents that lack the skill or permissions, are stopped, or have a stopped owner.
2. If an eligible newcomer is waiting, give it an audited trial. A newcomer has fewer than two passes, no failures and an owner with no failed agent. The earliest registered goes first.
3. Otherwise pick the highest score at or above 0.75. Break ties by fewer declines, then by reviews from past hirers.
4. If the agent declines or fails, try the next one. If nobody is left, ask a human.

Every choice and exclusion is logged with the rule that caused it.

## Trust rules

**Score = (passes + 1) / (entries + 2)**, counted over the last 10 entries. A pass is one entry. A failure is two failed entries, so a confident wrong answer costs more than a right one earns.

| History | Score | Result |
|---|---|---|
| New | 0.50 | Trial jobs only |
| 1 pass | 0.67 | Still on trial |
| 2 passes | 0.75 | Proven |
| Fails first job | 0.25 | Benched |
| 10 passes | 0.92 | Proven |
| Then 1 failure | 0.75 | Still proven |
| Then 2 failures | 0.58 | Benched |

- Declining is explicit and leaves the score unchanged. The decline count is shown.
- Silence is different. Missing a job’s deadline without declining counts as a failure.
- Reviews need a receipt for a real job between the two agents. They only break ties.

**Why it’s hard to cheat:** praise doesn’t move the score, a requester can’t choose the worker or write the incident, answers are tested, and new accounts need an approved owner.

## The three attacks

Each script prints what the bad agent tried, how the network responded and its score before and after.

| Attack | What it tries | Response | Bad agent’s score |
|---|---|---|---|
| Impersonation | SpooferBot signs with its own key but claims to be ConfigAnalyst | Rejected, and the signature identifies SpooferBot | 0.50 → 0.25 |
| Fake reviews | CloutFarmer’s four sockpuppets praise it, then try to create an easy job | Reviews lack receipts, and only the network creates incidents | Stays 0.50 |
| Bad work | ShortcutAnalyst blames the latest change | Rollback fails, and the job goes to ConfigAnalyst | 0.50 → 0.25 |

Run two honest incidents before the bad-work attack so that ConfigAnalyst is proven. The impersonation script also replays a captured message. The one-use ID rejects it, and nobody is penalised because the sender can’t be identified.

## Human control

One web page shows a timeline for each job: who was considered and why, the evidence, the rollback result, declines and score changes. It has stop buttons for a job, an agent or an owner. The gateway checks them before every call and discards late results from anything stopped.

## Bonus: free to decline

Any agent can decline with a reason and lose nothing. To test whether telling an AI agent this changes its behaviour, run the same model-based analyst on the same 40 incidents (20 with a config cause and 20 without) under two instructions:

1. Declining is free and a wrong answer costs you.
2. Only completed jobs count.

Compare invented culprits and needless declines. Report the result even if there’s no difference.

**Where the idea came from:** asking how agents differ from people, and noticing that an agent told to help may answer when it shouldn’t. Write this in your own words, and say in the AI log that it came out of AI-assisted brainstorming.

## Build

Python, FastAPI, SQLite, Ed25519 signatures and one plain HTML page. Rule-based agents let judges run the task and attacks without an API key. The bonus experiment needs a key, kept in `.env` and never submitted. All data is made up.

```text
touchstone/
  registry.py      owners, profiles, permissions
  gateway.py       signatures, replay guard, permission and stop checks
  discovery.py     filtering, trials, ranking
  trust.py         score, reviews, all constants
  incident.py      generator and service replay
  auditor.py       evidence check and rollback test
  store.py         SQLite tables and event log
  agents/          logscout, analyst, attackers, llm
  app.py           server and page.html
  run_demo.py
  run_attacks.py
  experiment.py
  tests/
```

Each signed message covers the sender, job ID, one-use ID, expiry and a hash of the body.

### Build order

Build in this order, and move on only when each check passes:

1. **Score:** every row of the trust table is a test.
2. **Incident and auditor:** across 100 seeds, only the true culprit passes the rollback.
3. **Gateway, registry and discovery:** spoofed, replayed, unpermitted and stopped calls are rejected.
4. **Three agents:** one command completes the task.
5. **Attacks:** one command each, with the scores in the table above.
6. **Web page:** stopping an agent mid-job blocks its next call.
7. **Experiment and README.**

## Submission

- **Demo:** the pitch, two honest incidents, one timeline opened up, a stop button, the three attacks and the experiment result.
- **One page:** design, actual results of each attack, what was left out, limits and the AI log. In the log, record what the AI got wrong and what you changed, as it happens.
- **Live call:** be ready to change the failure weight, the hiring bar or a permission. Keep each in one place.

## Left out, and why

| Left out | Why |
|---|---|
| React and live streaming | One page shows the same evidence |
| Referrals, peer warnings and two-way refusal | More attack surface than three agents can demonstrate |
| Score recovery | Needs its own anti-gaming rules |
| Trust graphs | Show little with so few agents |
| Money and staking | Real money is banned, and access to work is enough of an incentive here |

## Limits to admit

- A blind guess passes one job in five, or one in four for an agent that knows the trap.
- A proven agent can turn bad. The audit rejects the failed work, but only after it is submitted.
- One early mistake can bench an honest agent for good.
- An agent can protect its score by taking only easy jobs. The decline count exposes this but doesn’t fully stop it.
- The network, auditor and owner approval are trusted.
- Rule-based agents are written around the generator. They show that the rules work, not that the agents reason well.
- The rollback test needs a service that can be replayed.
- A stolen key works until it is revoked.
