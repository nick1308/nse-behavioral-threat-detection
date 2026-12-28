# Project Context for Team Members

**Read this first.** This file orients team members and AI coding tools on the project,
its decisions, verified implementation status, and current gaps. Status last checked
on 2026-12-28. Verify the checkout before repeating test or performance claims.

If you're pasting this into your own Claude/ChatGPT session to get help, paste this
whole file first and say "this is context for a project I'm contributing to."

---

## What this project is

A real-time behavioral threat detection platform for a simulated Indian retail trading
system — flags account takeover, API abuse, and automated trading by learning each
account's own normal behavior and scoring deviation from it, with an explainable 0–100
risk score (not a black-box "fraud/not fraud" label). IDP college project, Aug 2026 –
Feb/Mar 2027 (~7 months), team of 3: Ankit V, Tusya S, Vishal Basker, guided by Dr.
Karmel A.

**Not** a price-prediction or market-manipulation tool. A standalone literature-survey
file is not present in this checkout; related references and rationale are recorded in
`DECISIONS.md` and `docs/REQUIREMENTS.md` and should be consolidated before claiming a
completed survey.

## Why the key decisions were made — read `DECISIONS.md` for full detail, summary here

- **Order verification** · Use [the five-ticket walkthrough](docs/ORDER_CHECKS.md).
  Responses enter through a provider-only route and stay outside scoring.
  Both demo and validation responses are scripted. Seeds 28501–28560 are
  now known. The 180 dispute flags measure workflow behavior only. Keep
  the provider key separate from the analyst dashboard and repository.

- **Takeover follow-up** · Read the [order-only study](docs/TAKEOVER_STUDY.md).
  The candidate gained 22 cases and lost 21. All 498 primary API and
  automation winners were retained. The acceptance rule failed. Keep
  review-5.1. Seeds 28301, 28311–20, 28331–32 and 28401–60 are known.

- **Phase 4 revised** · See the [panel guide and results](docs/PROFILE_STUDY.md).
  The new profiles tied review-5.1 on the first five populations and
  trailed on the second five. Neither the profiles nor allocated queues
  passed a deployment decision. The scoped context helper has unit tests
  only. No operator or dashboard change. All reported seeds are now known.

- **Phases 2 and 3 revised** · Use the [broker activity walkthrough](docs/BROKER_STUDY.md)
  and [source review](docs/BROKER_RESEARCH.md). The added observations
  are descriptive. The synthetic checks file must stay outside training
  and validation. Independent validation remains open.

- **Phase 9 session study** keeps review-5.1 active. The
  [May comparison](docs/SESSION_STUDY.md) found extra alerts on legitimate
  lookalikes. Show **Run simulation → Session comparison · 2 accounts**
  to explain the experimental sequence. Treat May as a known test set.
  The independent scenario task remains open. Anyone writing the blind
  fixtures should follow [the team instructions](CONTRIBUTING.md) before
  reading detector logic or trial outcomes.
- **Phase 5 account monitoring** combines behavioural evidence with a bounded
  Isolation Forest increase. Read [the walkthrough](docs/PHASE5.md) for
  workload, the remaining miss, legitimate lookalikes and operational limits.
  [Phase 6](docs/PHASE6.md) connects the analyst frontend to the new backend.
- **Original dashboard detection** uses a rolling per-account statistical baseline (z-score, built)
  as an interpretable floor, plus an Isolation Forest comparison fit on normal-only
  synthetic histories. `/score` combines layers by maximum score and includes both
  layer scores. The Forest produces a binary anomaly signal mapped only to the 50-point
  review floor, not to high severity; the z-score layer supplies stronger risk scores
  and the attack-type guess.
- **Synthetic data** allows known incidents and legitimate lookalikes to be
  replayed without customer records. Public price data alone would lack the
  account, login, session and authorisation context used here.
- **Modular monolith**, not microservices — no premature infrastructure; each layer
  (ingestion/features/detection/api) is a separate Python package behind an abstract
  interface so it can be swapped or extracted later without a rewrite.
- **A local analyst dashboard is implemented for synthetic replay and normalized-event
  scoring.** Bounded SQLite score-summary history persists locally. Provider-specific
  broker integration and production-secured storage are not implemented.

## Where the numbers come from — every threshold is either cited or flagged as ours

`docs/REQUIREMENTS.md` states every target (80% recall, <10% false-positive rate, <5s
latency) with either a literature citation or an explicit "this is our own engineering
choice, here's why" — **none of these are guaranteed outcomes**, they're working targets
we've committed to revising once we have real measured numbers. If a guide asks "why
80%?", the honest answer is in that doc — don't claim more certainty than we have.

## Verified implementation status (2026-12-26)

| Component | Status | File(s) |
|---|---|---|
| Requirement analysis | Done | `docs/REQUIREMENTS.md` |
| System design + architecture diagram | Done | `docs/DESIGN.md` |
| Literature references and rationale | Partial; no standalone survey document | `DECISIONS.md`, `docs/REQUIREMENTS.md` |
| Synthetic event generator (3 attack types, labeled, fixed-seed reproducible with fixed start time) | Implemented | `src/threat_detection/ingestion/synthetic.py` |
| Phase 3 simulation | Case truth and fill ledger isolated from observable events. Dashboard offers standard, quick and stress runs. | [Simulation and evidence](docs/SIMULATION.md) |
| Canonical event model and broker mapping | Reusable model, flat-field adapter, and optional bearer-protected configured `/score/source` path implemented; no provider-specific mapping or connection | `src/threat_detection/ingestion/schema.py`, `src/threat_detection/ingestion/base.py`, `src/threat_detection/api/main.py` |
| Rolling features (quantity/value, device/login context, per-client API rate, matched cancel sequence, market-time context) | Implemented | `src/threat_detection/features/rolling_stats.py` |
| Explainable z-score detector (risk score and attack-pattern guess) | Implemented | `src/threat_detection/detection/zscore.py` |
| FastAPI `/health`, `/score`, SQLite event history, synthetic replay, dashboard JSON event submission | Implemented for local demo; no provider-specific broker integration | `src/threat_detection/api/main.py`, `src/threat_detection/api/event_store.py`, `src/threat_detection/api/static/` |
| Synthetic evaluation harness | Implemented; scenario and event metrics recorded | `src/threat_detection/evaluation/`, `docs/EVALUATION_BASELINE.md` |
| Isolation Forest and score combiner | Implemented in evaluation and `/score`; fixed-seed normal-only fit and calibration streams | `src/threat_detection/detection/`, `src/threat_detection/api/main.py` |
| Phase 4 detection experiments | Forest-assisted candidate selected for backend validation | [Results and limitations](docs/PHASE4.md) |
| Phase 5 risk backend | Ranked accounts, cases and persistent features. 49/50 new simulated incidents found, 44 false investigations, 35/50 controls flagged | [Evidence and reproduction](docs/PHASE5.md) |
| Phase 6 dashboard | v2 charts, cases, evidence trace, timelines, notes, submission, export, filters and browser checks | [Panel demo and tests](docs/PHASE6.md) |
| **Test suite** | **227 passed, 1 dependency deprecation warning** | Verified locally on Windows with Python 3.13.14 on 2026-12-27 |

Run it yourself: `uvicorn threat_detection.api.main:app --app-dir src --reload`, then
POST an event (shape in `EVENT_SCHEMA.md`) to `http://localhost:8000/v2/score`, use the
interactive docs at `http://localhost:8000/docs`, or open the analyst dashboard at
`http://localhost:8000/` to run the synthetic replay or submit a normalized event.
Broker source fields can be mapped with `THREAT_DETECTION_FIELD_MAP` and
`THREAT_DETECTION_EVENT_TYPE_MAP`, and the route requires `THREAT_DETECTION_API_KEY`.
This demo does not connect to a broker. See `EVENT_SCHEMA.md` for the mapping
boundary and limitations.

## Phase 9 validation

[April Forest study](docs/FOREST_STUDY.md) · Preserve review-5.1 for the blind study. All new scored events with an evidence trace show the priority without the Forest boost at the same cutoff. The matched sample showed a real tradeoff between extra hits and extra analyst work. April is now a known regression set.

The [external challenge](docs/PHASE9.md) used real NSE reference prices and a separate Nasdaq timing check. It flagged 80/96 scripted incidents and 46/96 legitimate lookalikes. Teammate blind scenarios remain pending. Preserve the frozen policy for that evaluation. The [March follow-up](docs/PHASE9_FOLLOWUP.md) found 15 extra hits and nine extra false alarms. The alternative stays offline. Keep March separate from new blind fixtures.

## Current gaps and next work

1. **Broader evaluation.** The original fixed-seed combined run detects 4/4 synthetic scenarios,
   with 90.7% event recall and 2.2% FPR. Across five generator seeds, mean FPR is 2.5%
   and event recall is 90.7%. Curated lower-amplitude/timing variations detect one scenario
   per attack type, with 58.3% event recall for automated trading. These checks reuse
   hand-designed signals and are not independent evidence; broader claims require
   independent attack patterns and broker-like data.
2. **End-to-end timing.** The v2 warm HTTP check measured 48.17 ms p95 for
   100 sequential requests on one account. Six warm browser checks took
   1.78–2.31 seconds. [Phase 7](docs/PHASE7.md) verified a single sender with two Chrome sessions and restart recovery over 66,360 synthetic events. [Phase 8](docs/PHASE8.md) verified four synchronized HTTP producers sharing one SQLite writer, container replacement and interrupted writes. [Phase 9](docs/PHASE9.md) tested synthetic arrival delays and backup replay offline. Live independent feeds remain open.
3. **Model lifecycle.** The original model fits at module import. The v2
   model fits on first use or `POST /v2/model/prepare` per process. Model
   persistence, retraining and a real account population remain open.
4. **Analyst workflow.** Chrome and Edge passed the local workflow. Obtain
   independent usability and accessibility feedback.
5. **Persistence and broker adapter.** File-backed v2 submissions restore
   feature state and case history after restart. The legacy extractor resets.
   Storage lacks production access controls. The contract and configurable field mapper
   exist, and the generic flat-field adapter can be enabled for `/score/source`;
   no broker-specific mapping is implemented. Choose a broker schema and
   build/test the authorized provider mapping.

## Repo map

```
docs/REQUIREMENTS.md       -- functional/non-functional requirements, cited
docs/DESIGN.md              -- architecture diagram, data flow, scoping
docs/PHASE5.md              -- backend walkthrough, decisions, evidence and limits
DECISIONS.md                 -- why every technical choice was made, with citations
EVENT_SCHEMA.md               -- the event contract every layer is built against
src/threat_detection/
  ingestion/synthetic.py    -- generates events + plants attacks
  ingestion/simulation/     -- multi-session simulation, controls, audit and export
  evaluation/input_coverage.py -- checks variation across the existing Forest inputs
  ingestion/schema.py       -- canonical broker-neutral event contract
  ingestion/base.py         -- source and broker-adapter extension points
  features/rolling_stats.py -- turns events into behavioral feature vectors
  features/behaviour.py     -- ordered account, client and peer context
  features/checkpoint.py    -- versioned account state
  detection/risk.py         -- v2 priorities and operator confirmations
  detection/zscore.py       -- scores features, explains the score
  evaluation/                -- ground-truth-safe replay and baseline report
  api/main.py                -- /health and /score wire the pipeline
  api/risk_routes.py         -- /v2 account and case routes
  api/risk_store.py          -- SQLite transactions for scores, state and cases
tests/                        -- focused tests per layer and evaluation scenario
```

See `PROGRESS.md` for the product-oriented finish plan and alternatives. Detector metrics
are supporting validation, not the project's purpose. The historical materials in
`Claude outputs/` are Review II snapshots and are not current implementation evidence.

## Ground rules if you're picking up work here

- **Don't let the detection pipeline see `is_attack`/`attack_type`** — those fields
  exist only for evaluation, and a detector that reads them is solving a fake, trivial
  problem. See the module docstring in `synthetic.py`.
- **Every new dependency needs sign-off first** — scikit-learn was approved for the current
  Isolation Forest comparison.
- **Run `pytest` before committing** and check both Python versions in GitHub Actions.
- **Cite real numbers, don't invent them** — if you add a new threshold or claim
  (recall, latency, whatever), either find a source or mark it explicitly as "our own
  engineering choice, here's why," matching the pattern in `docs/REQUIREMENTS.md`.
