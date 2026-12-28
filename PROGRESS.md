# Project status and finish plan

Status checked on 2026-12-28. This is the living product-status page. Files in
`Claude outputs/` are historical Review II snapshots, not current product evidence.

## Progress at a glance

**Phase 9 validation · Phase 4 takeover revision open** `████████░░░░` 8 of 12 phases delivered.
This counts phases. It does not estimate production readiness or remaining hours.

**Order verification implemented and tested.** The [walkthrough](docs/ORDER_CHECKS.md)
shows five response states and a dispute list independent of scores. On 60
fresh histories crossed with six schedules, all 180 expected disputes stayed
visible and no scores changed. This is a workflow result. A live provider
and independently measured takeover detection remain open.

The [takeover-only experiment](docs/TAKEOVER_STUDY.md) preserved 498
non-order reviews. The candidate found 82/200 versus 81/200, won four
of ten populations and regressed with missing devices and rounded clocks.
Keep review-5.1 active. The next test requires independently recorded customer
intent to measure the contribution of order-specific responses.

The [broker simulation](docs/BROKER_STUDY.md) removes three artificial
shortcuts. The existing engine found 98/180 scripted incidents and flagged
89/180 difficult controls. In a separate timing experiment using sampled
Nasdaq order lifetimes, automation hits fell from 41 to 36 of 60. The
[fixed workload comparison](docs/PROFILE_STUDY.md) tied at 190/300.
Independent validation remains open.

The [May session study and panel demo](docs/SESSION_STUDY.md) compared
360 matched pairs. The active policy flagged 67 scripted takeovers and
63 legitimate sessions. Adding sequence evidence would flag 118 and 86.
The increase in legitimate flags failed the acceptance test. The evidence
is visible in the event log and has no effect on active scores or cases.
The [independently authored challenge](CONTRIBUTING.md) remains available for a future frozen detector.

The [deployment guide](docs/PHASE8.md) covers the protected package and recovery checks. [Phase 9](docs/PHASE9.md) covers external market data, 80/96 scripted incident hits, 46/96 legitimate lookalikes flagged, delayed feeds and backup recovery. The independent teammate fixtures are still pending.

The [Forest study](docs/FOREST_STUDY.md) found 29 extra April incident hits and 31 extra legitimate flags at a fixed cutoff. All five additional simulated populations had identical incident coverage with or without the boost. Review-5.1 stays active pending independent validation.

The [March follow-up](docs/PHASE9_FOLLOWUP.md) recovered 15 additional incident scenarios while flagging nine more legitimate controls. The challenger remains offline. Docker now supports optional, operator-supplied approvals.

The [dashboard walkthrough](docs/PHASE6.md) shows how to inspect risk,
trace the model contribution, review account history and record decisions.
[Phase 7](docs/PHASE7.md) verified 66,360 submitted events across 500 simulated accounts, two Chrome sessions, restart recovery, retries and capacity rejection. Independent validation remains open.

The [Phase 5 report and walkthrough](docs/PHASE5.md) compare the
[Phase 4 model](docs/PHASE4.md) with the new policy on the same inputs.
Across five new simulated populations, both found 49 of 50 incidents.
False investigations fell from 228 to 44. Both flagged 35 of 50 legitimate
lookalikes. [Run-level measurements](docs/phase5-results.csv) include
older regression tests and the combined stress case separately.

| Workstream | Verified | Still open |
|---|---|---|
| Data | 500 demo accounts across 60 market days, 66,360 events and 20 labelled cases | Independent broker evidence and additional variations |
| Detection | Versioned risk policy, stress hits improved from 7/10 to 10/10 with one more legitimate lookalike flagged | Validate against independent activity and authoritative permissions |
| Analyst dashboard | v2 overview, five simulations, submitted data, broker and session observations, investigation actions, history, export and filters | Independent analyst feedback and accessibility review |
| Operation | Durable v2 features, retry handling, restart recovery, optional protected mapping | Cross-window late data handling, provider integration, individual access controls and off-host recovery |

## Current backend

- `/v2` exposes account priority, score explanations, event timelines and
  cases with revision-checked status changes and notes. File-backed submitted
  history survives restart. Rerunning the demo replaces only its temporary data.
- The local suite passed **269 tests** with one Starlette dependency warning.
  [GitHub Actions for the broker preset](https://github.com/nick1308/nse-behavioral-threat-detection/actions/runs/52238355240)
  passed pytest, the simulator audit and the Phase 5 demo on Python 3.11 and 3.13.
- Chrome and Edge passed the new walkthrough. The separate 66,360-event
  Chrome recovery run matched all stored decisions. The warmed session
  walkthrough measured 33.60 ms p95 over 200 local HTTP requests.
- The earlier warm single-account HTTP run measured 48.17 ms p95. A
  separate local browser test showed six 15-event bursts on screen in
  1.78–2.31 seconds across Chrome and Edge. The mixed-account batch measurements are separate.

## Historical reference and unversioned routes

- A Python backend with abstract `EventSource`, `FeatureExtractor`, and
  `AnomalyDetector` contracts and concrete synthetic source, rolling feature
  extractor, z-score detector, Isolation Forest, and max-score ensemble.
- A Forest outlier by itself now sets the minimum review score of 50 because
  the model emits a binary outlier flag, not calibrated severity. Higher
  displayed risk comes from stronger z-score evidence.
- FastAPI `/health` and `/score`; `/score` rejects evaluation labels and returns
  an explainable risk score, layer scores, and a z-score pattern guess.
- Historical detector measurements in `docs/EVALUATION_BASELINE.md` use the
  original generator.
- [Phase 8](docs/PHASE8.md) verified Docker deployment, four synchronized senders, concurrent retries, an interrupted transaction and recovery after container replacement.
- The former dashboard used the earlier synthetic stream and detector.
  The unversioned endpoints still work for comparison. Broker source records
  need a deployment-specific mapping. The optional `/score/source` endpoint
  now authenticates with a configured bearer key and runs flat-field mappings
  through the same scoring path. This is a local integration safeguard, not
  production identity management. Scored summaries
  persist in local SQLite at
  `data/events.sqlite3` by default (override with `THREAT_DETECTION_DB_PATH`),
  capped at 500. Raw payloads and ground-truth labels are not stored. Rolling
  feature state and the demo model are still process-local; the local database
  has no authentication or encryption and is not production data storage.
- Earlier local smoke check of the original demo recorded HTTP 200 for
  health, dashboard, CSS, and JavaScript.
  Two seed-42 runs each scored 283 synthetic events, produced 87 alerts, and
  returned identical event histories with no ground-truth fields exposed.
  Twelve Forest-only outliers were scored at exactly 50 (review), with none
  promoted to high risk by that binary signal alone. These counts describe the
  demo replay, not detector generalization.
- `NormalizedEvent` in `ingestion/schema.py` is the canonical broker-neutral
  event contract used by the API. `ConfiguredFieldMapAdapter` maps flat source
  field names and event-type aliases into it; `BrokerEventAdapter.normalize()`
  remains the extension point for custom transformations. No broker-specific
  configuration or live broker connection exists. Device and IP telemetry may be absent; the feature
  extractor treats missing values as unavailable and does not add missing order
  quantities or values to the behavioral baseline.
- Successful login method (password, token, or MFA) is now present in the
  rolling model features. Same-device, same-session MFA context is used in the
  takeover explanation, and the Isolation Forest explanation lists observed
  login context without claiming that context caused its outlier result. A
  constructed benign MFA-like scenario still produces 2 review alerts in 47
  events; this is a single designed case, not a population false-positive
  estimate.

## Remaining product work by area

1. **Complete the broker event boundary.** The canonical normalized event model,
   adapter contract, and reusable flat-field mapping adapter exist. An optional
   `/score/source` endpoint uses configured flat-field mappings and bearer-key
   authorization. Configure and validate a provider mapping only after choosing
   a provider and receiving its
   authorized event schema. The dashboard uses `BrokerageEventSource`; no live
   integration is claimed.
2. **Refine the risk assessment.** Keep explanations tied to observable signals,
   validate threshold behavior, evaluate authorised lookalikes and obtain
   independent data before making production claims.
3. **Review the analyst experience.** Observe new users completing investigations,
   checking evidence and identifying legitimate lookalikes without coaching.
4. **Make the workflow reliable.** Test asynchronous feeds, a full session under load and backup restoration.
5. **Validate product behavior.** Verify representative normal and attack
   scenarios, review false alarms, and add independent attack variations.
   Curated lower-magnitude/timing variants now have a separate check, but still
   reuse the same three hand-designed behavior signals. Detector metrics support
   product decisions; algorithm comparison is not the project goal.
6. **Package and demonstrate.** Rehearse on a clean teammate machine,
   document the run steps, prepare a scripted UI walkthrough, and refresh the
   report/review materials using verified product behavior. Preserve old review
   slides as history.

## Frontend options

- **Current choice:** a small browser UI served by the existing FastAPI app
  using HTML, CSS, and JavaScript. It avoids a second build toolchain and is
  easy to run in a local demo.
- **React + Vite:** suitable for a richer multi-page analyst product, with the
  tradeoff of separate frontend tooling and build steps.
- **Streamlit:** quickest dashboard prototype, with less control over a
  conventional product UI and client/API separation.

Regardless of framework, the acceptance outcome is: an operator can run the
app, generate or submit events, see risks and reasons, and inspect event history
without Swagger or a terminal.

## Detection design alternatives

Phase 5 uses correlated evidence with a bounded Forest contribution.
The original max-score ensemble remains available as a reference.

- **Explainable scenario signals as primary risk logic:** use new-device/login
  context, unusual orders, request bursts, and repeated order-cancel timing;
  use rolling statistics to establish the user's baseline. This maps directly
  to the displayed reasons and threat scenarios, but must be tested against
  attack variations so it does not merely memorize the generator.
- **Current statistical plus Isolation Forest signals:** retain both inputs
  behind one risk result. The current Forest has weak standalone recall in the
  synthetic baseline; it should not drive the UI as a separate model contest.
- **Supervised classifier on synthetic labels:** possible as an upper-bound
  experiment, but likely to learn generator rules and weakens the unsupervised
  premise. It should not be the default product approach.
- **LOF, One-Class SVM, or autoencoder:** defer unless evidence shows the
  current product detector misses important behaviors. Each adds tuning,
  training, and explainability work; an algorithm change alone does not prove
  the model will generalize to broker behavior.

## Abstract contracts versus concrete implementations

`ingestion/base.py`, `features/base.py`, and `detection/base.py` define
abstract extension points including `BrokerEventAdapter`. Concrete implementations are `ConfiguredFieldMapAdapter`, `SyntheticEventSource`, `BrokerageEventSource`,
`RollingStatsFeatureExtractor`, `ZScoreAnomalyDetector`,
`IsolationForestAnomalyDetector`, and `ZScoreIsolationForestEnsemble`. The
analyst dashboard, synthetic event replay, bounded local SQLite score history,
and optional flat-field `/score/source` mapping are implemented.
`BehaviourHistory`, `ReviewExperiment`, `RiskStore` and the `/v2` router
implement the investigation path. A provider-specific broker adapter, live
exchange/broker feed, persistent model registry, secured production storage,
Kafka, WebSocket feed and graph detector remain open.
