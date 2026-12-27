# System Design

Real-Time Behavioral Threat Detection for Trading Systems — IDP

## Phase 9 session evidence

After ordering and deduplication, the risk store supplies each event, the
observed login context and the order value to an account's
`SessionHistory`. This runs alongside the existing behavioural features.
The active model and policy receive the same feature inputs as before.
SQLite persists open windows, up to 30 previous totals per account and
the order's evidence atomically. Older checkpoints start with no window
history. The event log filters the stored results. It never recalculates
historical evidence using later events. See the
[study, failure criteria and demo](SESSION_STUDY.md).

## Phase 6 dashboard

[Sentinel](PHASE6.md) uses same-origin HTML, CSS, JavaScript and SVG.
The browser reads `/v2/overview`, paginates accounts, cases and scored
events on the server and checks `/v2/summary` for changes while visible.
It sends the current case revision with updates and a generation identifier
with demo requests. Charts and rows come from the selected database.
An event's evidence trace records the inputs to the existing priority
calculation. The UI never trains or scores a model.

## Phase 5 investigation path

The [risk backend](PHASE5.md) adds a versioned path alongside the original
scoring endpoint. Both accept the same normalized event format.

```text
POST /v2/score or /v2/score/source
    -> validate normalized event and check ordering and retries
    -> restore account and same-instrument peer history from SQLite
    -> derive evidence from earlier observations and the current event
    -> obtain the Phase 4 Forest-assisted priority
    -> apply evidence checks and optional operator confirmation
    -> commit score, history, peers and case in one transaction
    -> expose ranked accounts, event timelines and case decisions
```

The demo uses a separate replaceable in-memory database. The model is
shared within a process. Model fitting and calibration use separate clean
presets before scoring. Labels stay in the offline evaluator.

The [Phase 3 simulator](SIMULATION.md) implements the existing EventSource
contract alongside the original generator. It streams normalized observations
and keeps execution records and case labels separate. Its offline audit
does not change the API model, dashboard replay or database. The diagram
below describes the original scoring path.

Rationale for every component choice below is in `DECISIONS.md`; this document is the
architecture and data-flow view, cross-referenced back to those decisions.

## 1. Architecture diagram

```
                    ┌──────────────────────────────────────────────┐
                    │           Simulated Trading Platform          │
                    │   (synthetic event generator)                 │
                    └───────────────────────┬────────────────────────┘
                                             │ raw events (EVENT_SCHEMA.md)
                                             ▼
                    ┌──────────────────────────────────────────────┐
                    │  INGESTION  (threat_detection.ingestion)       │
                    │  EventSource interface → concrete generator    │
                    └───────────────────────┬────────────────────────┘
                                             │ dict[str, Any] event
                                             ▼
                    ┌──────────────────────────────────────────────┐
                    │  FEATURES  (threat_detection.features)         │
                    │  FeatureExtractor → rolling per-account stats  │
                    │  (mean/std of order size, actions/hour, ...)   │
                    └───────────────────────┬────────────────────────┘
                                             │ dict[str, float] feature vector
                                             ▼
                    ┌──────────────────────────────────────────────┐
                    │  DETECTION  (threat_detection.detection)       │
                    │  Layer 1: rolling z-score (interpretable floor)│
                    │  Layer 2: Isolation Forest (normal-only fit)  │
                    │           plus max-score combination          │
                    └───────────────────────┬────────────────────────┘
                                             │ risk score 0-100 + explanation
                                             ▼
                    ┌──────────────────────────────────────────────┐
                    │  API  (threat_detection.api, FastAPI)          │
                    │  /health, /score[/source], /events, /demo/replay│
                    │  compact score history → local SQLite          │
                    └───────────────────────┬────────────────────────┘
                                             │ JSON
                                             ▼
                    ┌──────────────────────────────────────────────┐
                    │ Analyst Dashboard (synthetic demo implemented) │
                    └──────────────────────────────────────────────┘
```

Each layer is a separate Python package behind an abstract interface (`EventSource`,
`FeatureExtractor`, `AnomalyDetector`), so layers can be developed, tested, and reasoned about
independently, and a layer's concrete implementation can be swapped without touching the
others — e.g. swapping the synthetic generator for a real feed later only touches `ingestion`.

## 2. Data flow (implemented prototype)

1. Synthetic `EventSource` emits one event at a time (LOGIN, ORDER, CANCEL_ORDER, API_REQUEST,
   ...), a handful of simulated accounts, a few with planted attacks carrying `is_attack` /
   `attack_type` ground truth (never passed to the detector — evaluation-only).
2. `FeatureExtractor` maintains rolling per-account state (count, mean, variance via a
   streaming/Welford-style update — no need to store full history) and emits a feature vector
   per event.
3. The z-score detector computes interpretable statistical alerts. A fitted Isolation Forest
   scores the same feature vector. The API uses the maximum of their 0–100 alert scores and
   returns both component scores. A Forest-only outlier gets the minimum review score (50),
   not an unsupported high-severity score; the attack-type guess remains the z-score layer's guess.
   Forest scoring is suppressed until the account has prior event history, avoiding cold-start
   alerts before a per-account baseline can exist.
4. `POST /score` accepts one event, rejects `is_attack` and `attack_type`, then returns
   `{risk_score, explanation, attack_type_guess, layer_scores}` as JSON. At module import,
   the demo forest is fit on one normal-only synthetic stream and calibrated on a separate
   normal-only stream. Both use fixed seeds; the fitted model is process-local.
5. Each scored event's compact analyst summary is saved to local SQLite (default
   `data/events.sqlite3`, configurable with `THREAT_DETECTION_DB_PATH`). The `/events`
   endpoint reads the newest 500 summaries. Raw event payloads and evaluation labels are
   not stored. Event history survives process restarts, while rolling per-account feature
   state and the fitted demo model do not. Synthetic replay uses its own feature extractor
   so a demo run does not reset or contaminate `/score`'s rolling account state.

## 3. What's implemented, abstract, and still required

- `NormalizedEvent` is the shared broker-neutral contract. `ConfiguredFieldMapAdapter` handles flat field/type aliases and can be enabled for `/score/source` with startup environment settings plus a bearer key; `BrokerEventAdapter` is the extension point for custom mappings. No provider-specific mapping or connection is implemented.
- The `EventSource`, `FeatureExtractor`, and `AnomalyDetector` base classes are abstract contracts, not runnable implementations.
- Concrete implementations exist for the synthetic source, rolling statistics extractor, z-score detector, Isolation Forest detector, and max-score ensemble.
- Autoencoder comparison method (`DECISIONS.md` §5)
- SQLite history of compact score summaries and v2 submitted account checkpoints.
  Production storage and model lifecycle remain open.
- Local browser dashboard for synthetic replay and normalized-event scoring, with explanations
  and recent history (implemented for local demo)
- Push-based WebSocket/SSE updates (optional; polling is sufficient for the first working UI)
- Graph-based fraud-ring detection, adversarial evasion testing (`DECISIONS.md` §9)

The backend and dashboard demonstrate feasibility, not broker deployment. There is no live
broker data source or production deployment. The v2 database also contains sensitive account state.
The broker must provide an authorized adapter that maps its telemetry to the normalized event
contract. The local SQLite database has no authentication or encryption and must not be
exposed as production broker storage. The source endpoint's configured bearer key is a
development safeguard, not production identity management. See `PROGRESS.md` for remaining work and
`EVALUATION_BASELINE.md` for detector measurements and caveats.

## 4. Component selection summary

See `DECISIONS.md` §7 for the current status and rationale. Summary:

| Component | Choice | One-line why |
|---|---|---|
| API framework | FastAPI | Async, Pydantic validation, native WebSocket support for later dashboard |
| Detection (statistical) | Rolling z-score | Interpretable, zero training data, cheap in real time |
| Detection signals | Rolling z-score + Isolation Forest signal | Current backend combines risk signals; internal component metrics support validation |
| Containerization | Docker | Reproducible for grading/demo |
| Architecture style | Modular monolith | No premature microservices; extract only where load-tested |
