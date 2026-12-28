# NSE Behavioral Threat Detection

**Team members** · [Start here, choose your task and copy your Codex prompt](CONTRIBUTING.md).

IDP project: a real-time behavioral threat detection prototype for a simulated
Indian retail trading platform. It learns account and API-client baselines,
scores unusual events, and returns an explainable 0–100 risk score.

## Sentinel analyst dashboard

After [setup](#setup), run the following command from the repository root.

```powershell
.\.venv\Scripts\python.exe -m uvicorn threat_detection.api.main:app --app-dir src --host 127.0.0.1 --port 8000
```

Open [Sentinel](http://127.0.0.1:8000/). The first visit prepares a
500-account synthetic simulation. Select the highest-ranked case, inspect
the timeline and scoring details, then record a decision. Read the
[Phase 6 walkthrough and browser checks](docs/PHASE6.md) and the [Phase 7 reliability report](docs/PHASE7.md) for batch submission, retry and restart tests.

![Sentinel dashboard with synthetic accounts](docs/sentinel-overview.png)

## Detection evidence

Try **Run simulation → Order verification · 5 tickets**. Inspect ticket 4
for a customer dispute below the model threshold and ticket 5 for conflicting
responses. [Panel demo, broker research and results](docs/ORDER_CHECKS.md).
Responses are scripted in the simulation. The separate provider interface
is disabled by default. There is no live broker connection.

The [order-only takeover test](docs/TAKEOVER_STUDY.md) kept 498 API and
automation reviews fixed on ten new populations. It gained 22 takeovers
and lost 21. Results varied by population. The experimental ranker remains
offline and the dashboard continues to use review-5.1.

The [Phase 4 revision and panel guide](docs/PROFILE_STUDY.md) compares
three approaches at the same analyst workload. The current engine and
the new profiles both found 190/300 scripted incidents. The new profiles
lost automation coverage, particularly on rounded timestamps. Sentinel
retains review-5.1. These experimental rankings are available by replay.

Select **Run simulation → Broker activity · 500 accounts** for the
[revised simulation and panel walkthrough](docs/BROKER_STUDY.md).
This preset includes device notices, API retries and declared strategies.
The [research review](docs/BROKER_RESEARCH.md) connects each design choice
to a paper, broker workflow or open-source implementation.

Try **Run simulation → Session comparison · 2 accounts** to see the
[Phase 9 session study and panel demo](docs/SESSION_STUDY.md). Both accounts
submit three ₹1,200 orders. Only one has the additional login evidence.
The experimental signal is visible in the event log. It would have found
51 more scripted takeovers and flagged 23 more legitimate sessions on the
May challenge. Review-5.1 still controls the investigation queue.

The [Isolation Forest study and panel walkthrough](docs/FOREST_STUDY.md) measures which reviews the model changes. In the dashboard, expand **How was this scored?** for a newly scored event to compare the same policy with and without the Forest boost.

The [March challenge and operator guide](docs/PHASE9_FOLLOWUP.md) explains why review-5.1 remains active, how the alternative affected legitimate users and how to test optional scoped approval records.

The [Phase 9 external challenge](docs/PHASE9.md) combines NSE price references with scripted account activity and separately tests Nasdaq cancellation timing. The 80/96 incident hits and 46/96 legitimate lookalikes flagged apply only to the designed scenarios. The report also covers delayed input and recovery from a backup.

The `/v2` backend
persists account history and ranks open cases with explanations and analyst
notes. Across five new synthetic runs it found 49/50 planted incidents and
generated 44 false investigations. It still flagged 35/50 legitimate
lookalikes. Real broker performance remains unknown.

See the [walkthrough and evidence](docs/PHASE5.md), [per-run measurements](docs/phase5-results.csv)
and [roadmap](PROGRESS.md). The dashboard uses `/v2` for all scoring and investigation work.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase5 --suite demo --cases
```

Phase 3 adds an offline [multi-session simulation benchmark](docs/SIMULATION.md).
The original unversioned replay endpoint and historical evaluation remain available.
With the project virtual environment installed, run these from the repository root.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m threat_detection.ingestion.simulation --preset demo
.\.venv\Scripts\python.exe -m threat_detection.evaluation.input_coverage
```

The first command checks the order ledger and case assignments. The second
compares the amount of variation in the old and new training inputs. Neither
changes the model used by the API.

The [Phase 4 detection report](docs/PHASE4.md) compares review workload,
misses and false alarms on the new simulator. To inspect individual decisions
after setting `PYTHONPATH` as above, run the following command.

```powershell
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase4 --suite demo --cases
```

The unversioned routes retain the original scoring policy.

## Current implementation

- `ingestion/`: canonical `NormalizedEvent` contract, abstract broker adapter
  extension point, configurable flat-field mapper, and seeded synthetic source
  with account takeover, API abuse, and automated trading scenarios. No
  broker-specific mapping or live connection is included.
- `features/`: online order-size/value statistics, account device and login
  history, per-client request rates, matched order-cancel timing, and Indian
  regular-session context.
- `detection/`: explainable rolling z-score rules plus a separately fitted
  Isolation Forest anomaly layer. The original `/score` combines them by taking the larger
  score and returns both layer scores; a Forest-only outlier reaches the review
  threshold but is not promoted to high severity; the Forest does not assign
  attack types.
- `evaluation/`: ground-truth-safe replay, clean-stream model fitting and
  calibration, scenario and event recall, false-positive rate, per-attack-type
  recall, and per-event processing latency.
- `api/`: FastAPI `/health`, `/score`, optional mapped `/score/source`, `/events`,
  and synthetic replay endpoints, plus the local dashboard and bounded SQLite
  event-summary history. The separate `/v2` routes use correlated behaviour
  with Forest assistance and retain case decisions, account baselines and peer data.

The ingestion `base.py` defines `EventSource` and `BrokerEventAdapter` contracts;
the feature and detection `base.py` files define `FeatureExtractor` and
`AnomalyDetector`. `NormalizedEvent` is the shared input model. At API import, the legacy Forest is fit and calibrated
on separate, reproducible normal-only synthetic streams. The model remains in
memory for that process, and Forest scoring is held during account cold start.
The dashboard prepares a separate v2 model on demand. It supports three
simulations, normalized JSON submissions, account search, risk explanations,
case decisions, event timelines and CSV export. A provider adapter must map source fields to the
canonical event before submission; the UI does not connect to a broker. Recent
score summaries persist in local SQLite at `data/events.sqlite3` by default;
set `THREAT_DETECTION_DB_PATH` to choose another file. The legacy extractor
and fitted models remain process-local. The v2 submitted workspace restores
account features after restart. SQLite history has no
authentication or encryption, so this is for local demonstration only. A
production broker deployment needs secured storage, access control, retention
policy, and durable baseline/model lifecycle. Kafka, graph-based fraud rings,
and adversarial evasion tests remain future work.

## Setup

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
```

## Run tests

```powershell
pytest -q
```

## Run the fixed-seed evaluation

```powershell
$env:PYTHONPATH = "src"
python -m threat_detection.evaluation
```

The command reports z-score, Isolation Forest, and combined results on the same
fixed evaluation seed. The forest is fit on a separate normal-only stream and its
alert cutoff is calibrated on another normal-only stream. Read measured results
and limitations in [docs/EVALUATION_BASELINE.md](docs/EVALUATION_BASELINE.md).
Run the curated magnitude/timing challenge cases with
`$env:PYTHONPATH = "src"; .\.venv\Scripts\python.exe -m threat_detection.evaluation.variants`;
these remain synthetic checks, not independent broker validation.

## Run the API locally

```powershell
uvicorn threat_detection.api.main:app --app-dir src --reload
```

To enable flat source-event mapping, set the canonical-to-source field map
before starting the API. This example expects `id`, `trading_account`,
`occurred_at`, `action`, and `session` fields and maps `TRADE_EXECUTED` to
`ORDER`:

```powershell
$env:THREAT_DETECTION_FIELD_MAP = '{"event_id":"id","account_id":"trading_account","timestamp":"occurred_at","event_type":"action","session_id":"session","order_value":"amount"}'
$env:THREAT_DETECTION_EVENT_TYPE_MAP = '{"TRADE_EXECUTED":"ORDER"}'
$env:THREAT_DETECTION_API_KEY = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
```

In the same PowerShell session, start the API with the command above. Then send
a flat mapped event to `POST /score/source`. The route is disabled
without a mapping and bearer key. Send the key in the `Authorization: Bearer`
header. The route does not establish a broker connection or support nested
payload transformations. The static key gate is a local integration safeguard,
not production identity management; use a managed authentication layer before
exposing the API to a broker network.

Then open `http://localhost:8000/docs` or check `http://localhost:8000/health`.
The analyst dashboard is at `http://localhost:8000/`.

## Run with Docker

Use the [Phase 8 launch guide and test report](docs/PHASE8.md). The protected
local package serves the dashboard and v2 API on loopback port 8080. It
requires a generated access key. Submitted history survives container
replacement using a named volume. Simulation data is temporary.

## Team

Three-person IDP team, Aug 2026–Mar 2027.
