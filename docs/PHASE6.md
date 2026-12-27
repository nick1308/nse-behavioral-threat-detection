# Phase 6 · Sentinel analyst dashboard

Sentinel presents suspected account takeover, API abuse and automated trading
for human review. It never executes trades, blocks an account or contacts a
broker. The dashboard uses the [Phase 5 risk service](PHASE5.md) and the
[normalized event contract](../EVENT_SCHEMA.md).

## Start the demonstration

From the repository root with the [development environment](../README.md#setup)
installed, run one local worker.

```powershell
.\.venv\Scripts\python.exe -m uvicorn threat_detection.api.main:app --app-dir src --host 127.0.0.1 --port 8000
```

Open [Sentinel](http://127.0.0.1:8000/). The first visit prepares the model
and populates an empty simulation. Allow time for this before presenting.
Refreshing the page preserves the current simulation. A server restart
clears it. Running a new simulation replaces the shared demo and its
investigation history, including notes entered in other tabs.

![Sentinel risk overview from the standard synthetic run](sentinel-overview.png)

## A three-minute panel walkthrough

1. Start in **Simulation**. The standard run covers 500 accounts across 60
   active dates. There are 66,360 scored events, 83 alerts and initially
   17 pending cases. The chart defaults to the last 30 active dates.
   Its range changes that chart only. Hover or focus it and use the arrow
   keys to inspect exact counts. Small charts show the most recent 20
   active dates, or fewer for a shorter history.
2. Select **SIM-42-000464** from the queue. Its 18 alerts share one case.
   The highest-priority event shows 27 requests in a minute, 11 in ten
   seconds and no server errors. The account has limited client history.
   The analyst should check retries and client permissions before acting.
3. Expand **How was this scored?** The behaviour evidence is 4.400.
   Isolation Forest increases it to roughly 6.305. The raw cutoff is 1.400,
   so this example already qualified for review without the extra weight
   at the same cutoff. That does not tell us whether ML helps overall.
   For that comparison use the separately calibrated [Phase 4 runs](PHASE4.md).
4. Open **Timeline** to inspect the surrounding activity on the same
   Indian calendar day. Choose **Investigating**, add a note and save.
   Reopen **History**. The recorded decision time and the simulated event
   time differ because one is a real action and the other is a replay.
5. Open **Investigations**, select the account takeover pattern and inspect
   an order. Compare its value to the earlier median, check whether the
   evidence used personal history or other accounts, and discuss a phone
   replacement as a possible explanation. For automated trading, check
   whether cancellation timing was available and permission was known.
6. Select **Accounts** to search beyond flagged accounts. The **Event log**
   includes ordinary activity, alerts and events with missing evidence.
   The **Submitted events** workspace is separate. The JSON submission
   tool writes there, including when invoked from the simulation. Use
   pseudonymous test records, ordered by timestamp across the workspace.

![Evidence and contribution of Isolation Forest](sentinel-evidence.png)

## Optional two-account comparison

After the main walkthrough, run **Session comparison · 2 accounts**.
The [Phase 9 panel guide](SESSION_STUDY.md) explains the purple evidence
card, the two session filters and why the review queue stays empty.
The comparison replaces the current simulation and its temporary notes.

## Engineering decisions

| Panel question | Decision and trade-off |
|---|---|
| Where do the numbers come from? | The API counts records across SQLite before pagination. The overview uses one read transaction and caches immutable event aggregates until the event count changes. Case statuses and pending counts are read again. A change between fetching the overview and fetching a list can briefly make the views differ. |
| What is a case? | One account and IST calendar date with at least one alert. The queue ranks pending cases by their maximum priority. The breakdown counts individual alerts. A single case can include multiple patterns. The displayed pattern is the peak event's suspicion. |
| What do the scores mean? | The server converts evidence to a 0–100 priority, then applies policy checks. Review begins at 50. Red at 70 is a visual convention. The score is not a fraud probability. The trace records values used by the actual calculation. Older records without traces keep their original explanations. |
| Why keep the UI in FastAPI? | The local HTML, CSS, JavaScript and SVG charts work offline without a separate frontend build or external assets. FastAPI serves the files and the browser uses only the versioned risk API. The original scoring endpoints remain available for comparison. |
| How do cases stay current? | The browser checks event counts, case revisions and the demo generation every two seconds while visible. Checks pause while reading a drawer or editing a note. A revision conflict blocks stale saves. The browser sends a demo generation token to avoid saving against a reused ID after replay. Old clients that omit it only have revision checks. |
| What survives? | Submitted accounts, notes, scores and behaviour state persist with the file-backed configuration. Demo state is per process. Keep one worker for the demonstration. Closing a case leaves its history intact. A new alert can reopen it. |
| What can be exported? | CSV contains all matching rows from the current view, including rows beyond page one. Overview exports pending cases. The browser checks the workspace version before enabling the download. Large event exports still require memory and a stable workspace. Treat exported account identifiers as sensitive. |

## Verification

Run the Python suite from the project root. The optional full browser
suite uses the already available Node.js, Playwright package and Chrome
or Edge. No browser package is required by the running product.
Make sure Node can resolve `playwright` in your test environment.
The runner creates a new local service with an ephemeral port, temporary
SQLite database and test-only key. It never targets a running workspace.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
node --check src/threat_detection/api/static/dashboard.js
.\.venv\Scripts\python.exe tests/browser/run.py
$env:BROWSER_CHANNEL = "msedge"
.\.venv\Scripts\python.exe tests/browser/run.py
```

- The Python tests cover data validation, signal calculation, separate
  calibration, retries, rollback, restart, concurrency, case transitions,
  snapshot counts, day boundaries, filtering and demo replacement.
- The browser tests exercise access prompts, navigation, chart controls,
  all four replays, search, pagination, CSV, mobile widths, scoring details,
  notes, history, stale saves, missing data, rejected labels, duplicate
  submissions, automatic refresh and request failure recovery. GitHub
  Actions runs Python tests, both JavaScript syntax checks and demo checks.
  The interactive browser suite was run locally.
- Replaying the 12 populations in [the published CSV](phase5-results.csv)
  reproduced the baseline and candidate metrics, including per-pattern
  hit counts. This is a regression check against known simulations.

### Browser timing on Windows

On 26 December 2026 the full suite passed in headless Chrome and Edge
with a warm model and a visible dashboard tab. For each sample, the test
sent 15 synthetic API requests in sequence to the local file-backed
service and waited for the new pending account to appear on screen.

| Browser | First burst | Second burst | Third burst |
|---|---:|---:|---:|
| Chrome | 2,304 ms | 1,861 ms | 1,828 ms |
| Edge | 2,290 ms | 1,784 ms | 2,295 ms |

This includes sending the burst and waiting for the browser refresh.
It excludes model preparation, replay startup, a real broker transport
and sustained load. The 55.2-second mean in the Phase 5 analysis uses
the simulated incident clock. A case can require several events before
it accumulates enough evidence. A fast screen refresh cannot remove
that delay.

## Limits to state out loud

The five new Phase 5 populations still produced 44 false investigations
and missed one of 50 planted incidents. The service flagged 35 of 50
legitimate lookalikes. There is no independent broker validation or live
permission source. The shared key, if configured, is held in page memory.
The local analyst label does not identify an authenticated individual.
Real deployment still needs access control, protected storage, provider
integration, late-data handling, load testing and independent validation.
