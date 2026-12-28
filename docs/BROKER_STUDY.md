# Phase 3 revision · Broker activity panel guide

**The new simulator exposes a detection problem.** Review-5.1 flagged more
legitimate replacements than takeovers and more permitted strategies than
unauthorized automation. The API detector separated more cases, but missed
17 of 60 incidents. These are simulated outcomes. The priority for Phase 4
is to improve discrimination at a fixed investigation workload.

## Demonstrate it

1. Start [Sentinel](PHASE6.md), select **Simulation → Run simulation →
   Broker activity · 500 accounts** and run it. This replaces shared demo
   notes. The new run has 58,797 observations, 376 alerts and 68 daily cases.
2. In **Event log**, select **Alerts only**, search an account below and
   open the indicated time. The detail drawer shows the broker observations
   and the existing model explanation. Clear the alerts filter to inspect
   the earlier login or API request. Times are IST in January 2026.
3. Compare the two examples within each family. These were selected after
   replay for teaching. The following labels come from the offline answer key.

| Scenario | Account | Date and time | Priority | Observation |
|---|---|---|---:|---|
| Takeover | SIM-27001-000140 | 22 Jan 14:39:30 | 61.64 | Earlier app login with MFA and device notice |
| Legitimate replacement | SIM-27001-000139 | 14 Jan 09:40:04 | 76.27 | Earlier web login with MFA and device notice |
| API abuse | SIM-27001-000453 | 21 Jan 09:45:26 | 70.03 | Successful retry |
| Service recovery | SIM-27001-000441 | 12 Jan 11:25:41 | 61.17 | Successful retry |
| Unauthorized automation | SIM-27001-000403 | 19 Jan 12:39:28 | 55 | Declared strategy 2 |
| Authorized automation | SIM-27001-000337 | 14 Jan 12:17:21 | 55 | Declared strategy 1 |

**Panel question — Why does the phone replacement score higher?**
The score measures the strength of unusual behaviour under the existing
rules and model. A genuine customer can deviate more from their prior
activity than an unauthorized actor. The model sees personal order history,
login context and other observations. It has no independently verified
customer decision. The two cases are different customers with different histories.

## What changed and what we measured

The [research and protocol](BROKER_RESEARCH.md) were committed in
[49003f0](https://github.com/nick1308/nse-behavioral-threat-detection/commit/49003f0)
before the new generator. All three original threat categories remain in
scope. The original simulator remains available for training and historical
reproduction. The broker preset is a separate development population.
Its calendar, shared simulated quotes, integer-paise holdings, order
lifecycle and monthly participation schedule reuse the Phase 3 engine.

- Account budgets and preferred times vary monthly. Routine device changes
  can occur outside incidents. Both takeover and replacement scenarios
  can use password or MFA, trigger a device notice, change a password,
  view instruments and submit several orders. Larger budget shifts are
  sampled with probabilities 65% and 35% respectively.
- Both types of API burst can include HTTP 200, 429 and 503 responses,
  retry chains and varying interarrival times. A period with more errors
  is sampled with 25% probability for abuse and 75% for recovery.
- Both automation groups can occur on any previous profile type, with or
  without a declared strategy. Both have a mix of regular and irregular
  cancellations. The probabilities of regular timing are 65% and 45%.
- Those percentages are hypotheses chosen for overlap. The simulator
  still creates associations with labels. This exercise removes three
  deterministic shortcuts. It cannot rule out other statistical shortcuts
  or establish the prevalence of any behaviour at a broker.

The new fields are observational. The dashboard shows them, while the
fixed detector continues to use its original features. The optional offline
reply stream samples confirmations, disagreements, missing and late evidence.
Its probabilities depend on the case label. Using those replies to validate
the same labels would be circular. The evaluator never passes them to scoring.
The pre-existing operator approval feature is disabled during these runs.

## Results on three fresh populations

| Seed | Events | Incident hits /60 | Controls flagged /60 | Investigations | False investigations |
|---|---:|---:|---:|---:|---:|
| 27001 | 58,797 | 34 | 30 | 68 | 34 |
| 27002 | 61,131 | 29 | 27 | 58 | 29 |
| 27003 | 61,369 | 35 | 32 | 71 | 36 |
| Total | 181,297 | 98/180 | 89/180 | 197 | 99 |

| Threat | Incidents flagged | Legitimate counterparts flagged | Overlap observed |
|---|---:|---:|---|
| Account takeover | 14/60 | 17/60 | 43 incidents and 46 replacements used MFA |
| API abuse | 43/60 | 25/60 | 42 incidents and 54 recovery episodes contained HTTP 503 |
| Unauthorized automation | 41/60 | 47/60 | 35 incidents and 39 permitted strategies included a declaration |

An incident hit requires a review during a labelled event. All 98 hits
included a matching pattern. Each family has 60 incidents and 60 controls
on different accounts. This sample has 54.4% incident recall. The working
80% target was missed. 49.4% of challenging controls were flagged.
The per-event false-positive rate in each run was between 0.19% and 0.30%
because it includes the much larger volume of ordinary events. Daily cases
can arise outside named controls. 99 of 197 investigations had no incident hit.
The full [per-seed report](broker-results.json) includes event fingerprints,
medians, active days and control counts. Comparisons to the old 49/50 study
involve different populations and case definitions.

## Follow-up timing experiment

After seeing the three runs, we checked an assumption suggested by LOB-Bench.
[LOBSTER samples](https://php.lobsterdata.com/info/DataSamples.php) for
five Nasdaq stocks on 21 June 2012 supplied 354,861 linked submissions
and full deletions. Their median duration was 20.33 ms and 196,827
were under 100 ms. Across 9,368 simulated cancellations the median was
8,802 ms. Among 637 labelled automation cancellations the median was
1,401 ms and zero were under 100 ms.

We added an optional empirical clock to both automation groups. We sampled
with replacement from the 344,261 exchange durations up to 60 seconds,
rounded to milliseconds with a minimum of one. The cap fits the serial
session model. Timing draws use an independent deterministic random stream.
Later submissions can move in time and encounter different market prices.
The resampled median was 8 ms, with 374 of 637 below 100 ms. Automation
hits fell from 41 to 36 of 60 and authorized flags stayed at 47 of 60.
The other two families retained their counts. See [timing results](broker-timing.json).

The sample covers best quotes across different market participants. Retail
accounts, institutional orders and algorithms have different latency paths.
This stress experiment provides a sensitivity check. We cannot use the
Nasdaq distribution as an Indian retail ground truth. No exchange message
supplied the authorization label. The main demo uses the original synthetic
clock so the recorded results stay reproducible.

## Reproduction

Run from the repository root with the [development environment](../README.md#setup).
Use a fresh export folder for each run.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m threat_detection.ingestion.simulation --preset broker --export .local-data/broker-example
.\.venv\Scripts\python.exe -m threat_detection.evaluation.broker_study
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tests/browser/run.py
```

The export contains events.jsonl, ledger.jsonl, truth.jsonl, checks.jsonl
and manifest.json. Only events.jsonl goes into scoring. See the
[contract](../EVENT_SCHEMA.md) for field meanings. The browser check
requires a local browser, Node and Playwright. For the separate lifetime
experiment, place the [25 archived inputs](phase9.sha256) under
`.local-data/phase9` as in [Phase 9](PHASE9.md) and run
`.\.venv\Scripts\python.exe scripts/compare_broker_timing.py`.

## Follow-up

The [Phase 4 comparison](PROFILE_STUDY.md) tests the following priorities.
The scoped evidence helper remains separate from deployed scoring.

Evaluate account history, session transitions and device context separately
before combining them. Compare at the same number of daily investigations.
Treat device confirmation as evidence about the device alone. The existing
optional approval still applies an individual order ceiling. Testing a
replacement against cumulative exposure, delayed confirmations and wrong
approvals belongs in the scoring revision. Use new cases for acceptance.
