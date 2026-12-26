# Phase 5 · Account risk and investigations

**What an analyst gets** · A ranked list of accounts, an explanation of the
strongest signal, a timeline and a case that can be investigated, escalated
or closed. A later alert can reopen that day's case. The service never
executes or blocks trades. The [existing dashboard](../README.md) still
uses the earlier API. Connecting the investigation workflow is Phase 6.

## Evidence and limits

Each row compares the same events and alert threshold. The baseline is
the [Phase 4 correlation plus Isolation Forest candidate](PHASE4.md).
The candidate is the new `/v2` policy. The old dashboard uses a separate
z-score and Forest ensemble. All results below use simulated traffic and
**zero operator confirmations**.

| Population | Planted incidents found | Investigations | False investigations | Legitimate lookalikes flagged |
|---|---:|---:|---:|---:|
| Five new seeds 501–505 | 49/50 → 49/50 | 277 → 93 | 228 → 44 | 35/50 → 35/50 |
| Earlier seeds 309–313 | 49/50 → 50/50 | 268 → 91 | 219 → 41 | 33/50 → 33/50 |
| Stress 410 | 7/10 → 10/10 | 44 → 17 | 37 → 7 | 5/10 → 6/10 |
| Demo 42 | 10/10 → 10/10 | 56 → 17 | 46 → 7 | 7/10 → 7/10 |

The five new runs each have 500 accounts. Together they cover 325,211
events and 33,657 active account-days. An active account-day means one
account with at least one event on a given date in India. An incident
counts only if one of its own events triggers a review. A false
investigation is an alerted account-day with no such hit. A single case
can contain several independent activities. Analysts need the timeline.

- False investigations fell **80.7%** on the five new runs, from 6.77 to
  1.31 per 1,000 active account-days. Total workload was 2.76 per 1,000,
  inside the experimental budget of five. Review precision increased
  from 17.7% to 52.7%. Real incident prevalence could change that sharply.
- The new policy generated 373 alerts including 84 benign alerts, compared
  with 706 including 417 benign alerts. Grouping absorbed 280 repeat
  alerts into existing cases. Both policies use the same grouping rule.
- All 49 detected incidents included a matching suspected pattern.
  All 373 alerts had an explanation. The latter checks for nonempty text,
  leaving clarity and usefulness for user testing.
- The older seeds and combined stress case were known during design.
  Treat them as regression tests. Stress mixes missing devices, rounded
  timestamps, extra customers and a volatile day. The new seeds change
  populations within one simulator. Its scenario definitions, calendar
  and assumptions remain shared. Further tuning requires new checks.

| Suspected activity | Found on new runs | Similar legitimate activity | Flagged on new runs |
|---|---:|---|---:|
| Account takeover | 19/20 | Replacement device | 19/20 |
| API abuse | 15/15 | Service recovery | 1/15 |
| Suspicious automation | 15/15 | Authorised algorithm | 15/15 |

**The open problem is permission.** Trading behaviour alone leaves
authorised automation hard to distinguish from suspicious automation.
MFA also occurs in simulated takeovers. A broker would need to supply
independent, timely evidence of authorisation. Clearing these accounts
using the simulator's hidden permissions would leak the answer. A
legitimate review outcome never grants a future exemption.

## Decisions the panel can inspect

1. **What does ML do?** A 200-tree Isolation Forest (random state 42)
   learns normal activity on seed 107. Seed 208 supplies a separate
   reference distribution and 3,366 active account-days for calibration.
   A rarity above the 95th percentile can increase correlated evidence by
   up to 50%. Multiplying zero still gives zero. A burst with substantial
   server errors receives no ML increase. The baseline must exceed 1.4
   in evidence units to reach 50 on the priority scale. The model helped
   find five additional incidents in Phase 4 at a cost of 17 extra false
   reviews versus correlation alone. Phase 5 keeps that model fixed to
   measure the contribution of changes in policy.
2. **Why hesitate on a new API client?** Fewer than three completed
   active days leave little basis for estimating its typical peak.
   When a baseline alert has fewer than six requests in ten seconds
   and fewer than twenty in a minute, cap it at 45. Either burst
   threshold keeps the original score. A slower incident on a new
   client could slip through. This check accounts for all 333 event alerts
   removed across the five new runs. The separate demo removed 75.
3. **What if the order is small?** A successful password login on an
   unseen device, at least two hourly bins away from every prior login
   time after at least three successes, can trigger review at 55 when
   followed by an order within five minutes in the same session on that
   device. This catches the earlier miss on `SIM-312-000161`. If device
   data is absent on both records, a rare password login and an order
   at least five times the comparison median can trigger review. With
   fewer than three prior orders, the comparison needs at least ten
   other accounts with orders in the instrument. Different budgets can
   make that comparison misleading.
4. **What if timestamps are rounded?** Skip timing regularity when
   precision is inadequate. Match each cancellation to a distinct
   order in the same session within 30 seconds. Four such cancellations
   in 20 seconds can justify review at 55. Stress recovered two
   takeover incidents and one automation incident. It also flagged
   an extra authorised algorithm.
5. **What did we miss?** On `SIM-503-000186`, an unfamiliar device and
   rare login with MFA preceded an INR 16,300.28 order. The account
   lacked sufficient personal history and the median of 131 peers was
   INR 19,553.80. Neither the value signal nor the password rule fired.
   Lowering the threshold for all MFA users risks more false reviews
   during legitimate phone changes.

These cutoffs are engineering choices. A score of 55 means review the
evidence. It does not mean a 55% chance of fraud. The confidence label
describes available context. The policy stores both the baseline and
the final priority, with the reason for a change.

## Reproduce the measurements

Run from the repository root after [setup](../README.md#setup).
Measurements used commit `22221c2` on Windows with Python 3.13.14.
The model ID is `synthetic-forest-107-208-v1` and the policy ID is
`review-5.1`. The dependency files allow version changes, so keep
the environment fixed when comparing future changes.
The [per-run CSV](phase5-results.csv) contains both methods for each seed.
The JSON output also reports event-level reasons for added and removed
alerts. Baseline explanation and pattern columns are blank because
the store retains only the original numeric score alongside the final decision.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase5 --suite demo
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase5 --suite regression --cases
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase5 --suite stress --cases
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase5 --suite fresh --cases --json
```

The evaluator sends normalized events into the same risk store used by
the API. It scores batches of up to 2,048 using a temporary in-memory
SQLite database. Only then does it compare decisions with labels. It
checks that stored alert and case totals agree with the evaluator.
Tests also rerun the development population with labels removed and
compare every decision, check the trained population stays separate
and compare individual and batched scores with the Phase 4 model.

## Local walkthrough

Use one worker on the loopback interface. Leave the optional key unset for
this local example. Start the service in the repository root.

```powershell
.\.venv\Scripts\python.exe -m uvicorn threat_detection.api.main:app --app-dir src --host 127.0.0.1 --port 8000
```

In another PowerShell window, prepare the model and investigate the leading
demo case. Rerunning the demo replaces its cases and notes in memory.
Submitted records live in a separate workspace.

```powershell
$base = "http://127.0.0.1:8000/v2"
Invoke-RestMethod -Method Post -Uri "$base/model/prepare"
Invoke-RestMethod -Method Post -Uri "$base/demo/replay?preset=demo"
$first = (Invoke-RestMethod "$base/cases?demo=true&status=open").cases[0]
$first.peak_record
$timeline = (Invoke-RestMethod "$base/accounts/$($first.account)/events?demo=true&limit=500").events
$timeline | Where-Object { $_.case_id -eq $first.id } | Select-Object timestamp, risk_score, explanation
$caseUrl = "$base/cases/$($first.id)?demo=true"
$body = @{ revision = $first.revision; status = "investigating"; note = "Checking account context" } | ConvertTo-Json
Invoke-RestMethod -Method Patch -Uri $caseUrl -ContentType "application/json" -Body $body
(Invoke-RestMethod $caseUrl).actions
Invoke-RestMethod "$base/summary"
```

| API under `/v2` | Purpose |
|---|---|
| `GET /summary`, `POST /model/prepare` | Counts, readiness, policy and model versions. Warm once per process before timed requests. |
| `POST /score`, `POST /score/source` | Submit one [normalized event](../EVENT_SCHEMA.md) or a configured flat record. |
| `POST /demo/replay?preset=demo` | Replace the simulation with 500 accounts. The default preset is development with 50. Stress has 550. |
| `GET /accounts`, `GET /accounts/{account_id}/events` | Rank by highest pending case priority. View recent scored events, newest first. |
| `GET /cases?status=open`, `GET /cases/{id}` | Filter cases by status or inspect one case and its action history. |
| `PATCH /cases/{id}` | Send current revision, note and status. Status can be open, investigating, escalated, legitimate or resolved. |

List routes support `limit` from 1 to 500 and a nonnegative `offset`.
Use `demo=true` for demo reads and decisions. Refresh the list after a
replay since demo IDs can be reused. The optional `THREAT_DETECTION_API_KEY`
enables a shared bearer check for all v2 routes. Mapped submission requires
both a key and a configured mapping. Local use only. The legacy endpoints
retain their earlier access rules.

### Optional confirmation from the operator

Before starting the process, the operator can set
`THREAT_DETECTION_CONFIRMATIONS` to a JSON array. This fictional entry
illustrates the schema.

```json
[{
  "kind": "automation",
  "reference": "example-approval",
  "account_id": "example-account",
  "session_id": "example-session",
  "device_id": "example-device",
  "valid_from": "2026-01-15T10:00:00+05:30",
  "valid_until": "2026-01-15T10:30:00+05:30",
  "max_cancels_per_minute": 4
}]
```

Only submitted activity uses this configuration. Both related events must
fall inside the interval, including the start and excluding the end. The
account, session and device must match. The automation limit applies to
matched cancellations in the trailing minute (allowed setting 1–99).
For `replacement`, supply `max_order_value` instead. That path also
requires a recent MFA login on an unfamiliar device. A covered alert is
lowered to 35 with its reference and original score retained. The tests
exercise wrong identities, times, missing devices and activity exceeding
the agreed bound. A stale or overbroad approval can still hide risky
activity. This configuration demonstrates the interface. A broker-managed
authority, expiry updates and revocation workflow remain open.

## Reliability and timing

- SQLite commits the decision, event fingerprint, case, account history and
  peer updates together. Sending an identical event again returns the
  original result with `duplicate=true`. A conflicting ID, earlier timestamp
  or stale decision revision returns HTTP 409. Order is global because
  the peer comparison also uses other accounts. Real feeds will need
  sequencing and a policy for late data.
- File-backed submissions survive restart. A local process restart test
  retained an investigating case, recognised the retry of request 100
  and counted the next event as request 101. Demo data is process-local.
  The model is rebuilt from fixed seeds. It still needs a managed version
  and recalibration process for a real population.
- On Windows, a local warm run of 100 sequential single-account HTTP
  requests with file-backed SQLite took **31.55 ms mean, 48.17 ms p95**.
  Preparing the model took 5.82 seconds separately. A 66,360-event demo
  replay took 9.81 seconds and produced 83 alerts in 17 cases.
  Mean simulated time to accumulate enough evidence was **55.2 seconds**
  among the 49 hits on the five new runs. Measuring time to display in the
  analyst browser under realistic load is still required for the
  five-second processing target.
- The submitted workspace stops accepting new records past 5,000 accounts,
  150,000 events, 20,000 cases or 100,000 account/instrument pairs. These
  are local storage guards, not measured throughput. Histories have
  additional bounds. Recent windows retain at most 500 requests, 100
  cancellations and 500 pending order references per respective client,
  session or account. Capacity failures roll back. There is no automatic
  archival or late-event buffer.
- The database stores summaries, notes and sensitive behavioural state,
  including identifiers and amounts. The service omits raw payloads,
  unused IP telemetry and scenario labels from these tables. Keep the
  database private. Production use requires access controls, attributable
  analyst identities, protected storage, retention controls and validation
  with authorised provider data.
