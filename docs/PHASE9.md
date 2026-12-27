# Phase 9 · External market evidence and independent validation

**Decision** · Retain analyst review. The frozen policy found 80 of 96
scripted incidents and flagged 46 of 96 matched legitimate scenarios.
An analyst needs broker context to distinguish authorised activity.
Do not auto-block orders from these scores.

See the [follow-up evaluation](PHASE9_FOLLOWUP.md) for the short-burst candidate, permission risks and March results.

## What is independent?

The exchange observations come from external sources. The challenge code
uses separate scenarios from the training generator, with fresh SQLite
state for each arm. The developer knew the rules. The teammate blind study
is pending. No broker supplied verified account takeover or abuse labels.

The [protocol](PHASE9_PROTOCOL.md) and [25 file hashes](phase9.sha256)
were committed in 7a9db1f and the first scorer in 81d659e before scoring.
Policy review-5.1 and model synthetic-forest-107-208-v1 stayed unchanged.
The model still fits synthetic training and calibration histories.

**Correction after the first run.** Closing prices were unavailable at
the scripted morning order time. The corrected history uses that day's
opening price as a reference and the challenge uses the preceding close.
The original and corrected runs matched on every published case and timing
row. Use `--original` only to reproduce the superseded assumption.

## Indian market challenge

The [NSE reports archive](https://www.nseindia.com/all-reports) supplied
20 weekday CM UDiFF final bhavcopies for 2–27 February 2026. We validated
160 EQ symbol-days across the eight configured equities. The first 15 dates
supply history. Day 16 hosts the challenge. Four subsequent dates were
checked for coverage only. Prices provide realistic rupee scales. We invented
the quantities, client identities, sessions, logins and API responses.
No order represents a verified client execution.

Each pair has the same prior activity. Only normalized events enter the
detector. The evaluator groups results afterward. A hit requires a review
during the target sequence. No prior-history alert occurred. See the
[256 arm summaries](phase9-cases.csv), including 64 extra confirmation runs.

| Scripted scenario | Incident hits | Legitimate arms flagged | Incident alerts / cases | Simulated time to first review on hits |
| --- | ---: | ---: | ---: | ---: |
| New device and order | 32/32 | 22/32 | 32 / 32 | 30 s |
| API burst and service recovery | 24/32 | 0/32 | 264 / 24 | 3.5 s |
| Repeated cancellations | 24/32 | 24/32 | 128 / 24 | 6.25 s |
| Total | 80/96 | 46/96 | 424 / 80 | Varies by scenario |

The lookalikes produced 150 alerts grouped into 46 cases. Across both arms
574 alerts became 126 investigations. This workload reflects an artificial
50/50 mix. Different symbols repeat the same API sequence, and the eight
symbol repetitions share one design. Treat these as test coverage counts.
A population accuracy estimate or confidence interval would be misleading.

**Misses.** All eight six-request cases and all eight three-cancellation
cases went unflagged. The smallest patterns offer limited evidence. Lowering
a threshold on the same challenge would bias the next result. The takeover
sequence includes several simultaneous changes, so 32/32 says little about
other circumstances. Timing measures event timestamps from the first
scripted observation. The order arrives 30 seconds after login and provides
the evidence for review. This is separate from processing or UI latency.

**False alarms.** MFA alone did not clear larger unusual orders. Identical
cancellation observations gave identical decisions in both arms. For the
separate confirmation run, an assumed valid approval scoped to account,
session, device and five minutes covered up to INR 1,000,000 for replacement
or 20 cancellations per minute for automation. None of those 64 legitimate
arms triggered review. These are illustrative approvals provided by the
test. Wrong approvals can also suppress a genuine incident with identical
evidence. There is no verified broker permissions feed.

## Independent exchange timing check

The [LOBSTER data samples](https://php.lobsterdata.com/info/DataSamples.php)
contain Nasdaq historical order messages for 21 June 2012. Using the
[message definitions](https://php.lobsterdata.com/info/DataStructure.php),
we linked type 1 submissions with type 3 full deletions by order ID.
Partial deletions and trade executions do not count as full deletions.
Level-one coverage selects activity visible at the best quotes.

| Stock | Matched pairs available | Original trials with any review | Original trials with a probe review | Clustered trials with a probe review |
| --- | ---: | ---: | ---: | ---: |
| AAPL | 22,102 | 1/20 | 0/20 | 20/20 |
| AMZN | 13,843 | 2/20 | 0/20 | 20/20 |
| GOOG | 11,263 | 7/20 | 1/20 | 20/20 |
| INTC | 152,738 | 7/20 | 4/20 | 20/20 |
| MSFT | 154,915 | 2/20 | 0/20 | 20/20 |
| Total | 354,861 | 19/100 | 5/100 | 100/100 |

The pool contained 354,861 matched pairs. We sampled 66 per trial with
possible reuse across trials. We moved six short-lived pairs to a cluster
while preserving their lifetimes. Only reviews on those six probes count
in the last two columns. This prevents unrelated background activity from
receiving credit. [All 100 trial results](phase9-timing.csv) are available.
The exercise combines unrelated orders under one artificial account. It
shows timing sensitivity. Neither a deletion nor clustering establishes
manipulation. These US observations cannot establish NSE incident recall.

## Phase 8 follow-up

A separate offline simulation assigned four delay distributions to the
66,360 mixed demo observations, with occasional additional 120-second delays.
The buffer orders by timestamp and original sequence for ties. It returns
events behind the accepted time boundary for reconciliation and stops on
capacity exhaustion. The source sequence is available in this replay.
Independent feeds would need a reliable equivalent.

| Allowed event-time lag | Accepted | Held for reconciliation |
| --- | ---: | ---: |
| 0 s | 62,817 | 3,543 |
| 5 s | 66,105 | 255 |
| 125 s | 66,360 | 0 |

A 125-second delay is unsuitable for a five-second alert objective.
The buffer remains offline. The running service continues rejecting
cross-window late input explicitly. A future adapter needs durable
reconciliation and separate handling of time-sensitive alerts.

We took a SQLite backup after 59,724 committed observations and an analyst
note. After closing the primary database, we reopened the copy, resubmitted
the full stream, verified duplicate handling and recovered the remaining
6,636 observations from the source. Every decision, summary and the edited
case matched the reference. The backup depends on retaining the source
after the snapshot. Off-host storage, a full-day wall-clock soak, individual
analyst identity and live broker integration remain open.

## Reproduce from the repository root

Use the development environment from the README. The [manifest](phase9.sha256)
lists exact archive names. Obtain the NSE ZIPs from the reports archive
and the five level-one ZIPs from LOBSTER. The source directories are
[NSE CM](https://nsearchives.nseindia.com/content/cm/BhavCopy_NSE_CM_0_0_0_20260202_F_0000.csv.zip)
and [LOBSTER samples](https://php.lobsterdata.com/info/DataSamples.php).
Keep ZIPs under `.local-data/phase9/` and respect provider terms.
Only derived measurements and hashes are in Git.

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase9 .local-data/phase9 | Set-Content -Encoding utf8 .local-data/corrected9.json
.\.venv\Scripts\python.exe scripts/verify_phase9.py .local-data/corrected9.json
.\.venv\Scripts\python.exe -m threat_detection.evaluation.recovery
```

CI uses small invented parser fixtures. Full archive replay and the backup
drill were run locally. The next independent check is the teammate's
[frozen, unseen pairs](../CONTRIBUTING.md) before any policy tuning.
