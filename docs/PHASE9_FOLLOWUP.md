# Phase 9 follow-up · Can we recover the misses safely?

**Decision** · Keep review-5.1. The proposed change recovered every known
miss but raised more false alarms in the new challenge. We shipped an
optional way to supply reviewed permissions to the Docker package. Neither
the default scores nor the model changed.

## How the comparison stayed fair

- February was diagnostic. We reproduced all 192 original unconfirmed
  arm-level alert counts exactly. The 16 misses were eight six-request
  bursts and eight three-cancellation sequences across eight equities.
  The 46 flagged controls were 22 device replacements and 24 authorised
  algorithms. These repetitions are not independent customer histories.
- Commit 6dcd46e froze the [fresh fixtures and acceptance rules](MARCH_PROTOCOL.md)
  and [19 file hashes](march9.sha256). Commit acea3ef froze the challenger
  before either replay. The benchmark uses the earlier model and calibration.
  Only one candidate was scored. March is now a known regression set.
- We retrieved 19 March 2026 CM UDiFF final ZIPs from the
  [NSE archives](https://www.nseindia.com/all-reports), covering 152
  equity-days. Archive requests for March 3, 26 and 31 returned 404.
  The first 15 available dates supplied history and the last four supplied
  reference prices for separate scenarios. Real prices scale the orders.
  The accounts, permissions, labels, requests and timings are synthetic.
- Each pair shares its prior history. The detector receives only normalized
  observations. An incident hit or flagged lookalike requires at least one
  review during that arm's target sequence. The 288 distinct prior histories
  produced 48 earlier alerts across 40 histories under both policies. Count
  them once, separately from target outcomes.
- The challenger raises a subthreshold score to the review boundary for
  an exceptional concentration of successful requests relative to an
  established client's prior daily peaks, or unusually consistent short
  cancellation lifetimes with precise timestamps. It cannot lower an
  existing unconfirmed review. See [exact logic](../src/threat_detection/evaluation/followup.py).
  These are proposed engineering rules, not exchange standards.

## Results with no external approvals

| Sample | Existing hits | Proposed hits | Existing controls flagged | Proposed controls flagged |
| --- | ---: | ---: | ---: | ---: |
| February diagnostic, 96 pairs | 80 | 96 | 46 | 54 |
| March account access, 96 pairs | 69 | 69 | 52 | 52 |
| March API activity, 96 pairs | 62 | 71 | 24 | 28 |
| March automation, 96 pairs | 74 | 80 | 74 | 79 |
| March total, 288 pairs | 205 | 220 | 150 | 159 |

On March the candidate gained 15 hits and lost none. It added four API
and five automation false alarms. That violates the predeclared rule
against increasing legitimate reviews in any category. The new controls
include successful refreshes and manual order changes. Counting only
service outages as controls would miss this problem.

**A hard limit** · In 116 of 288 March pairs, both arms had exactly the same
observable inputs, including the prior history. These comprised 20 identity,
32 API and 64 automation pairs. An identical decision must get at least one
side of each conflicting pair wrong. This deliberate ambiguity limits what
behaviour alone can establish. It is not a population error estimate.

## What trustworthy context could change

We applied the existing Phase 5 scoped confirmation logic to the first two
of every three eligible controls. That covered 44 February controls and 107
March controls (64 replacements and 43 authorised algorithms). This selects
records before looking at severity. The exercise assumes approvals exist
only for eligible controls. No live system supplied them.

| Existing policy | No approvals | Partial correct approvals | Every eligible control approved |
| --- | ---: | ---: | ---: |
| February legitimate arms flagged | 46 | 15 | 0 |
| March legitimate arms flagged | 150 | 79 | 48 |

The partial March result includes 17 device replacements, 24 API controls
and 38 automation controls. No API calls were exempted. On the **wrong
approval stress test**, applying all eligible approvals to incident
counterparts reduced baseline hits from 205 to 143. The 62 suppressed
hits included 12 identity cases and 50 automation cases. This deliberately
extreme case illustrates the cost of trusting a wrong record. No automatic
approval or trade blocking was introduced.

[February results](feb-comparison.csv) and [March results](march-comparison.csv)
contain alert counts per arm. A positive count is one flagged scenario.
The suffix `_prior` counts earlier alerts. The suffix `_partial` uses the
partial correct approvals. The suffix `_all_grants` shows complete coverage
on controls and the wrong-approval stress test on incident counterparts.
The size column is shares, requests or matched order cycles by category.

## Secondary workload check

We also ran the unchanged simulator with three further 500-account populations.
Both policies produced the following case counts without confirmations.

| Seed | Events | Incidents found | Controls flagged | Cases | False cases |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1901 | 64,685 | 10/10 | 7/10 | 19 | 9 |
| 1902 | 63,498 | 10/10 | 7/10 | 19 | 9 |
| 1903 | 64,959 | 10/10 | 7/10 | 17 | 7 |

Changing seeds alone would have missed the March regression. These runs
reuse one generator and do not resolve the absent independent labels.

## Operator setup and verification

The standard Compose deployment loads no approvals. For the optional
mode, follow the [Phase 8 setup](PHASE8.md) to set the access key. Prepare
a reviewed JSON array outside Git using the [Phase 5 schema](PHASE5.md).
The service reads a UTF-8 file once at startup, limited to 1 MiB.
Each reference must be unique. The same account, session, device and
kind may have adjacent intervals. Overlaps fail startup. Choose either the
file or the inline setting. The operator controls the file on the host.
A read-only mount prevents application writes and provides no proof of
authenticity. Use fictional data only until a trusted source is available.

```powershell
$env:SENTINEL_APPROVAL_FILE = (Resolve-Path .local-data/approvals.json).Path
docker compose -f compose.yaml -f compose.approvals.yaml up --build --force-recreate -d --wait
```

Recreate the service after changing or revoking records. To disable,
recreate with only `-f compose.yaml`. Saved decisions remain historical.
The Docker test uses fictional records and checks that a fourth matched
cancellation is covered and the fifth is reviewed after container replacement.

## Reproduce the study

Use the [February archive instructions](PHASE9.md) plus the March ZIPs
listed in the manifest under `.local-data/p9fresh/`. Keep the original
filenames. Example [NSE March 2 archive](https://nsearchives.nseindia.com/content/cm/BhavCopy_NSE_CM_0_0_0_20260302_F_0000.csv.zip).
Run in PowerShell from the repository root.

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m threat_detection.evaluation.followup
.\.venv\Scripts\python.exe scripts/population_check.py
.\.venv\Scripts\python.exe -m pytest -q
git diff --no-index --ignore-space-at-eol docs/feb-comparison.csv .local-data/feb-comparison.csv
git diff --no-index --ignore-space-at-eol docs/march-comparison.csv .local-data/march-comparison.csv
```

The archive replays run locally. GitHub checks the synthetic fixtures,
policy safeguards and Docker path. Before another scoring change, collect
independently authored scenarios with observable permission evidence,
including incorrect or expired approvals. Do not reuse March for tuning.
