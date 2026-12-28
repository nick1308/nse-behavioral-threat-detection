# Phase 4 detection experiment

This is the original experiment. See the [revised profile comparison](PROFILE_STUDY.md)
for the later broker populations, controls and current decision.

**Decision after the reserved runs** · Carry the Forest-assisted policy into
backend validation as a candidate. Keep correlation alone and the LOF variant
as controls. Leave the current API as the operational reference. The candidate
met the incident target in the five reserved runs but exceeded the false
review budget, flagged every authorised algorithm and fell to 7/10 in the
combined stress test. Real broker effectiveness remains unknown.

## Reproduce the evidence

Run from the repository root in PowerShell after installing the development
requirements. The [per-run CSV](phase4-results.csv) records 140 measurements.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase4 --suite demo --cases
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase4 --suite development
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase4 --suite holdout --json
.\.venv\Scripts\python.exe -m threat_detection.evaluation.phase4 --suite sensitivity
.\.venv\Scripts\python.exe -m pytest -q
```

Use `--cases` to see each planted case's peak candidate decision, including
misses. The scenario name comes from the evaluator after scoring. The JSON
includes calibration limits and workload, type breakdowns, ranking, evidence
coverage and simulated detection delay. Durations vary by machine. Results
below use frozen commit `4e90d04`, Python 3.13.14, scikit-learn 1.9.1,
NumPy 2.5.4, SciPy 1.18.1 and Pydantic 2.13.5 on Windows.

## Reserved results

The five runs contain 321,991 events across 33,751 active account-days.
Each has ten incidents and ten legitimate lookalikes. A hit requires
an actual incident event crossing the threshold. A wrong pattern can
still trigger a useful investigation. All 49 candidate hits also had
at least one matching pattern. The current policy had 46 matching hits.

| Policy | Incidents found / 50 | Controls flagged / 50 | Reviews | False reviews | Precision of reviews |
|---|---:|---:|---:|---:|---:|
| Current API at 50 | 48 | 48 | 6,174 | 6,126 | 0.8% |
| Z-score at 50 | 46 | 47 | 4,023 | 3,977 | 1.1% |
| Personal statistics | 43 | 42 | 251 | 208 | 17.1% |
| With event correlation | 44 | 29 | 246 | 202 | 17.9% |
| Isolation Forest alone | 19 | 34 | 229 | 210 | 8.3% |
| Local Outlier Factor alone | 15 | 15 | 114 | 99 | 13.2% |
| Correlation plus Forest | 49 | 33 | 268 | 219 | 18.3% |
| Correlation plus LOF | 48 | 32 | 253 | 205 | 19.0% |

The two legacy policies also ran with the same calibration budget as the
new ones. A large group tied at 60, so the strict threshold required a score
above 60. Both produced zero reviews and zero hits. The table shows their
normal operating points to preserve the actual comparison with the app.
The reduction from 6,174 to 268 reflects the whole redesign, including
calibration. Comparing against correlation alone isolates the incremental
effect of the ML-assisted policy at the same calibration budget.

| Seed | Hits | Reviews | False reviews | Controls flagged | Mean seconds to first hit |
|---|---:|---:|---:|---:|---:|
| 309 | 10 | 64 | 54 | 7 | 57.9 |
| 310 | 10 | 61 | 51 | 6 | 71.0 |
| 311 | 10 | 43 | 33 | 7 | 47.5 |
| 312 | 9 | 51 | 42 | 7 | 30.8 |
| 313 | 10 | 49 | 39 | 6 | 47.7 |

**Does ML help?** Forest assistance added five hits and lost none relative
to correlation alone, at the cost of 17 additional false reviews and four
more controls flagged. LOF added four hits for three extra false reviews.
Forest found one more incident than LOF across all five runs and generated
14 more false investigations. That single incident is weak evidence for
preferring one model. The high-recall candidate merits further validation.
The LOF alternative merits consideration under tighter staffing limits.

**Can analysts handle it?** The candidate flagged 735 events. Grouping by
account and IST date collapsed 467 repeated alerts into existing reviews.
Of 268 reviews, 219 had no flagged incident event, across 165 accounts.
That is 6.49 false reviews per 1,000 active account-days, above the
experimental calibration budget of five. The benign event false-positive
rate was 0.128%. A low event rate can still leave most reviews unproductive.
Retrospectively ranking each run's reviews by peak score put 29 useful
reviews in 50 top-ten slots, versus 30 for correlation alone and 30 for
LOF assistance. Equal scores use earliest peak time then account. This is
a retrospective evaluation of ranking, with no live queue implied.

**How soon?** Mean simulated time from first planted event to first hit
was 51.4 seconds among the candidate's hits versus 6.4 for the current
policy among its hits. The candidate waits for an order after a login or
for enough requests or cancellations. The original policy can alert earlier
on the login alone. The sets of detected incidents also differ. The separate
five-second processing target needs a measured path through the service and
dashboard. Offline batch speed cannot settle it.

## What the panel should challenge

| Suspected behaviour | Hits | Legitimate lookalike | Incorrectly flagged |
|---|---:|---|---:|
| Account takeover | 19/20 | Device replacement | 17/20 |
| API abuse | 15/15 | Service recovery | 1/15 |
| Suspicious automation | 15/15 | Authorised automation | 15/15 |

**Why did a takeover get through?** Account SIM-312-000161 used an unfamiliar
device at a rare login hour. Its order was ₹12,944 against a ₹44,754 median.
The rule requires a material increase in value. Forest support multiplies
existing evidence, so it cannot rescue a zero financial signal. A future
independent test should include a range of order sizes and login contexts.

**Why do legitimate accounts trigger reviews?** An unusual login followed
by a large trade can occur after replacing a phone. The detector checks
successful logins in the same session and on the same device within five
minutes. It compares order value with up to 60 earlier orders using the
median and median absolute deviation, which reduce the effect of an
occasional extreme order. With fewer than three orders, it discounts a
comparison against at least ten other accounts trading that instrument.
Those peers may have very different budgets. The feed also cannot establish
whether a regular cancellation pattern is authorised. The simulator's
hidden permissions must stay outside scoring. A broker would need to
supply a trustworthy permission record for that distinction.

**Why did API results improve?** The earlier rule sampled the first
request of each minute. A nearly constant history could make the second
request look extreme. The new rule uses trailing 10 and 60 second counts
and the upper quartile of up to 30 prior active days' peak minute counts.
Three or more server errors affecting at least a third of requests lower
priority and disable the ML increase. These are engineering choices.
The simulator specifically gives recovery cases many server errors, so
this advantage may shrink with different retry behaviour.

**Why keep the Forest as support?** It found only 19 incidents alone.
The hybrid uses rarity above the 95th calibration percentile to increase
existing evidence by up to half. Each method gets its own review cutoff.
Priority is a ranking score, never a probability of malicious intent.
LOF compares with nearby training examples and uses a 2,048-row sample.
Duplicate feature vectors produced extreme LOF ratios, so raw magnitudes
cannot be compared across models.

## Sensitivity and limits

| Input | Hits | Controls flagged | Reviews |
|---|---:|---:|---:|
| Demo | 10/10 | 7/10 | 56 |
| Same demo without devices | 10/10 | 7/10 | 56 |
| Same demo at second precision | 10/10 | 7/10 | 54 |
| Combined stress | 7/10 | 5/10 | 44 |

Coarse timestamps disable the timing regularity signal. Counts of matched
cancellations remain available. The stress run changes the seed, adds
new and returning customers, a volatile day and both telemetry changes.
It cannot isolate a single cause. All populations share the same simulator
and calendar. The 50 reserved incidents provide no independent broker data.

The offline experiment expects chronological inputs and retains seen IDs
for the full replay. It caps recent requests at 500 and cancellations at 100.
Missing client IDs share an account fallback. The next backend step needs
bounded state, restart and late-event handling, and single-event parity with
the frozen policy before it can serve analyst traffic.

## Decision before evaluating reserved accounts

The primary candidate is the correlated review policy with Isolation Forest
support. The fallback is correlation alone. Retain the original API and its
z-score component as references. All three trading-security scenarios remain
in scope. This experiment concerns analyst triage, with no trade blocking.

On development seeds 43–47, the first Forest-assisted policy caught 29 of
30 incidents but flagged 29 of 30 controls. Repeated server errors suggested
a service recovery explanation. After discounting those bursts, it kept 29
hits with 23 controls flagged and 71 reviews. The original API produced 663
reviews and 29 hits. The same development examples informed the change.
The new candidate merits an unseen check. Mistakenly flagging legitimate
automation and replacement devices remains a major open risk.

## Frozen evaluation protocol

1. Fit on clean seed 107, calibrate on separate clean seed 208. Learn one
   peak cutoff per method from 3,366 active account-days. Allow at most five
   reviews per 1,000 active account-days on calibration, an experimental
   workload assumption. At most 16 days may exceed the cutoff. Exclude a
   tied group in full when it would exceed that cap. Keep the API's normal
   threshold of 50 as a separate comparator.
2. Assess each method on the same five fresh account populations, seeds
   309–313, with 500 accounts, ten incidents and ten controls each.
   Evaluate ordinary event false alarms, incident hits by type, matching
   patterns, controls flagged, review precision, delay, and daily workload.
   Do not retune on these runs. Keep results for all five seeds.
3. Check the demo seed with devices omitted and separately with timestamps
   reduced to seconds. Report the combined stress preset separately.
4. Use the original synthetic objectives of at least 80% incident recall
   and under 10% benign event false positives. Also report the false review
   workload relative to the calibration budget. Never infer live readiness
   or end-to-end latency from these results. Recommend ML for further
   validation only if it adds incident hits relative to correlation alone.
   Report the corresponding lost hits, extra false investigations and
   controls flagged. Give the analyst visibility into missing permission
   evidence. A single detector cannot establish authorisation from this feed.
