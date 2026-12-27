# Phase 9 · Does Isolation Forest change analyst decisions?

**Recommendation** · Keep the hybrid provisionally. It found more scripted
incidents than every tested alternative on the April challenge. It also
flagged more legitimate activity than the behaviour-only policy. No method
passed the [advance criteria](FOREST_PROTOCOL.md). The experiment gives
no basis for replacing the policy, automating account restrictions or
claiming an optimal model.

## Show this to the panel

1. Launch the [protected dashboard](PHASE8.md) from the updated checkout.
   In Simulation, use the default 500-account demo. Use newly scored data.
2. Open **Event log**, select **Alerts only**, search for `SIM-42-000401`
   and open the 5 January 2026 event at 14:02:40 IST with priority 55.6.
3. Expand **How was this scored?** The same evidence at the same cutoff
   would have produced 44.64 without the Forest. The actual priority of
   55.62 crossed 50. This measures one event. Other events may still
   open a case for that account.
4. Contrast that with the top API abuse case in the unmodified demo.
   The Forest raised the evidence there, but the outcome was already review.

The new comparison uses the original policy context, including scoped
confirmations. It is calculated when a new decision is stored. Historical
records without this field omit the comparison. The field does not modify
scores or reclassify saved cases. Priorities are not fraud probabilities.

## What the model actually does

A 200-tree Isolation Forest fits clean simulated behaviour. Random feature
splits tend to isolate unusual observations in fewer steps. See the
[original paper](https://research.monash.edu/en/publications/isolation-forest/)
and [estimator documentation](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html).
Sentinel ranks each observation against separate calibration scores.
Only rarity above the 95th percentile increases behavioural evidence,
by up to half. Zero evidence stays zero. A service disruption disables
the boost. Identity checks, cancellation rules and sparse-history safeguards
still apply after the model. No approvals were supplied in this study.

**Two different questions** · Removing only the multiplier isolates its
direct effect at the deployed cutoff of 1.4. Recalibrating behaviour alone
asks what a separately deployed simpler policy might achieve. Its cutoff
was 1.353846. We used the same nominal ceiling of five reviews per 1,000
clean active account-days before policy checks, with strict tie handling.
Of 3,366 calibration days, Forest-assisted, behaviour-only, LOF-assisted
and standalone Forest used 16 each. Neighbour distance used nine because
of ties. Realized workload can differ, so this is not equal-volume testing.

## Evidence on newly constructed cases

The [protocol and fixtures](https://github.com/nick1308/nse-behavioral-threat-detection/commit/66d61ac)
and [comparison code](https://github.com/nick1308/nse-behavioral-threat-detection/commit/d9b694e)
were committed before scoring. April inputs are separate from February and
March. Twenty [NSE archives](https://www.nseindia.com/all-reports) supplied
opening prices for eight equities (160 symbol-days). April 3 and 14 archive
requests returned 404. The first 14 available dates supply two, six or
fourteen days of history. Six subsequent dates host the target sequences.
The developer knew the rules. Activity, labels, sessions and identities are
simulated. The split purchases, two-wave API calls and uneven cancellations
are deliberate stress cases. This is neither a blind study nor an estimate
of broker prevalence. Scores were not tuned after seeing results.

| Method | Access hits /120 | API hits /120 | Automation hits /120 | Total hits /360 | Legitimate arms flagged /360 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Current hybrid | 27 | 71 | 89 | 187 | 127 |
| Remove boost only | 18 | 64 | 76 | 158 | 96 |
| Recalibrate behaviour alone | 19 | 68 | 77 | 164 | 99 |
| Local Outlier Factor boost | 19 | 68 | 89 | 176 | 114 |
| Neighbour distance boost | 25 | 64 | 89 | 178 | 122 |
| Forest alone, diagnostic | 30 | 0 | 0 | 30 | 96 |

A hit requires a review on a target observation. Each pair shares prior
history. Prior activity counted once per pair yielded zero alerts for all
methods. We joined the labels after scoring. The standalone diagnostic
omits post-score safeguards to isolate rarity and is not a deployable policy.

- At a fixed cutoff, the Forest gained 29 incidents, lost none and brought
  30 shared detections forward in simulated event time. It added 31
  legitimate flags. It changed 2,266 target-event scores and moved 300
  target events into review. Several events can belong to one case.
- Against recalibrated behaviour, it gained 23 hits, lost none, detected
  26 shared cases earlier and one later, and added 28 legitimate flags.
  The additional controls were 10 access, three API and 15 automation.
- The current policy missed 173 of 360 stress incidents, including 93 of
  120 access cases. A split order can look ordinary in isolation. The
  current evidence relies heavily on individual order size and recent
  session context. That is a hypothesis for further testing, not a causal
  explanation for every miss.

## Five additional simulated populations

Seeds 8301–8305 each have 500 accounts. Across 327,052 events and 33,750
active account-days the actual SQLite scoring path reproduced ten study
metrics per population, including hits, false investigations, delays and
category counts. These workloads reuse the original simulation family.

| Method | Hits /50 | Lookalikes flagged /50 | Investigations | False investigations |
| --- | ---: | ---: | ---: | ---: |
| Current hybrid | 50 | 32 | 88 | 38 |
| Remove boost only | 50 | 32 | 84 | 34 |
| Recalibrate behaviour alone | 50 | 34 | 87 | 37 |
| Local Outlier Factor boost | 50 | 34 | 87 | 37 |
| Neighbour distance boost | 50 | 32 | 87 | 37 |
| Forest alone | 20 | 33 | 207 | 187 |

The direct Forest effect here was 2,805 changed priorities, ten extra
alerting events, three earlier incident detections and four more false
investigations. No new incident was found. A false investigation means
an alerted account-day without a hit, including ordinary activity outside
the 50 designed lookalikes. The two tables answer different questions.

## Alternatives and decision

[ADBench](https://arxiv.org/abs/2206.09426) studies how anomaly type,
supervision and noise affect model comparisons. Its benchmark is background
for testing alternatives locally. It provides no Sentinel performance data.

- [Local Outlier Factor](https://scikit-learn.org/stable/auto_examples/neighbors/plot_lof_novelty_detection.html)
  compares local density with nearby training observations. It avoided
  13 flagged controls but missed 11 incidents the hybrid found. Many
  repeated vectors can make density ratios unstable.
- [Nearest-neighbour distance](https://scikit-learn.org/stable/modules/neighbors.html)
  measures distance to the twentieth neighbour after standardization.
  It avoided five flagged controls but missed nine incidents. Both
  neighbour approaches use the same seeded 2,048-vector training sample.
  The Forest sees the full training set. These are practical configurations,
  not evidence that one algorithm is universally superior.
- [ECOD](https://arxiv.org/abs/2201.00382) estimates tail rarity feature
  by feature. We did not test it here. The present failure pattern makes
  additional session evidence a stronger next hypothesis than another
  measure of rarity on the same observations. Supervised learning still
  lacks independently verified account incident labels.

A decision to accept 23 extra hits for 28 additional legitimate reviews
requires an explicit workload or cost tradeoff. Our existing criterion
forbids lost hits. Retaining the current hybrid is a conservative choice.
A broker with limited staff could rationally prefer another operating point.

## Reproduction

Use Python 3.13.14 and scikit-learn 1.9.1 for the recorded Windows results.
Store the original ZIPs in `.local-data/if-study/` using the names in
[the hash manifest](april9.sha256). Example [NSE April 1 ZIP](https://nsearchives.nseindia.com/content/cm/BhavCopy_NSE_CM_0_0_0_20260401_F_0000.csv.zip).
Raw archives stay local. The verifier reads [saved results](forest-results.json)
and reruns the five reference populations. The first command below after
environment setup reruns all candidates and the April cases from source.

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m threat_detection.evaluation.forest_study | Set-Content -Encoding utf8 .local-data/forest.json
git diff --no-index --ignore-space-at-eol docs/forest-results.json .local-data/forest.json
.\.venv\Scripts\python.exe scripts/verify_forest_study.py
.\.venv\Scripts\python.exe -m pytest -q
```

In the saved JSON, added, lost, earlier, later, up and down describe the
named method relative to the current hybrid. Earlier and later refer to
the first alert among shared hits. Calibration is based on populations
107 and 208. April is now a regression set. The next test needs new data.
