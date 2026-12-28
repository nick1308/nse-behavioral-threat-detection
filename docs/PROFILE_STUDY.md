# Phase 4 revision | Can an analyst find more incidents in the same time?

**Keep review-5.1 in Sentinel.** At the same 325 review slots, the first
challenger found seven more takeovers and nine more API incidents while
losing sixteen automation cases. It tied the current backend at 190 of
300. Adding another machine learning component lost two hits. The system
still has substantial overlap between suspicious behaviour and permitted
activity. None of these counts measures real broker performance.

## The question to defend

An analyst has time to investigate a limited number of account-days.
Would a different way of ranking them surface more incidents without
sacrificing a threat family or bringing in more lookalikes? Review count
approximates effort. Actual minutes spent and harm prevented remain unknown.

The experiment used 500 accounts per population, 60 trading days and
20 scripted incidents plus 20 similar legitimate activities in each
family. The [plan](PROFILE_PROTOCOL.md) was pushed at `6450271` before
development. We revised the prototype once on the development population,
recorded the weaker first result and froze the implementation at `697a84f`.
Five new populations contained 301,231 observations. Accounts, fitting,
calibration and evaluation were separated. [Results and stream hashes](profile-reserved.json).

| Method | Takeovers /100 | Replacements /100 | API incidents /100 | Recoveries /100 | Automation incidents /100 | Permitted strategies /100 | Other reviews | Hits /300 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Current review-5.1 | 42 | 21 | 74 | 32 | 74 | 72 | 10 | 190 |
| New profiles | 49 | 19 | 83 | 56 | 58 | 49 | 11 | 190 |
| Profiles plus forest | 49 | 19 | 82 | 57 | 57 | 50 | 11 | 188 |

Higher incident counts and lower control counts are desirable. Each review
is charged once. A review earns credit only if its winning event is inside
the labelled episode and belongs to the corresponding family. Other reviews
include ordinary activity and any mismatch. The 135 uncredited reviews for
each of the first two methods are not an event-level false-positive rate.

| Population | Current hits | Profile hits | Current takeovers | Profile takeovers |
|---|---:|---:|---:|---:|
| 28111 | 38 | 40 | 9 | 14 |
| 28112 | 40 | 37 | 8 | 7 |
| 28113 | 36 | 40 | 6 | 11 |
| 28114 | 34 | 36 | 9 | 9 |
| 28115 | 42 | 37 | 10 | 8 |

The challenger won three populations. The gate required four, an overall
gain, no family regression and no rise in any family’s control count.
The takeover gain came primarily from two runs. Treat it as a hypothesis.
The earlier [broker study](BROKER_STUDY.md) tested the deployed threshold
on different seeds and credited detections during the case. Comparing its
percentages directly with the results here would conflate methods.

## Why these signals

| Investigation | Evidence from research and practice | Implemented decision and failure mode |
|---|---|---|
| Account takeover | [Wiefling et al.](https://arxiv.org/abs/2206.15139) evaluated login risk on a large online service. The [RBA notebook](https://github.com/das-group/rba-algorithm) provides a reference implementation. [FICO](https://www.fico.com/blogs/fraud-analytics-open-banking-behavioral-profiling) describes compact customer profiles. [Zerodha](https://support.zerodha.com/category/your-zerodha-account/your-profile/mail-queries/articles/new-device-alert) can notify before the second factor is completed. | Compare each submitted order with the median peak from up to 32 earlier sessions closed by logout. A familiar device can still produce evidence. A new phone contributes context. Missing IDs add no device points. Require two earlier peaks, giving less weight to sparse histories. A legitimate change in investment size can look identical. |
| API abuse | [MINES](https://arxiv.org/abs/2512.06906) investigates relationships between API operations and database constraints. [Envoy ratelimit](https://github.com/envoyproxy/ratelimit) illustrates scoping by request attributes. [Kite](https://kite.trade/docs/connect/v3/exceptions/) distinguishes throttling from service unavailability. | Within account, session and client, compare 10-second concentration with 60-second volume. A 503 or a matched recovery retry discounts part of the pressure. One failed request explains at most one matching retry. A 429 adds pressure. Recovery can still be busy. We lack the client's actual quota, server health and database records. |
| Unauthorised automation | [LOB-Bench paper](https://arxiv.org/abs/2502.09172) and [code](https://github.com/peernagy/lob_bench) motivated checking order lifetimes. [Upstox](https://upstox.com/developer/api-documentation/announcements/algo-trading-circular/) documents a configured strategy name. | Link cancellations to distinct submissions within the last minute for the same session and client. Measure count, share and dispersion of lifetimes. A strategy name carries no authorization weight. Regular authorized strategies may look identical. |

These sources motivate evidence choices. None supplies a validated set of
weights for this task. We implemented our own small, inspectable rules.
No external model weights or code were imported.

**Other options considered.** [US11354739B2](https://patents.google.com/patent/US11354739B2/en)
uses graphical representations for market abuse classification. Our observations
do not contain complete market depth or independent actor labels.
[Cloudflare's sequence approach](https://blog.cloudflare.com/protecting-apis-from-abuse-using-sequence-learning-and-variable-order-markov/)
is worth revisiting when endpoint order reflects a real workflow. Our generator
chooses three endpoints at random except for retries. A learned transition
model could primarily learn that design. The [India market](https://github.com/topics/india-stock-market)
and [simulator](https://github.com/topics/stock-market-simulator) topic lists
point to market tools. [ABIDES](https://github.com/jpmorganchase/abides-jpmc-public)
models market participants and message latency. This is useful for testing
timing assumptions. Exchange messages alone cannot tell us who controlled a
broker account or which strategy a customer authorized.

## How to explain a score

The [detector](../src/threat_detection/detection/profiles.py) computes evidence
before the evaluator sees any scenario label. The constants below are engineering
choices. Scores are ranking numbers. They have no probability units.

* **Order.** If five closed sessions had a typical maximum of ₹10,000,
  a ₹20,000 order doubles it. One doubling gives half the capped size
  signal. The size term contributes 0.36 and a previously unseen device
  adds 0.28, giving 0.64. A genuine replacement with identical observations
  gets the same number. The current session enters the baseline only at logout.
* **Requests.** Add the short count to half the minute count. Reduce it by
  half the fraction explained by unavailability or linked retries, counting
  each request once. Add half the number of throttles. Divide the result
  by itself plus six to bound priority. Timeouts, legitimate high throughput
  and missing error context can change the interpretation.
* **Cancellations.** After at least two matches, multiply cancellation share
  by a base of 0.2 plus a bounded count term of up to 0.5 and regularity
  of up to 0.3. The median absolute deviation measures typical distance
  from the median delay. Regularity contributes zero if timing has too
  little precision. This conservative choice makes different families'
  scores less comparable when timestamps are rounded.
* **ML.** Fit one 100-tree Isolation Forest per family on routine broker seed
  28101. Measure rarity versus separate routine seed 28102. Only the top
  tenth of that reference rank earns a bonus, up to 0.1. The 188 versus
  190 comparison tests that specific bonus. The dashboard's older forest
  is part of the incumbent and has its own [ablation study](FOREST_STUDY.md).

## What broke under stress

On 28121, with device IDs absent and clocks rounded to seconds, profiles
found 25/60 versus the incumbent's 35/60. Profiles admitted zero automation
incidents. On 28122 we resampled 344,261 eligible Nasdaq order lifetimes
from five LOBSTER sample files, retaining delays up to 60 seconds and
quantizing to milliseconds. Profile automation hits fell from 8/20 to
5/20. Current automation hits fell from 15 to 14. [Stress results](profile-stress.json).
These are synthetic sessions with historical timing substituted. The historical
files provide no account ownership or broker authorization labels.

### Did automation disappear because the queue crowded it out?

After reporting the failure, we committed a separate diagnostic at `8033959`.
Keep the per-account-day winner. Select 22 orders, 22 API calls and 21
cancellations among positive peaks. Both methods receive the same slots.
The split is deliberately close to equal. Five more populations supplied
299,203 events. [Full allocation results](profile-allocation.json).

| Method on seeds 28211–15 | Takeovers | API incidents | Automation incidents | Total hits /300 |
|---|---:|---:|---:|---:|
| Current pooled | 38 | 75 | 74 | 187 |
| Profiles pooled | 40 | 82 | 56 | 178 |
| Current allocated | 47 | 71 | 59 | 177 |
| Profiles allocated | 47 | 68 | 60 | 175 |

On a fresh degraded population, 28221, allocating slots restored **14/20**
profile automation hits from zero, with seven permitted strategies also selected.
Total profile hits rose from 22 to 36, versus 38 for current pooled ranking.
On 28222 the allocated profile found 11 automation cases before timing
substitution and six after. Separate capacity helps with competition for
attention. It cannot repair unreliable timing or determine permission.
There is no basis to deploy equal quotas from this test.

## What the analyst still needs

The [context helper](../src/threat_detection/detection/context_review.py)
is an isolated, tested component for later review. It cannot lower a score.
It distinguishes missing, delayed and conflicting evidence and checks the
event, subject, account and session at the decision time. In a hand-built
case a confirmed phone still shows two ₹600.10 submissions totalling
₹1,200.20. This is gross submitted value. A cancellation may follow and
there may be no execution. Missing history leaves the total unknown.
A confirmed client still needs a quota check, and an algorithm reference
still needs a mandate check. Even a properly scoped confirmation can be
factually wrong. This helper has no trusted upstream provider or UI yet.
The label-conditioned simulation replies stay outside both comparisons.

The experimental profiles expect ordered, unique events. They retain at most
16 sessions per account and 128 submissions and requests each per session.
Very busy streams can truncate counts. Account state is in memory. No
restart, live cutoff or latency guarantee applies to this experiment.
A broker pilot would need authenticated observations, independent outcomes,
missing-data monitoring, and tests of latency and analyst effort.

## Reproduce from the repository root

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m threat_detection.evaluation.profile_study --suite development --examples
.\.venv\Scripts\python.exe -m threat_detection.evaluation.profile_study --suite reserved
.\.venv\Scripts\python.exe -m threat_detection.evaluation.profile_study --suite stress
.\.venv\Scripts\python.exe -m threat_detection.evaluation.profile_allocation
```

The last two commands require the [25 checksum-verified archives](phase9.sha256)
under `.local-data/phase9`. See [Phase 9](PHASE9.md) for provenance.
Use the development examples to show a hit and its legitimate lookalike.
The [existing dashboard walkthrough](BROKER_STUDY.md) demonstrates review-5.1.
A replay ranks over the whole period, so its cutoff cannot be used live.

**Follow-up completed.** The [order-only study](TAKEOVER_STUDY.md) addressed
the following proposal. On a new predeclared sample, keep the current API and
automation paths. Test the order evidence alone against current orders at
matched workload. Include same-observation phone replacements, incomplete
histories, gross submissions and delayed evidence. Require stable gains
before considering backend integration.
