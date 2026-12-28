# Phase 4 | Account takeover at a fixed workload

**Keep review-5.1 active.** The opening-window candidate gained 22 scripted
takeovers and lost 21. It won four of ten populations, lost four and tied
two. The two-sided exact sign test on eight non-tied populations gives
p = 1.0. This provides no evidence of consistent improvement. It does
not prove the two methods equivalent.

The [protocol](TAKEOVER_PROTOCOL.md) was committed at `f87df50` and the
[implementation](../src/threat_detection/evaluation/takeover_study.py)
frozen at `fc5bbc5` after one development replay. No tuning on the reserved
runs. See [all results, stream hashes and example events](takeover-results.json).

## What the analyst would have reviewed

Ten fresh populations supplied 5,000 simulated accounts and 603,800 events.
Of 650 available account-day reviews, we retained all 221 API and 277
automation winners. Every method competed for the remaining 152 slots.
The counts below refer to selected account-days, not all alerts scored
above the dashboard threshold.

| Ranking method | Takeovers /200 | Phone replacements /200 | Other order reviews | Newly found | Lost |
|---|---:|---:|---:|---:|---:|
| Current engine | 81 | 46 | 25 | — | — |
| Prior peak-only diagnostic | 84 | 45 | 23 | 20 | 17 |
| Opening window, primary | 82 | 44 | 26 | 22 | 21 |

Other reviews include ordinary activity or an order outside the target
episode. All 400 target and replacement episodes had some usable history.
A higher score alone does not constitute proof of unauthorized access.

The [earlier study](PROFILE_STUDY.md) allowed prioritization to shift
across threats. This experiment isolates the order ranking. Even a perfect
ranking could select at most 152 of 200 takeovers at this workload, or
76%. This is a capacity bound in these intentionally incident-heavy
simulations. It is not a bound on the deployed alert system. It also
cannot explain the 70 slots the candidate spent on other activity.

**The decision rule failed.** We required wins in at least seven populations,
more total hits, no increases in either non-target category, no stress
regression and exact preservation of protected cases. Other reviews rose
by one. On two further populations with missing devices and second-resolution
timestamps (120,262 events), takeover hits fell from 7/40 to 6/40, and flagged
replacements rose from 4/40 to 8/40. Those runs locked another 50 API and
60 automation cases. The diagnostic peak-only method also scored 6/40
and flagged eight replacements. Choosing it because of the 84 above would
reuse evaluation data for model selection.

## What the simulator can teach us

The [broker access generator](../src/threat_detection/ingestion/simulation/broker.py)
uses the same device, login, password-change and browsing distributions for
both groups. Its explicit difference is the probability of a budget increase,
65% for takeovers and 35% for replacements. That assumption is authored.
New random seeds change which accounts and orders appear. They do not
independently verify the assumption. A model optimized for the generator may
learn that larger purchases are suspicious and still fail to identify an
unauthorized actor.

In population 28311, event 50455 was a legitimate device replacement with
a ₹136,981.50 order against a median peak of ₹23,158.17. Event 41361 was a
takeover with a ₹99,366.96 order against ₹19,556.40. Both were on unseen
devices and both were selected. This is a useful counterexample for a review.

**Follow-up.** The [order verification study](ORDER_CHECKS.md) tested the
workflow below. Accuracy against independently observed intent remains open.
Hold these scores fixed. In a separate controlled
study, measure what additional evidence a time-stamped, order-specific
customer response contributes, including unavailable, late, incorrect and
conflicting responses. Keep the original score and the verification outcome
separate. Do not treat a scripted response derived from the target label as
independent validation. A real performance claim needs independently
adjudicated broker outcomes.

## Panel walkthrough

**What changed?** The existing engine correlates order deviations with login
history. It also uses the current session's individual orders in its rolling
order reference. The new [candidate](../src/threat_detection/detection/takeover.py)
takes a snapshot at successful login. For up to 32 closed opening windows it
keeps each maximum order, gross submitted value and observed device. It
compares the next ten minutes against those earlier windows. A first large
order cannot raise its own reference or the reference for the next order.
Each session gets one observation regardless of activity. A completed unusual
session can still influence future history.

**Why both comparisons?** Assume five prior sessions each contained a
single ₹1,000 order. On a familiar device, three successive ₹1,000 orders
give priorities of approximately 0, 0.098 and 0.155. Each ticket looks
ordinary. Together they reach three times the typical opening total.
A single ₹3,000 order gets about 0.515 because it exceeds both references.
The [weights](TAKEOVER_PROTOCOL.md) are engineering assumptions. This new
ranking rule uses robust historical medians and arithmetic. The incumbent's
ML model is unchanged. Priority is neither an estimate of fraud probability
nor an automatic reason to stop a trade.

**How did we check the other two threats?** Reproduce the incumbent's
65 highest account-day peaks per 500-account population. Copy every
non-order winner, preserving the exact event, score, evidence and day.
Reject any comparison that changes a protected winner. Only selected order
slots are available to the alternative ranker. No selected account-day
can appear twice. Rank by priority then earlier stream position. This is a
retrospective comparison. It cannot set a real-time threshold, and freezing
the selections also means a takeover on a protected day cannot get separate
credit. No backend routes, case creation, ML weights or UI paths changed.

**Where can it fail?** There is no candidate evidence before two completed
trading windows, after the ten-minute window, or without a successful login.
A missing amount invalidates the remaining window unless price and quantity
supply the value. Missing device information adds no device points. Failed
re-login removes the old window. The component assumes unique, time-ordered
observations and keeps up to 16 active windows per account in memory.
Gross order submissions can include activity that never settles. The
[verification helper](../src/threat_detection/detection/context_review.py)
keeps an eventual device confirmation separate from order evidence. No
simulated replies enter these comparisons.

## Deliberately difficult examples

The [additional paired check](takeover-pairs.json) used 60 new scripted
histories per comparison, reused across five variations. Nineteen archived
May NSE files supplied opening prices only. The calendar and price source
are known from earlier work. The same new device, authentication, price
and account history appear on both sides. Each account starts with six
prior trading sessions. These are designed counterexamples, separate from
the reserved population test.

| Scripted comparison | Result across 60 pairs |
|---|---|
| Identical events with opposite ownership labels | 60 tied |
| Three ordinary orders versus one ordinary legitimate order | Incident ranked higher 60 times |
| Two ordinary orders versus a legitimate fourfold order | Legitimate activity ranked higher 60 times |
| Three ordinary orders versus one legitimate order of equal total | Legitimate activity ranked higher 60 times |
| First order twelve minutes after login | Neither arm scored in all 60 pairs |

The paired rankings follow from how we weighted order size and timing.
They do not estimate prevalence. When the observations are identical the
detector has no way to tell who placed the orders. A broker would need
additional independent evidence, such as an order-specific customer dispute.
A new-device notice alone leaves the ownership question open.

## Reproduce

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m threat_detection.evaluation.takeover_study
.\.venv\Scripts\python.exe -m threat_detection.evaluation.takeover_pairs
```

Only the last command needs the [May archives](may9.sha256) locally in
`.local-data/session9`. The [existing dashboard](BROKER_STUDY.md) demonstrates
review-5.1. This ranking comparison is available through the replay commands.
