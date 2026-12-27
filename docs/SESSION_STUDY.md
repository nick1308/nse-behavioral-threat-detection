# Phase 9 · Can a sequence of ordinary orders reveal a takeover?

**Decision** · Keep review-5.1 in charge of the queue. The proposed
session signal found 51 additional scripted takeovers and flagged 23 more
legitimate sessions. We required zero additional flagged controls in every
group. The experiment failed that test. Analysts can inspect the evidence
in Sentinel. It has no power to open a case, change a score, approve a
device or restrict trading.

## Show the panel in one minute

1. Start [Sentinel](PHASE6.md) from this checkout. In **Simulation**, select
   **Run simulation → Session comparison · 2 accounts → Run simulation**.
   This replaces the temporary demo and its notes across tabs. Submitted
   data stays separate. The event log opens on **Unusual session total**.
2. Open **SESSION-01**. Six previous trading windows have a median of
   ₹1,000. Three orders of ₹1,200 add up to ₹3,600 in three minutes.
   The value passes ₹3,000, but the familiar phone and usual sign-in
   supply no qualifying identity evidence.
3. Open **SESSION-02**. The orders are identical. This account used a
   password on a device the account had never used in its recorded history.
   The experimental signal appears on order three. Its active priority
   is only 2.8 out of 100. The active priority describes an individual
   event, while the purple card compares entire opening windows.
4. Change the session filter to **Session signal · experimental**. One row
   remains. Select **Alerts only** as well. Zero rows remain. The comparison
   contains 46 events, two accounts and zero active cases. Exporting the
   filtered event log includes the experimental fields. Restore
   **Standard · 500 accounts** for the main demonstration.

![Sentinel showing the two order histories and evidence for SESSION-02](session-evidence.png)

**What to say** · “One ₹1,200 order looks ordinary. The same customer
submitting three in three minutes is unusual relative to past sessions.
We also check what happened before those orders. A customer replacing a
phone can produce the same evidence as a takeover, so this is a lead
for an analyst. We tested how often that ambiguity matters before letting
the signal add cases.”

**Why are there two medians?** On the last order the active comparison
uses eight earlier orders, including two from this login, giving ₹1,037.50.
The session median is ₹1,000 from six completed windows. It was fixed
at sign-in, so an ongoing burst cannot inflate its own reference.

## Research and engineering choice

- Timing, activity patterns and device information are recognized inputs
  for ongoing session monitoring. [NIST SP 800-63B-4, section 5.3](https://pages.nist.gov/800-63-4/sp800-63b.html#session-monitoring)
- Brokerage surveillance can link changes to an account with later
  unusual activity. FINRA gives examples involving account changes and
  transfers. Our order-based test is a separate engineering hypothesis.
  [FINRA Regulatory Notice 21-18](https://www.finra.org/rules-guidance/notices/21-18)
- A historical Indian example explains the importance of evidence of
  client order placement, including internet transaction logs. The
  distinction matters when a customer disputes an order. The prototype
  provides a lead and cannot establish authorization or certify compliance.
  [SEBI adjudication order, page 5](https://www.sebi.gov.in/sebi_data/attachdocs/oct-2023/1698751622322_2.pdf#page=5)
- Lucas and colleagues modeled the amounts and timing of card transactions
  using hidden Markov models. Jurgovsky and colleagues studied LSTM networks
  and found benefits from manually aggregated features in both approaches.
  Their results concern card payments. We have no comparable verified
  broker histories for fitting and validating a sequence model.
  [Lucas et al.](https://arxiv.org/abs/1905.06247)
  [Jurgovsky et al.](https://www.sciencedirect.com/science/article/abs/pii/S0957417418300435)

We chose a deterministic sequence of checks and a robust personal baseline.
Its inputs, order of operations and contribution are visible. The existing
[Isolation Forest](FOREST_STUDY.md) still contributes to review-5.1.
We made no claim that this rule outperforms a learned sequence model.
A model trained on our invented labels could simply learn which sign-in
patterns the generator assigns to incidents.

## How the sequence works

1. Process normalized events in time order after checking account and event
   IDs. For each successful login with a known device, open a ten-minute
   window keyed by account and session. Snapshot the most recent 30
   completed trading windows for the account, requiring at least five.
   Windows end at logout or after ten minutes of event time. A later event
   closes an expired window. Past windows with no valued orders contribute
   nothing. Different sessions can overlap.
2. Sum the gross value of submitted orders in that window on the same
   device. Use the supplied order value or quantity times price. Include
   buy and sell submissions and exclude explicitly failed orders. A
   cancellation cannot undo submission activity. Gross value says
   nothing about actual fills, net exposure or loss. An unvalued order
   or an order without device continuity invalidates the comparison.
3. Let **M** be the median of previous window totals. Let **D** be the
   median absolute distance from M. The threshold is
   **max(3 × M, M + 4 × 1.4826 × D)**. The first term requires a meaningful
   multiple even when past totals barely vary. The second raises the
   threshold for a more variable account. The scaling factor is conventional
   for a normal reference. Trading amounts need not follow that distribution.
   This formula gives no probability of fraud.
4. Require two or more orders with a combined value at least this threshold.
   The **volume** comparison stops here. The **sequence** comparison also
   requires a previously unseen device with password sign-in or a rare
   login hour, or a successful password change observed on that device in
   the session. If only the change qualifies, count orders and value only
   after the last successful change. A rare hour has under 10% of at least
   two prior successful sign-ins in IST. All cutoffs were fixed before replay.
5. Persist the running window and the order evidence in the same SQLite
   transaction as the active decision. Retries return the saved answer.
   A failed write rolls back the window too. Old profiles without session
   history start empty. Existing scores are preserved. The experimental
   comparison uses no approvals. Any proposal to promote it must first
   define how operator-confirmed activity is handled.

[Session logic](../src/threat_detection/features/session.py) ·
[Transaction](../src/threat_detection/api/risk_store.py) ·
[Checkpoint format](../src/threat_detection/features/checkpoint.py) ·
[Walkthrough](../src/threat_detection/ingestion/simulation/session_demo.py)

## What was frozen before scoring

The [protocol and fixture hash](SESSION_PROTOCOL.md) were committed in
[02b835f](https://github.com/nick1308/nse-behavioral-threat-detection/commit/02b835f).
The scoring and comparison logic followed in
[9dc02d9](https://github.com/nick1308/nse-behavioral-threat-detection/commit/9dc02d9).
We ran the study after both freezes and kept the thresholds fixed. May is
now a regression set. Future changes require a new evaluation set.

- We used 19 May 2026 cash-market files and eight EQ symbols, giving 152
  symbol-day opening prices. These scale orders during the simulated day.
  They are reference prices from the [NSE archives](https://www.nseindia.com/all-reports).
  No customer records, account logins, trade executions or verified
  takeover labels came from NSE.
- The [scenario generator](../src/threat_detection/evaluation/may_sessions.py)
  is separate from training and the regular demo. Seeds 95001–95360 give
  360 account histories, each replayed twice in separate stores. Both arms
  share prior history, order sizes, prices and times. They can differ in
  authentication or account-change evidence. Some have missing device data.
  Only the evaluator knows which arm is called an incident.
- The evaluator rejects training-account overlap and unexpected input
  fingerprints. It uses the same active decisions in all three comparisons.
  In the two hypothetical alternatives a signal can add a review and can
  never remove one. Zero lost hits therefore follows from the design.
- The developer knew the existing policy. Deliberately difficult controls,
  repeated price references and scripted authentication differences bias
  the test. The sample is balanced by design. It cannot estimate a broker's
  incident prevalence, precision, false-alarm rate or financial savings.

## Results

Each cell below counts target sessions with at least one review. A
legitimate lookalike is a deliberately challenging control. History alerts
are counted separately. No method raised any during these prior histories.

| Policy evaluated | Takeovers flagged / 360 | Legitimate sessions flagged / 360 | Median simulated time to first hit |
|---|---:|---:|---:|
| Active review-5.1 | 67 (18.6%) | 63 (17.5%) | 65 s |
| Active plus volume | 149 (41.4%) | 146 (40.6%) | 115 s |
| Active plus sequence | 118 (32.8%) | 86 (23.9%) | 92 s |

Adding identity context to volume removed 60 legitimate flags and
31 incident hits. Compared with the active policy, the sequence added
51 hits at a cost of 23 more legitimate flags. It still missed **242**
scripted takeovers. All previously detected incidents retained their
original detection times. The 51 newly flagged incidents took a median
**263 seconds** from login. The change in the overall median reflects
which incidents were detected.

Each cell below shows **takeovers flagged / legitimate sessions flagged**.
The group and history sections describe the same 360 pairs from two angles.

| Group | Pairs | Active | With volume | With sequence |
|---|---:|---:|---:|---:|
| New device | 90 | 42 / 38 | 54 / 51 | 51 / 42 |
| Account change | 90 | 14 / 14 | 45 / 45 | 45 / 29 |
| Delayed activity | 90 | 0 / 0 | 13 / 13 | 11 / 4 |
| Familiar context | 90 | 11 / 11 | 37 / 37 | 11 / 11 |
| **History depth** | | | | |
| 2 prior windows | 120 | 21 / 21 | 21 / 21 | 21 / 21 |
| 6 prior windows | 120 | 19 / 18 | 64 / 64 | 47 / 35 |
| 12 prior windows | 120 | 27 / 24 | 64 / 61 | 50 / 30 |

**What actually distinguished the pairs?** The sequence comparison
flagged just the takeover in 32 pairs, both arms in 86 pairs, neither in
242 and just the control in zero. The active policy separated four pairs.
In 144 pairs the observable records were identical. Fourteen of the
23 additional legitimate flags arose in those identical pairs. A
deterministic detector with the same evidence must give the same answer.

- **Seed 95006** · Both totals passed at 138 seconds. Only the incident
  had the qualifying account change. Context removed the control flag.
- **Seed 95042** · Both passed at 216 seconds. Every recorded field was
  identical in the two arms. The difference in intent existed only in our
  test labels. This is the strongest reason to seek independent evidence
  such as a verified customer confirmation.

[All 360 pairs](session-pairs.csv) · [Full summary and per-seed counts](session-results.json).
An empty delay in the CSV means no flag. Zero means a flag at the start.
Alerts count individual events. Prior counts refer to the shared history.

## Check the rest of the project

Five new synthetic populations, seeds 9601–9605, each contained 500
accounts. Together they covered 328,036 events and 33,778 active account-days.
The simulator includes a different mix of incidents from the paired
challenge. The two studies must be reported separately.

| Policy evaluated | Incident hits / 50 | Lookalikes flagged / 50 | Alerts | Daily investigations | False investigations |
|---|---:|---:|---:|---:|---:|
| Active | 49 | 34 | 406 | 86 | 37 |
| With volume | 49 | 34 | 498 | 151 | 102 |
| With sequence | 49 | 34 | 406 | 86 | 37 |

All three found 19/20 takeover, 15/15 API-abuse and 15/15 automated-trading
incidents. All flagged 18/20 replacement devices, 1/15 service recoveries
and 15/15 authorized algorithms. Daily investigations cover the whole
stream. They can include unrelated benign activity beyond the named
controls. The extra sequence check gave no measurable gain on this suite.

**Separate engineering checks** · On one Windows machine a prepared
loopback service handled 200 sequential single-event requests across
40 synthetic accounts. Median response time was 29.77 ms, p95 was
33.60 ms and maximum was 48.14 ms. For 120 orders alone p95 was
33.77 ms. These include local HTTP, model and SQLite work, excluding
training, wide-area networking and dashboard refresh. They measure
the whole scoring path. They do not isolate the cost of the new feature.
The separate 500-account recovery test matched all 66,360 stored events
and decisions across 260 batches including 6,618 delayed arrivals, two
Chrome sessions and a process restart.

## Reproduce the evidence

The local replay used Python 3.13.14 and scikit-learn 1.9.1. Place the 19
original ZIPs named in [may9.sha256](may9.sha256) under
`.local-data/session9/`. The [first May archive](https://nsearchives.nseindia.com/content/cm/BhavCopy_NSE_CM_0_0_0_20260504_F_0000.csv.zip)
illustrates the URL pattern. Only hashes and derived measurements are in Git.
Run from the repository root after [setup](../README.md#setup).

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/verify_session_study.py
.\.venv\Scripts\python.exe tests/browser/session_latency.py
```

The verification script re-scores the full study and compares both tables.
The [browser checks](PHASE6.md) also require Node, Playwright and a browser.
CI can verify the published counts and small invented input fixtures
without downloading the market archives.

## What still needs proof

Independent scenario authors have not yet supplied the [blind challenge](../CONTRIBUTING.md).
A legitimate password reset or device replacement can resemble a takeover.
Accounts with short histories, ambiguous sign-ins, activity outside the
window and familiar devices remain difficult. Past anomalous sessions
can influence later baselines. This experiment cannot establish production
readiness. The next test should freeze independently written incidents and
legitimate lookalikes before scoring the unchanged policies. Do not
optimize the May thresholds against these outcomes.
