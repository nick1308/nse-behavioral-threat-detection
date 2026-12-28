# Brokerage simulation • Phase 3

Use the [broker activity preset](BROKER_STUDY.md) for new development.
The older presets below preserve historical measurements. The broker
preset adds optional observations and a separate timed evidence stream.

The original SyntheticEventSource remains the fixed control for existing results.
The simulation package under ingestion is an offline benchmark. No customer
data, trading account or market subscription is needed.

## Reproduce the checks

Run from the project root with the development dependencies installed.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m threat_detection.ingestion.simulation --preset demo
.\.venv\Scripts\python.exe -m threat_detection.evaluation.input_coverage
```

The simulator audits the stream in memory. Add `--export data/phase3-demo`
to write to a new directory. It refuses to overwrite existing directories.
Only `events.jsonl` belongs at the detector boundary. Use `truth.jsonl`
after scoring to identify cases by event ID. Rows missing from the truth
file are ordinary background traffic. Use `ledger.jsonl` to inspect fills
by order ID. Check for a complete `manifest.json` with the configuration
and counts before using an export. Keep the original file order.

### Audited runs on Python 3.13.14

| Preset | Seed | Accounts | Events | Incidents | Legitimate lookalikes |
|---|---:|---:|---:|---:|---:|
| train | 107 | 500 | 65,424 | 0 | 0 |
| calibration | 208 | 250 | 33,615 | 0 | 0 |
| development | 43 | 50 | 6,954 | 6 | 6 |
| demo | 42 | 500 | 66,360 | 10 | 10 |
| evaluation | 309 | 500 | 64,344 | 10 | 10 |
| stress | 410 | 550 | 66,768 | 10 | 10 |

These are simulation checks at commit `c6c486e`. On the demo, 18,044 orders
resolved to 13,466 completions, 3,561 cancellations and 1,017 rejections.
The 3,948 partial fills and 2,381 modifications are intermediate events.
The audit recomputes holdings and cash changes from fills. It checks time
order, submitted prices, quantities, closure, scheduled participation and
case coverage. Tests also inject incorrect prices, fills and cash balances.

The stress run adds 25 new and 25 returning accounts, a volatile 20 January,
missing devices and second-resolution timestamps. It deliberately combines
changes. Vary one setting at a time to isolate a cause. A separate size check
with `--preset demo --accounts 1000 --seed 901` yielded 128,649 events. The
source buffers one day at a time. These runs do not measure API throughput.

### How to defend the design

- **Why simulate broker events?** A public quote can show a price move.
  It cannot tell us which logged-in customer changed devices, who cancelled
  an order or whether a program had permission to trade. The simulator
  gives us a known sequence to test. Actual broker feeds still need
  independent validation and permission to use them.
- **Why handle money in paise?** An order for three shares at ₹101.25
  is worth 30,375 paise. If one share fills and the other two are cancelled,
  a buyer spends only 10,125 paise in this model. Integer arithmetic keeps
  the balance exact, and the separate ledger lets us check that the cancelled
  shares never moved cash. A submitted order alone cannot prove a loss.

- **Why separate datasets?** Training establishes ordinary behaviour.
  Calibration sets a cutoff on different accounts. Use development for
  iteration and reserve evaluation for a frozen decision rule. Only
  generation and reconciliation ran on the evaluation preset. Overriding
  seeds can invalidate separation. All six share a calendar and generator,
  so a new seed alone cannot test transfer to a real broker.
- **Why check model inputs?** A column that never changes cannot help a
  tree split training records. The legacy clean run had 12 of 22 varying
  columns across 900 events. The new clean run had 20 of 22 across 65,424.
  The comparison uses the existing extractor and the Forest's actual numeric
  transformation, including clipping. The two constant columns reflect
  regular trading hours and the absence of explicit DEVICE_CHANGE messages.
  Logins can still show a new device. The samples differ in both size and
  composition. Variation alone says nothing about detection accuracy.
- **Why include legitimate lookalikes?** An authorised trading program can
  submit and cancel orders at regular intervals. A detector that flags
  every such sequence can catch every planted case while wasting analyst
  time. Count affected legitimate accounts and review volume alongside
  incident recall. Ten planted incidents are too few to establish reliability.

## What is measured and what is assumed

- [NSE Market Pulse, December 2025, Figure 350](https://nsearchives.nseindia.com/web/mediaattachment/2025-12/Market_Pulse_December_2025.pdf#page=234)
  reports the distribution of November trading days among individual cash
  market participants. The 19 published counts in tenths of a lakh are
  stratified by sampling the middle of each of 500 equal probability intervals.
  This gives 213 single-day and six every-day accounts. Rounded source bins
  explain small differences from allocating rounded percentages independently.
  We approximate one participant with one account. Login days and order
  submissions alone do not count as trading days.
- The reference window runs 1 Nov 2025 through 29 Jan 2026 inclusive. Use
  [regular cash hours](https://www.nseindia.com/market-data/market-timings)
  and the [2025](https://nsearchives.nseindia.com/content/circulars/CMTR65587.pdf)
  and [2026](https://nsearchives.nseindia.com/content/circulars/CMTR71775.pdf)
  dates plus the [15 January closure](https://nsearchives.nseindia.com/content/circulars/CMTR72260.pdf).
  Reject dates outside this window. There are 19, 22 and 19 regular sessions.
  We rescale the November frequency across other months, keeping the two
  endpoints. Repeating each customer's participation rank is an assumption.
- Reference accounts participate each month. Optional newcomers start in the
  last month and returning accounts skip December. Keep these groups separate
  when checking November frequency. Channel weights, budgets, styles, timing
  and synthetic prices are hypotheses. No source here establishes the
  prevalence of brokerage incidents or the accuracy of any detector.
- Customer channels are sampled with weights of 75% manual, 15% API and
  10% algorithmic. At most one session per account per day is simulated.
  Repeated participation, the first guaranteed execution and the final-month
  case schedule can all create shortcuts. Exclude IDs and calendar position
  from model inputs. Check time-shifted cases before claiming robustness.
- Every instrument has one shared price per minute. Prices move in integer
  paise, with common and instrument-specific variation in basis points
  (one basis point is 0.01%). A configured volatile day triples the size of
  these movements. This is a scenario control, not a price forecast.

## Orders and sessions

Use `BrokerageEventSource.observations()` for normalized inputs. Its
`records()` iterator additionally exposes a separate order ledger with cash,
positions, share counts and lifecycle outcomes. A submission's event ID
identifies that order in the simulation. Modifications change the requested
size before any fill. Only fills move cash and holdings. Every order closes
before another is placed. This cash-only model omits fees, short selling,
slippage, exchange matching and settlement delays. It models regular sessions
only. Session duration, price variations and the probability of each outcome
are controlled fixtures. One completed order is guaranteed per scheduled day.
Customers may also log in without trading.

Lifecycle details stay outside the existing scoring contract. The detector
sees submissions and cancellations, not actual executed exposure. This
boundary avoids silently reinterpreting old model inputs. Compare the
[Kite order updates](https://kite.trade/docs/connect/v3/postbacks/) for an
example of the additional information a provider can supply.

## Labels and controls

Set `incidents` and `controls` separately. Both default to zero. Counts cycle
through the three rows below. Each case occupies a different reference account
on an active day in its last month. Random assignment uses a separate stream.
Impossible permission or population combinations raise an error.

| Planted incident | Legitimate lookalike | Labelled observations |
|---|---|---|
| account_takeover | replacement_device | New-device login and subsequent order bounded by available cash or holdings |
| api_abuse | service_recovery | Cluster of simulated requests |
| automated_trading | authorized_algo | Repeated order and cancellation pairs |

Only case observations are labelled. Controls are normal. The evaluation
adapter `events()` adds the two legacy labels. Use `observations()` for the
scoring API and `records()` for separate case and ledger inspection. Case IDs,
permissions and the account profile are evaluator information. At present
an analyst cannot infer authorisation from the normalized order alone.
Lookalikes intentionally overlap. Some pairs can be indistinguishable to a
detector. They test uncertainty, not verified criminal intent.

The precision option truncates observable timestamps and recomputes delays
at the same resolution. Keep original generation order for timestamp ties.
Device omission drops the device field. Internal simulation time is always
precise. None of these fixtures sends orders or contacts a broker.
