# Brokerage simulation • Phase 3

The original SyntheticEventSource remains the fixed control for existing results.
The simulation package under ingestion is an offline benchmark. No customer
data, trading account or market subscription is needed.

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
