# Phase 9 · Pre-scoring protocol

Freeze the production policy, calibration and thresholds at 14f7887. Inputs
are pinned in phase9.sha256. This is a developer-designed external-data
challenge. The author has seen the rules. Keep the teammate blind study separate.

- Use the eight configured equities and all 20 weekday sessions from 2–27
  February 2026. Use NSE EQ closes, with synthetic ten-share orders and
  successful phone logins at 10 IST on the first 15 days. Each day also has
  three ordinary API observations spaced a minute apart. Start a fresh
  workspace for each arm. Report any prior reviews separately.
- On day 16 at 14 IST, compare four order sizes (10, 20, 50, 100 shares)
  on a new device with password versus legitimate MFA replacement. Use
  the preceding close as a reference price. Separately repeat the benign
  arm with an explicit scoped replacement confirmation.
- Compare four API volumes (6, 12, 18, 24 calls at half-second spacing)
  with successful responses versus service recovery (first two out of
  each three are 503s). Keep account, endpoint, timestamps and client fixed.
- Match level-one LOBSTER type 1 submissions to type 3 deletions by ID.
  For each of five symbols, sample 60 pairs plus six additional subsecond
  pairs for seeds 901–920. Compare original placement with the same six
  durations positioned two seconds apart at noon. Use one artificial
  account per replay. Count alerting trials and matched probe alerts.
  Neither placement has a verified intent label. AAPL was used in the pilot.
- Separately test automation permission ambiguity with four matched
  pairs of cancellation counts (3, 5, 8, 12) per Indian equity, one
  submission every two seconds and a 250 ms lifetime. Identical event
  streams must have identical decisions without external evidence.
  Repeat with an explicit automation grant on the authorised arm only.
- Report each category separately. Count a hit if any target observation
  opens a review, record the first simulated delay, case workload and
  benign arms flagged. No threshold fitting, selective exclusion of misses,
  population precision estimate or extrapolation to actual broker fraud.
- Exercise asynchronous arrivals separately. Compare a bounded event-time
  buffer to the ordered reference, surface late records and verify recovery
  from an independent SQLite backup. Keep this out of detector metrics.
