# Phase 9 · Isolation Forest contribution study

Freeze before scoring. No tuning on April, no reuse as a fresh test after
this run. Production review-5.1 stays fixed. This is developer-designed
validation. Behaviour labels are simulated and the author knows the rules.

- Use all 20 pinned April 2026 NSE EQ files. Opening prices scale orders.
  Use 360 matched pairs with two, six or fourteen prior days, split
  purchases, two-wave requests and irregular cancellation schedules.
  Keep each arm isolated. Exclude warm-up from target hits. Count prior
  alerts separately. Report gains AND losses per scenario, timing of common
  hits, score changes, review crossings and flagged legitimate arms.
- Repeat on simulated 500-account populations 8301–8305. Reuse Phase 5
  workload accounting. Keep these results separate from April.
- Use the existing training population 107 and calibration population 208.
  Score the same inputs through the same post-score safeguards without
  operator grants. Compare the deployed hybrid to removing its Forest
  boost at the same cutoff, then to behaviour alone recalibrated at five
  allowed review days per 1,000 clean active account-days. Ties can leave
  budget unused. Measure standalone Forest rarity separately without
  post-score safeguards as a diagnostic.
- Compare LOF and distance to the twentieth nearest neighbour as alternative
  rarity boosts. Use the same 2,048 sampled clean vectors, training-only
  standardization and percentile boost rule for both. No tuning or new
  runtime dependency. Each has a separate clean cutoff at the same budget.
- Require no lost incident hits, no increased legitimate flags in any
  April category, no increased false investigations in pooled populations
  and at least one strict improvement for a challenger to advance to blind
  validation. This test alone cannot authorise a deployment change.
