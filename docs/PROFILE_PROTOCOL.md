# Phase 4 revision | Locked comparison

Recorded before candidate evaluation. Keep the simulator, labels and review-5.1 frozen.
The previous three broker runs produced 197 account-day reviews. Allocate 65 per
500-account, 60-market-day run to every method. This is a retrospective workload
comparison. The final cutoff is unknowable at event time. No claim about live alert rates.

* Compare review-5.1 via RiskStore with causal profile evidence alone and the same
  evidence with a small Isolation Forest rank contribution. Primary challenger is
  profiles alone. ML is an ablation, never selected on the reserved results.
* Compare order size against previous sessions with login continuity, separate API
  intensity from service recovery using failure-linked requests, and measure linked
  cancel share, count and timing consistency. No direct points for a strategy
  declaration, device notification, actor name, absolute market date or ID value.
  No simulated verification replies. Consume only normalized observations in stream order.
* Fit forests on broker seed 28101 and calibrate ranks on 28102, both without planted
  cases. Development and debugging only on 28103. Reserve 28111 through 28115 inclusive
  until code and parameters are committed. Each reserved population has 20 incidents
  and 20 lookalikes per family. New populations share the same generator.
* Stress 28121 with device IDs omitted and second precision. On 28122 compare original
  timing with sampled Nasdaq cancellation lifetimes from the Phase 3 study. These
  are sensitivity tests, separate from primary totals.
* Keep the highest priority event per account per IST day. Break ties by earlier
  stream position. Credit only a winning event in the planted episode with the
  corresponding event family (order, request, cancellation). Use event family even
  below the operational threshold for the incumbent. Count all other selections
  against the budget. Show controls, other selections, per-family and per-run hits.
* Require more total hits in at least four of five populations, more pooled hits,
  no family losing pooled hits and no family increasing its matched control count
  to recommend backend evaluation. Report any reversal on stress runs. No automatic
  deployment. A failed gate stays failed. Any retuning requires new populations.
* Fresh seeds check sampling variation only. Also test hand-built contrary cases,
  incomplete evidence, mismatched links and indistinguishable observations.
  A genuine effectiveness claim needs independently adjudicated broker data.

## Development record before opening the reserved runs

Seed 28103 supplied 61,075 events. A 10-second API count and a cancellation
score giving relatively little weight to dispersion yielded 31 hits versus
38 for review-5.1 (33 with the extra forest). Eight profile reviews were
outside matched cases. Inspection showed ordinary bursts competing with
sustained traffic. Added 60-second volume alongside 10-second activity,
discounted the fraction of requests explained by service failures or
matching retries once per request, and increased the penalty for irregular
cancellations. Profiles reached 34, including 16 API incidents but also
13 recoveries. The forest variant reached 34. The incumbent remained at 38.
Stop tuning here. Keep all three families and the original decision rule.
These are heuristic priorities. No probability interpretation is justified.

## Separate allocation diagnostic, after the first result

The primary comparison tied at 190/300. Under missing devices and rounded
time, zero automation incidents reached the profile queue. Preserve that
failure in [the original stress results](profile-stress.json). Change only
the selection step. Keep the same account-day peaks, allow 22 positive
orders, 22 API requests and 21 cancellation peaks per run in family rank
order. The near-equal split tests displacement between families. It is
unrelated to broker prevalence. Fail explicitly if the allocation cannot
be filled. Compare allocated and pooled review-5.1 and profiles on 28211–15,
then 28221 with both impairments and 28222 with original and resampled
timing. Report hits and matched controls per family at 65 reviews.
This exploratory comparison cannot override the original decision.
