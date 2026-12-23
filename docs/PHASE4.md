# Phase 4 detection experiment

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
