# Phase 4 | Order-only comparison

Freeze before evaluation. Keep review-5.1, the broker simulator and the analyst
dashboard unchanged. This is an offline prioritization test.

1. Use the prior [65-review protocol](PROFILE_PROTOCOL.md). Keep the highest
   score per account and IST day and break ties by earlier event. Lock every
   selected non-order day, including the exact API and cancellation winners.
   Allow replacement only within the remaining order slots. Replay the
   original backend once. Keep all non-order decisions unchanged and check
   their selected event identities and scores. No equal quotas.
2. Compare the incumbent, the previously published profile order strength and
   one primary candidate. The candidate uses changes in individual and
   cumulative submitted value against earlier sessions plus device continuity.
   Freeze its parameters before viewing reserved outputs. No labels, simulated
   confirmations, case names, account ID patterns, device ID formats or
   calendar dates in scoring. No retraining on the test populations.
3. Use 28301 only for development if needed. Reserve ten independent broker
   population seeds 28311–28320, 500 accounts with 20 takeovers and 20
   phone replacements each. Keep all four other incident and control groups
   in the stream. Count only selected orders inside the correct episode.
   Measure gained and lost takeovers, flagged replacements and other order
   reviews separately. Report paired discordance and an exact two-sided
   sign test on non-tied population hit counts. This quantifies sensitivity
   to sampled populations under one generator.
4. Separately replay 28331 and 28332 with devices omitted and timestamps
   rounded. Add deterministic cases outside the generator covering multiple
   small submissions, legitimate changes, identical observations, missing
   histories, failed re-login and delayed evidence. Report limitations.
5. Require more pooled takeover hits, wins on at least 7 of 10 primary
   populations, no increase in pooled replacements or other order reviews,
   no reduction in pooled stress hits and exact protected-case preservation.
   A pass permits further validation only. A failed result remains recorded.
   The earlier profile is a diagnostic comparison only. No deployment,
   production cutoff or real account effectiveness is inferred.

## Frozen implementation details

Development seed 28301 had 59,920 events, 19 order slots and 46 locked
reviews. Both incumbent and candidate found ten takeovers and selected
seven replacements. The published peak-only diagnostic found twelve and
selected six. No parameter changes following this run.

Use up to 32 completed, nonempty ten-minute windows from successful logins.
Require two previous windows and freeze the medians at login. Use a capped
log ratio for each comparison, zero at or below the reference and one
at four times the reference. Give the single order 70% and gross submissions
30% of the value evidence. Value supplies 65% of priority and an unseen
login device 35%. Scale by 0.8 plus 0.2 times history length divided by
five, capped at one. These weights are hypotheses. Use positive order
peaks only and fail on insufficient capacity. Both diagnostic and primary
comparisons keep incumbent non-order selections fixed. Rank by score,
then earlier stream position. All positive alternative orders outside
those locked account-days are eligible.
