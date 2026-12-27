# Phase 9 · Session challenge before scoring

Freeze observations and this decision rule before scoring. No search over
settings on May. Freeze the detector and evaluator in a separate commit
before the first replay. Keep review-5.1 untouched as the live baseline.
The developer has seen earlier results. This is not a blind broker study.

## Inputs

Use 19 May 2026 NSE CM UDiFF final files, eight EQ equities and opening
reference prices only. See may9.sha256. Seeds 95001–95360 cover 360 pairs
of independent account histories. Each pair has one scripted takeover
and a legitimate control. Across arms use identical prior histories, times,
quantities and prices. Vary the login and account-change context. Preserve
identical pairs as ambiguity checks. Include two, six and twelve prior
trading sessions. A matched arm is a single new session. Use no approvals.
Keep truth outside event fields. Record full fixture hashes before scoring.

Compare the frozen hybrid, the hybrid plus a cumulative-value test without
identity context, and the hybrid plus the full sequence test, on the same
streams. One candidate alert can add a review and never cancel an existing
one. Risk is for analyst triage. Report incident hits, legitimate arms
flagged, earlier and later detections among common hits, elapsed simulated
time to first detection, history flags, group and depth splits. Report
instantaneous processing latency separately. Check API abuse and automation
alongside takeover on five new 500-account populations 9601–9605.

## Candidate

Track gross submitted order value during the first ten minutes following
a successful sign-in on the same observed device and session. Count distinct
orders on the account's ordered, deduplicated stream. Ignore explicit
failed submissions. A completed window is closed by logout or elapsed
event time. Compare with up to 30 prior completed trading windows, frozen
at sign-in. Need at least five prior windows, two valued orders and a total
at least three times the median and at least four scaled median absolute
deviations above it. These round parameters are engineering hypotheses.
Require a new device accompanied by password authentication or an unusual
login hour, OR a successful password change after login and before the
orders. Require at least two orders after a change if it is the only
identity signal. Missing device data cannot establish continuity.

## Acceptance

For progression to independent validation require more takeover hits,
no lost hits in any category, no increase in flagged controls in any
May group or in false investigations across the five populations, and
no new false alerts on pre-challenge histories. Report trade-offs even if
this fails. Leave the sequence signal visible as experimental evidence
only until independent validation. Preserve the active case queue and
historical decisions. No retuning on these test populations.

Frozen fixture stream SHA-256
`818804704807bf2b85c83b7ada0194ca62137bab9626ab47ebd0cf6b77797e75`.
Each line is compact, key-sorted JSON of seed, group, depth and three
arrays (history, incident, control) using full normalized event dumps and LF.
