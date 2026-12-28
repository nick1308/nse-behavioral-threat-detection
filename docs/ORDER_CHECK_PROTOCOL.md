# Phase 4 | Order-specific evidence contract

Freeze before running the new scenarios. Retain review-5.1, order submissions,
API activity, cancellations, decisions and case status. A later response can
add a review flag in a separate view, including for a low-scoring order.
It cannot grant permission, alter model history or close an investigation.

* Use only completed, stored order observations as anchors. Match account,
  session, event, original time, instrument, side and submitted terms. Keep
  customer statements in a separate append-only log. Use a separately
  configured provider identity. Analysts cannot assert a response through
  the scoring, case or dashboard interfaces. The adapter trusts its provider
  to have contacted the right person independently. No direct broker link.
* Count a response only after both observation and receipt. A dispute or
  contradictory evidence calls for review. A confirmation applies to one
  order only. A missing or inconclusive response leaves ownership unresolved.
  A demonstrably wrong answer must never overwrite the model or clear a case.
* Exercise 60 new synthetic histories (28501–28560) with six response
  schedules each, across no response, confirmation, dispute, inconclusive,
  delayed delivery and contradictory statements. Check elapsed 0, 2 and 10
  minutes. Each history also contains a sibling order, an API request and
  cancellation. Compare original decisions, history and cases with and
  without responses. Include duplicate delivery, wrong bindings, rejected
  labels and a restart in automated tests. Run the actual backend.
* Do not use simulation case flags, the label-dependent checks stream, model
  scores or classifications to author responses. Cross every history with
  every schedule. The resulting counts measure workflow correctness only.
  A real estimate of accuracy needs independently adjudicated outcomes.
* Require every prescribed state, zero missing or extra dispute flags,
  zero sibling spillover and unchanged model decisions. Any failure blocks
  a claim of workflow correctness. No detector promotion is considered.
