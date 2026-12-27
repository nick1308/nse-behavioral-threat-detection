# Phase 7 · Reliability under mixed account activity

## Why the test matters

A delayed login can change the interpretation of a later order. An analyst
who loses connectivity needs to see current cases after reconnecting. A
sender retrying an acknowledged request must never inflate a case count.

The test uses the submitted workspace over HTTP with a temporary SQLite
file. The embedded demo alone bypasses the submission and restart path.

## Reproduce on Windows

Use the development environment and browser prerequisites in
[Phase 6](PHASE6.md). Node must resolve Playwright and Chrome must be installed.
From the project root run

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -B tests/browser/reliability.py
```

The runner starts its own loopback service. It terminates only its own
worker and removes its temporary database. A failed assertion or browser
checkpoint fails the run. The browser workload runs locally outside CI.

## What changed

- A sender can POST a JSON array of 1–512 normalized events to
  `/v2/score/batch` using the same access controls as `/v2/score`.
  The service orders each window by timestamp, preserves ties, commits
  the window together and replies in input order. A bounded window limits
  how much work one writer can hold in a transaction. The limit is an
  engineering choice pending broker traffic measurements.
- A new event older than the committed timeline still triggers HTTP 409.
  Shared trading baselines depend on time order. Silently inserting older
  activity could use later evidence to score earlier activity. Preserve the
  rejected window for reconciliation. Exact retries return saved decisions.
- A refresh failure previously left an error banner that stopped polling.
  A visible dashboard with a loaded snapshot now retries on its normal
  two-second check and reloads even if counts stayed unchanged. Polling
  pauses during dialog edits. Initial connection failures still need retry.

## Verified locally on 27 December 2026

| Check | Observed result |
| --- | --- |
| One sender, two independent Chrome sessions | 500 simulated accounts, 66,360 events, 260 requests of up to 256 events |
| 6,618 adjacent timestamp swaps within requests | Every response and stored decision matched an ordered in-memory run using the same policy |
| Investigator edits while replay runs | Second session searched the account and opened its timeline |
| Forced process stop after 59,904 acknowledged events | Both pages showed the outage and reconnected automatically. The investigating status and one copy of the note survived |
| Resubmit previous 256 events | All returned as duplicates |
| Mix an older event with a fresh event | HTTP 409, no partial write |
| Set the test event limit to 66,360 and submit one more | HTTP 503, all original rows retained. Normal limit remains 150,000 |
| Final database verification | SQLite integrity check passed, 83 alerts grouped into 17 cases |

The 260 warmed HTTP requests took 21.295 seconds in total. The 95th
percentile was 164 ms per batch and the maximum was 543 ms. These timings
exclude model preparation, retry probes, service downtime and dashboard
refresh. They vary by machine and run.

## What the panel can conclude

The same synthetic events produced identical decisions across the two
delivery paths. Both paths use the same detector, so a shared scoring error
could pass. The 83 alerts are review signals. They do not establish how
many real attacks the system would detect.

This run covers one sequential writer with two readers on one machine.
Independent simultaneous feeds, long-running market peaks, a crash during
a write, delayed records crossing windows and production storage recovery
still need separate evidence. Independent data validation remains open in
the [team handoff](../CONTRIBUTING.md).
