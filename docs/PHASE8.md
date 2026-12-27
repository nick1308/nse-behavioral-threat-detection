# Phase 8 · Integration and deployment

## Run the packaged dashboard

Start Docker Desktop with Linux containers. In PowerShell at the repository
root, generate a temporary local key and start the service.

```powershell
$env:THREAT_DETECTION_API_KEY = (python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
docker compose up --build -d --wait --wait-timeout 120
docker compose ps
Invoke-RestMethod http://127.0.0.1:8080/ready
$env:THREAT_DETECTION_API_KEY | Set-Clipboard
```

Open [Sentinel](http://127.0.0.1:8080/), paste the key into the access
dialog, then clear the clipboard. Keep this terminal open. Avoid displaying
the key during screen sharing. The first simulation takes time to score.
Use the [dashboard walkthrough](PHASE6.md) for the case review.

- For a persistence demonstration, use **Submitted**. The simulated workspace
  is disposable. Submit a fictional event and record the account and event count.
- Run `docker compose up -d --force-recreate --wait`, refresh and unlock
  the dashboard again. Search for the same submitted account and verify the count.
- Run `docker compose down` to stop. The named volume retains submitted
  data. Removing that volume destroys the history. A new shell needs the
  key again. To rotate it, generate a new one and recreate the service.
- If the port is occupied, set `$env:SENTINEL_PORT = "8081"` before starting
  and use that port. Check `docker compose logs --tail 30` if startup fails.
  An old root-owned database may need a backed-up ownership migration to
  UID 10001. This Compose project uses a separate named volume by default.

## Engineering choices

| Panel question | Rationale |
| --- | --- |
| Why one worker? | Concurrent HTTP requests share one SQLite writer. Serializing commits keeps profile changes, event IDs, peer history and case changes together. Simulation state is process-local. |
| What is protected? | Compose binds to loopback, runs as UID 10001, drops Linux capabilities and uses a read-only root filesystem. The package requires a key at startup. The HTML shell, static files and health checks are public. Data operations use the protected v2 router. The older development endpoints stay outside this app. |
| Why two health endpoints? | Health checks the web process. Readiness additionally requires the warmed model and a successful database summary read. Readiness cannot guarantee free disk space or successful future writes. |
| Why reject a late event? | A later order may already have changed shared baselines. Inserting earlier data without recomputing the affected history would make scores depend on future evidence. The caller must preserve rejected windows for reconciliation. |
| Why keep the same detector? | These tests isolate delivery, state and recovery. Changing the scoring policy at the same time would complicate comparisons. |

## Evidence from Windows and Docker Desktop, 27 December 2026

- Four HTTP producers each sent 125 account events per round across 120
  synchronized rounds. Every response matched its input identity. The 480
  batches of synthetic stock views had a 151 ms HTTP p95 in this run.
- Four simultaneous copies of a 15-event API burst produced 15 new records
  and 45 duplicate responses. A mixed late and fresh batch returned 409.
- Chrome saved an investigation. After replacing the container, a fresh
  browser recovered the note. The summary and every account count matched,
  including 60,015 unique records over 500 accounts and one case. A retry
  of the burst still returned only duplicates.
- A separate subprocess exited inside an SQLite trigger after the first insert
  of a two-event batch. Reopening retained only the earlier committed event
  and its account count. The database integrity check passed.
- The [Phase 7](PHASE7.md) mixed-event replay again matched all 66,360 ordered
  decisions. Its batch p95 reached 701 ms with other tests running. The three
  separate warm browser bursts reached a visible case in 1.813–2.353 seconds.
  The different workloads and timing boundaries preclude a speedup claim.

## Reproduce the checks

With the [development setup](../README.md#setup), Chrome, Node and Docker
available, run the following. The browser test creates a random isolated
Compose project, generates a fresh key and removes its test volume on exit.

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m pytest -q
npm install --prefix .local-data/browser --no-save --ignore-scripts playwright@1.62.1
$env:NODE_PATH = (Resolve-Path .local-data/browser/node_modules).Path
.\.venv\Scripts\python.exe tests/browser/deployment.py
.\.venv\Scripts\python.exe tests/browser/reliability.py
.\.venv\Scripts\python.exe tests/browser/run.py
```

## Limits and next evidence

The four producers wait for each round to finish. Arbitrary cross-window
delays, a full trading-day soak, physical power loss and independent broker
traffic remain untested. The storage test reuses a volume and does not cover
backup restoration. A shared local key provides no per-analyst attribution.
Keep this deployment local. Managed identity, transport protection, audited
access, retention, backup and recovery procedures remain open for broker use.

Independent validation should measure legitimate lookalikes, missed
incidents, false investigations and time to the first visible alert. Public
trades can inform market conditions. They cannot verify who logged into a
broker account or whether that activity was authorised.
