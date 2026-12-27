# Sentinel team handoff

[Phase 8 deployment checks](docs/PHASE8.md) passed locally. The project lead ran a separate Phase 9 external-data challenge. The two independent tasks below remain open. Teammate B should freeze the blind fixtures before reading the Phase 9 results or the detector.
We can do this with public data and our own simulator. Each teammate owns one
pull request. Tell the team your lane before starting. Nick reviews and merges.

## First day on Windows

1. Sign into GitHub with the account that accepted the invitation. Install
   Git for Windows and Python 3.13. Open PowerShell in your projects folder.
   Clone once. If already cloned, open your existing checkout instead.

   ```powershell
   git clone https://github.com/nick1308/nse-behavioral-threat-detection.git
   cd nse-behavioral-threat-detection
   py -3.13 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
   .\.venv\Scripts\python.exe -m pytest -q
   .\.venv\Scripts\python.exe -m uvicorn threat_detection.api.main:app --app-dir src --host 127.0.0.1 --port 8000
   ```

2. Open http://127.0.0.1:8000/ and inspect one investigation. Stop the server
   with Ctrl+C. In Codex Desktop open the cloned repository folder. Use a
   coding agent with local terminal access. Ordinary chat can explain a diff.
   Local Git handles the push. Complete Git's browser sign-in yourself when prompted.
   Keep credentials out of chat. Set your own Git name and verified email if prompted.
3. Paste the common prompt and **one** task below into the same chat.

## Common prompt

```text
Work in my local Sentinel checkout. Read CONTRIBUTING.md, EVENT_SCHEMA.md,
PROGRESS.md and docs/PHASE5.md first. Check git status and origin. If the
checkout is dirty, preserve my work and explain the conflict. Otherwise
switch to main, pull --ff-only origin main and create my task branch below.
Implement just my assigned task and focused tests. Keep raw data in
.local-data/ and labels outside detection. Preserve the frozen thresholds,
schema and dependencies. Use .venv Python. Run the new checks and full pytest.
Review the diff, stage only my files, check git diff --cached --check,
commit with a descriptive message and push with git push -u origin HEAD.
Give me the branch, commit, exact test output, PR link and a 30-second
explanation of what I changed, why and one limitation. Never push to main,
force push, merge, or include credentials or private account histories.
```

### A · Teammate 1 · Indian market realism

```text
Branch validation/nse-profile. Own scripts/nse_profile.py,
tests/evaluation/test_nse_profile.py and docs/NSE_PROFILE.md. Read a local
NSE CM UDiFF final bhavcopy CSV or ZIP. Filter EQ and the eight symbols
in ingestion/simulation/market.py. Validate dates, duplicate rows, units,
missing observations and OHLC bounds. Summarise daily returns, intraday
ranges and traded quantities by symbol. Compare with our simulator where
the measures are comparable. Use November and December 2025 for calibration
and reserve January 2026. Record actual coverage, sources and discrepancies.
Test on tiny invented fixtures. If access fails, document the exact gap.
Never invent a result or redistribute exchange files.
```

### B · Teammate 2 · Independent scenarios

```text
Branch validation/blind-scenarios. Own scripts/blind_scenarios.py,
tests/evaluation/test_blind_scenarios.py and docs/BLIND_PROTOCOL.md.
Before reading scoring logic, design 12 matched pairs covering takeover,
API abuse and suspicious automation, four per category. Include ordinary
device replacements, service recovery and authorised algorithms. Document
which observable facts could distinguish each pair. Use EVENT_SCHEMA.md.
Generate chronological events and separate truth into .local-data/ using
a reproducible seed. Test ordering, IDs, order links and label separation.
Freeze the fixtures and protocol by recording SHA-256 hashes before
any scoring. Leave scoring to the reviewer. Report assumptions honestly.
```

### C · Project lead · Evaluate and review

```text
Branch validation/replay-report. Own scripts/paired_validation.py,
tests/evaluation/test_paired_validation.py and docs/PAIRED_RESULTS.md.
After B freezes the protocol, verify its hashes. Use the Phase 5 store
in memory with the frozen model. Give each paired arm identical prior
history and isolated state. Score only normalized observations. Join labels
after scoring. Report incident hits, benign lookalikes flagged, review
workload and simulated delay by category, plus misses and limitations.
Keep US exchange timing checks separate from Indian account simulations.
```

## Submit and review

Open [Compare branches](https://github.com/nick1308/nse-behavioral-threat-detection/compare).
Choose base main and your branch as compare. Create a pull request using
the template. Send Nick the link. Wait for both Python jobs and review
comments. Push corrections to the same branch. After merge, switch to main
and run `git pull --ff-only origin main` before your next task.

## Data you can use without a college partnership

- [NSE reports](https://www.nseindia.com/all-reports) offers CM-UDiFF
  Common Bhavcopy Final (zip). Choose historical dates. Daily prices and
  volume constrain market conditions. Account ownership and cancellations
  need another source. Review the provider's usage terms.
- [LOBSTER sample](https://php.lobsterdata.com/info/DataSamples.php) offers
  actual Nasdaq order messages. Download AAPL level 1 for 21 June 2012
  into .local-data/ as aapl.zip. Order IDs link submissions and deletions.
  The pilot assigns synthetic sessions and accounts. Five paired trials
  opened one review at original times and five after clustering. This
  measures timing sensitivity. The original events have unknown intent.
- [Investopedia Simulator](https://www.investopedia.com/simulator/) is an
  optional manual paper-trading exercise. We have no verified downloadable
  customer security log from it.

Run from the repository root. The export needs a new destination each time.

```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m threat_detection.ingestion.simulation --preset development --seed 807 --export .local-data/run807
.\.venv\Scripts\python.exe scripts/public_cancel_pilot.py .local-data/aapl.zip
```

Use events.jsonl for scoring. Keep truth.jsonl, ledger.jsonl and manifest.json
for evaluation. A fresh seed changes the population within the existing simulator.
