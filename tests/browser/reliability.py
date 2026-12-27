"""Exercise the submitted workspace on a private, temporary loopback service."""
from contextlib import closing, contextmanager
import json
from math import ceil
from multiprocessing import Process
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import httpx
import uvicorn


def serve(port, database):
    os.environ.pop("THREAT_DETECTION_CONFIRMATIONS_FILE", None)
    os.environ.update(THREAT_DETECTION_DB_PATH=database, THREAT_DETECTION_API_KEY="",
                      THREAT_DETECTION_FIELD_MAP="", THREAT_DETECTION_EVENT_TYPE_MAP="",
                      THREAT_DETECTION_CONFIRMATIONS="[]")
    from threat_detection.api.risk_routes import workspace
    workspace().store.max_events = 66360  # Exercise full storage without changing production limits.
    uvicorn.run("threat_detection.api.main:app", host="127.0.0.1", port=port,
                log_level="error", access_log=False)


@contextmanager
def service(port, database):
    worker = Process(target=serve, args=(port, database))
    worker.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}/v2/", timeout=90, trust_env=False) as client:
            deadline = monotonic() + 60
            while worker.is_alive() and monotonic() < deadline:
                try:
                    client.get("summary").raise_for_status()
                    break
                except httpx.TransportError:
                    sleep(.25)
            else:
                raise RuntimeError("Local test server failed to start")
            client.post("model/prepare").raise_for_status()
            yield client
    finally:
        if worker.is_alive():
            worker.terminate()
        worker.join(20)
        assert not worker.is_alive()


def browser_command(browser, command):
    browser.stdin.write(command + "\n")
    browser.stdin.flush()
    acknowledge(browser, command)


def acknowledge(browser, command):
    result = browser.stdout.readline().strip()
    if result != command:
        raise RuntimeError(f"Browser checkpoint {command} failed: {result}")


def check(database, expected):
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        rows = db.execute("SELECT account,event,result FROM risk_events ORDER BY seq")
        for (account, event, raw), item in zip(rows, expected, strict=True):
            assert (account, event) == (item["account_id"], item["event_id"])
            assert {**json.loads(raw), "duplicate": False} == item
        assert db.execute("SELECT COUNT(*), SUM(event_count) FROM risk_accounts").fetchone() == (500, len(expected))
        assert db.execute("SELECT COUNT(*), SUM(alerts) FROM risk_cases").fetchone() == (17, 83)
        assert db.execute("SELECT COUNT(*) FROM risk_actions WHERE note='phase seven'").fetchone()[0] == 1


def run(port, database, events, expected):
    batches = [events[i:i+256] for i in range(0, len(events), 256)]
    # Swap adjacent distinct timestamps in each arrival window.
    delayed = 0
    for batch in batches:
        for i in range(1, len(batch), 10):
            if batch[i].timestamp != batch[i-1].timestamp:
                batch[i-1], batch[i] = batch[i], batch[i-1]
                delayed += 1
    expected_by_id = {(r["account_id"], r["event_id"]): r for r in expected}
    assert len(expected_by_id) == len(events)
    requests = [[e.model_dump(exclude_none=True) for e in batch] for batch in batches]
    print("Events, batches and delayed arrivals", len(events), len(batches), delayed, flush=True)
    script = Path(__file__).with_name("reliability.cjs")
    browser = None
    times = []
    split = len(batches) - 26
    try:
        for start, end in [(0, split), (split, len(batches))]:
            with service(port, database) as client:
                if start == 0:
                    browser = subprocess.Popen(["node", str(script), str(port)], stdin=subprocess.PIPE,
                                               stdout=subprocess.PIPE, text=True)
                    browser_command(browser, "ready")
                else:
                    browser_command(browser, "recovered")
                    retry = client.post("score/batch", json=requests[start-1]).raise_for_status().json()
                    assert len(retry) == len(requests[start-1]) and all(r["duplicate"] for r in retry)
                    old = requests[0][0] | {"event_id": "late-probe"}
                    new = requests[start][0] | {"event_id": "rollback-probe"}
                    assert client.post("score/batch", json=[new, old]).status_code == 409
                    assert client.get("summary").json()["events"] == start*256
                for i in range(start, end):
                    before = monotonic()
                    results = client.post("score/batch", json=requests[i]).raise_for_status().json()
                    times.append(monotonic()-before)
                    for event, result in zip(batches[i], results, strict=True):
                        wanted = expected_by_id[event.account_id, event.event_id]
                        assert result == {**wanted, "duplicate": False}, (i, event.event_id)
                    if i == split - 10:
                        browser.stdin.write("edit\n")
                        browser.stdin.flush()
                if not start:
                    acknowledge(browser, "edit")
                if start:
                    extra = requests[-1][-1] | {"event_id": "capacity-probe"}
                    assert client.post("score/batch", json=[extra]).status_code == 503
                    totals = client.get("overview").raise_for_status().json()
                    assert sum(d["events"] for d in totals["days"]) == len(events)
                    assert sum(totals["patterns"].values()) == 83
                    browser_command(browser, "finished")
                    assert browser.wait(timeout=15) == 0
            if not start:
                browser_command(browser, "offline")
        check(database, expected)
        print("All decisions and stored events matched. Batch HTTP seconds total, p95, max",
              *(round(s, 3) for s in (sum(times), sorted(times)[ceil(len(times)*.95)-1], max(times))))
    finally:
        if browser and browser.poll() is None:
            browser.stdin.close()
            browser.wait(timeout=30)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    from threat_detection.api.risk_store import RiskStore
    from threat_detection.detection.risk import shared_model
    from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

    events = list(BrokerageEventSource(PRESETS["demo"]).observations())
    reference = RiskStore(":memory:")
    model = shared_model()
    expected = []
    for start in range(0, len(events), 2048):
        expected.extend(reference.submit(events[start:start+2048], model))
    reference.close()
    with TemporaryDirectory(prefix="sentinel-load-") as temp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        run(port, str(Path(temp)/"risk.sqlite3"), events, expected)
