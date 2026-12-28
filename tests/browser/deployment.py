"""Build and verify a disposable deployment. Never target an existing workspace."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import socket
import subprocess
from threading import Barrier
from time import monotonic

import httpx


def run():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    key = secrets.token_urlsafe(32)
    project = "sentinel-test-" + secrets.token_hex(8)
    provider = secrets.token_urlsafe(32)
    env = dict(os.environ, SENTINEL_PORT=str(port), THREAT_DETECTION_API_KEY=key,
               THREAT_DETECTION_VERIFIER_KEY=provider)
    root = Path(__file__).resolve().parents[2]
    env["SENTINEL_APPROVAL_FILE"] = str(root/"tests/browser/approvals.json")

    def compose(*args):
        subprocess.run(["docker", "compose", "-f", "compose.yaml", "-f", "compose.approvals.yaml",
                        "-p", project, *args],
                       env=env, cwd=root, check=True, timeout=600)

    def browser(mode):
        subprocess.run(["node", "tests/browser/deployment.cjs", mode],
                       env={k: v for k, v in env.items() if k != "THREAT_DETECTION_VERIFIER_KEY"},
                       cwd=root, check=True, timeout=100)

    try:
        compose("up", "--build", "-d", "--wait", "--wait-timeout", "120")
        url = f"http://127.0.0.1:{port}"
        with httpx.Client(base_url=url, trust_env=False, timeout=30) as client:
            assert client.get("/ready").status_code == 200
            assert client.get("/v2/summary").status_code == 401
            assert client.get("/events").status_code == 404
            client.headers["Authorization"] = "Bearer " + key
            assert client.get("/v2/summary").json()["events"] == 0
            exercise(client, browser, compose)
            order = dict(account_id="desk-2", event_id="trade", session_id="morning", event_type="ORDER",
                         timestamp="2026-01-05T10:00:00+05:30", order_type="buy", symbol="ITC",
                         quantity=3, price=400)
            original = client.post("/v2/score", json=order).raise_for_status().json()
            answer = dict(reference="test-callback", order=order, outcome="disputed",
                          channel="registered_callback", observed_at="2026-01-05T10:02:00+05:30")
            endpoint = "/v2/provider/order-responses"
            assert client.post(endpoint, json=answer).status_code == 401
            assert client.post(endpoint, headers={"Authorization": "Bearer " + provider},
                               json=answer).raise_for_status().json() == {"duplicate": False}
            assert client.get("/v2/events?disputed=true").json()["total"] == 1
            assert client.post("/v2/score", json=order).json() == dict(original, duplicate=True)
            print("PASS separate provider authorization and independent order dispute")
    finally:
        # Only the random test project and its own unnamed-by-user volume.
        compose("down", "--volumes", "--rmi", "local")


def exercise(client, browser, compose):
    start = datetime(2026, 1, 2, 4, 0, tzinfo=timezone.utc)
    barrier = Barrier(4, timeout=45)

    def row(account, tick):
        return dict(account_id=f"desk-{account}", session_id="desk", event_id=str(tick),
                    event_type="VIEW_STOCK", timestamp=(start+timedelta(seconds=tick)).isoformat())

    def send(rows):
        return client.post("/v2/score/batch", json=rows).raise_for_status().json()

    def producer(index):
        times = []
        for tick in range(120):
            rows = [row(i, tick) for i in range(index, 500, 4)]
            # All producers finish one event-time window before the next begins.
            barrier.wait()
            before = monotonic()
            decisions = send(rows)
            times.append(monotonic()-before)
            for event, result in zip(rows, decisions, strict=True):
                assert result["account_id"] == event["account_id"]
                assert result["event_id"] == str(tick) and not result["duplicate"]
        return times

    with ThreadPoolExecutor(max_workers=4) as pool:
        times = sorted(t for group in pool.map(producer, range(4)) for t in group)
        burst = [dict(row(0, 120), event_type="API_REQUEST", client_id="api",
                      event_id=f"burst-{i}") for i in range(15)]
        replies = list(pool.map(send, [burst]*4))
    assert sorted(sum(r["duplicate"] for r in reply) for reply in replies) == [0, 15, 15, 15]
    assert all(reply[-1]["review"] for reply in replies)
    print("PASS 480 concurrent-window batches. HTTP p95 ms", round(times[455]*1000), flush=True)
    late = dict(row(1, 119), event_id="late")
    assert client.post("/v2/score/batch", json=[row(1, 121), late]).status_code == 409
    browser("save")
    summary = client.get("/v2/summary").json()
    assert (summary["accounts"], summary["events"], summary["cases"]) == (500, 60015, 1)
    compose("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "120")
    assert client.get("/v2/summary").json() == summary
    assert all(r["duplicate"] for r in send(burst))
    accounts = client.get("/v2/accounts?limit=500").json()["accounts"]
    assert {a["account"]: a["event_count"] for a in accounts} == {
        f"desk-{i}": 135 if i == 0 else 120 for i in range(500)}
    browser("recover")
    print("PASS volume recovery, late-window rejection and concurrent retries", summary["events"])
    activity = []
    for i in range(5):
        order = dict(row(1, 121+2*i), event_type="ORDER", device_id="test-device", order_value=100)
        cancel = dict(row(1, 122+2*i), event_type="CANCEL_ORDER", device_id="test-device",
                      original_order_id=order["event_id"])
        activity.extend([order, cancel])
    decisions = send(activity)
    assert decisions[7]["confirmation"] == "test-only-approval" and not decisions[7]["review"]
    assert decisions[9]["confirmation"] is None and decisions[9]["review"]
    print("PASS mounted approval and enforcement beyond its limit")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    run()
