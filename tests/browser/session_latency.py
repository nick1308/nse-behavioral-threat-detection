"""Warm single-event HTTP time on the paired Sentinel walkthrough, in temporary storage."""
from collections import defaultdict
from math import ceil
from pathlib import Path
import socket
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from reliability import service
from threat_detection.ingestion.simulation.session_demo import walkthrough


def run(client):
    # One service and 20 pairs. Interleave by event time so no account sees future events.
    prior, target = [], []
    for event in walkthrough():
        for i in range(20):
            payload = event.model_dump(exclude_none=True)
            payload["account_id"] += f"-{i}"
            (target if event.session_id == "day-6" else prior).append(payload)
    for i in range(0, len(prior), 256):
        client.post("score/batch", json=prior[i:i+256]).raise_for_status()
    times = defaultdict(list)
    signals = 0
    for payload in target:
        start = perf_counter_ns()
        result = client.post("score", json=payload).raise_for_status().json()
        ms = (perf_counter_ns()-start)/1e6
        times["ALL"].append(ms)
        times[payload["event_type"]].append(ms)
        if result["duplicate"] or result["review"]:
            raise ValueError("Unexpected replay or review")
        signals += int(result.get("session_evidence", {}).get("sequence_signal", False))
    if signals != 20 or client.get("summary").raise_for_status().json()["events"] != len(prior)+len(target):
        raise ValueError("Missing evidence or lost events")
    for kind, values in times.items():
        print(kind, len(values), "median / p95 / max (ms)",
              *(round(x, 2) for x in (median(values), sorted(values)[ceil(.95*len(values))-1], max(values))))


if __name__ == "__main__":
    with TemporaryDirectory(prefix="sentinel-latency-") as temp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with service(port, str(Path(temp)/"risk.sqlite3")) as client:
            run(client)
