"""Offline delayed-feed and backup drill using synthetic observations only."""
from contextlib import closing
from datetime import datetime, timedelta
from heapq import heappop, heappush
from pathlib import Path
from random import Random
import sqlite3
from tempfile import TemporaryDirectory

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.risk import shared_model
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS


def reorder(arrivals, tolerance, capacity, late):
    """Accept (source sequence, observation) pairs. Caller retains rejected input."""
    if tolerance < timedelta(0) or capacity <= 0:
        raise ValueError("Invalid buffer limits")
    pending = []
    newest = None
    for sequence, row in arrivals:
        at = datetime.fromisoformat(row.timestamp)
        if newest is not None and at < newest - tolerance:
            late.append((sequence, row))
            continue
        newest = max(newest, at) if newest else at
        while pending and pending[0][0] < newest - tolerance:
            yield heappop(pending)[2]
        if len(pending) >= capacity:
            raise BufferError("Stop replay and retain the input before retrying")
        heappush(pending, (at, sequence, row))
    while pending:
        yield heappop(pending)[2]


def snapshot(source, destination):
    """Create a new SQLite backup without overwriting any existing file."""
    with destination.open("xb"):
        pass
    with source.lock, closing(sqlite3.connect(destination)) as target:
        source.db.backup(target)
        if target.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("Backup failed integrity check")


def replay(store, rows, model):
    for i in range(0, len(rows), 512):
        yield from store.submit(rows[i:i+512], model)


def drill(folder):
    model = shared_model()
    rows = list(BrokerageEventSource(PRESETS["demo"]).observations())
    rng = Random(909)
    # Simulated arrivals from four feeds, including occasional longer delays.
    arrivals = []
    for i, row in enumerate(rows):
        delay = rng.uniform(0, (0.25, 1, 3, 5)[i % 4])
        if i % 257 == 0:
            delay += 120
        arrivals.append((datetime.fromisoformat(row.timestamp)+timedelta(seconds=delay), i, row))
    stream = [(i, row) for _, i, row in sorted(arrivals)]
    for seconds in (0, 5, 125):
        late = []
        ordered = list(reorder(stream, timedelta(seconds=seconds), 2048, late))
        if len(ordered) + len(late) != len(rows):
            raise AssertionError("Unaccounted event")
        print(seconds, "seconds:", len(ordered), "accepted,", len(late), "held for reconciliation")
    if ordered != rows:
        raise AssertionError("Ordering mismatch")
    cut = len(rows)*9//10
    with closing(RiskStore(folder/"primary.db")) as primary:
        expected = list(replay(primary, rows[:cut], model))
        case = primary.cases()[0]
        primary.update(case["id"], "investigating", "Recovery check", case["revision"])
        snapshot(primary, folder/"copy.db")
        expected.extend(replay(primary, rows[cut:], model))
        totals = primary.summary()
        actions = primary.case(case["id"])
    with closing(RiskStore(folder/"copy.db")) as recovered:
        if recovered.summary()["events"] != cut:
            raise AssertionError("Snapshot position mismatch")
        results = list(replay(recovered, ordered, model))
        for i, (a, b) in enumerate(zip(expected, results, strict=True)):
            if b != {**a, "duplicate": i < cut}:
                raise AssertionError(f"Different decision at {i}")
        if totals != recovered.summary() or actions != recovered.case(case["id"]):
            raise AssertionError("Case recovery mismatch")
        print("Recovered", cut, "committed and", len(rows)-cut, "replayed events. Decisions and case history match.")


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        drill(Path(temp))
