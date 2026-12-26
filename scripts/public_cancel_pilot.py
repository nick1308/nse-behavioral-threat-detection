"""Replay paired cancellation timing fixtures from the public LOBSTER AAPL sample."""

import argparse
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
from pathlib import Path
import random
from statistics import median
from zipfile import ZipFile

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.risk import shared_model
from threat_detection.ingestion.schema import NormalizedEvent


def matched_pairs(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != "b50994786f2996ae3c349d6b11a07b412c981a417a17ece44f068f9e12e45058":
        raise ValueError("Expected the LOBSTER AAPL 2012-06-21 level-one sample ZIP")
    submissions = {}
    pairs = []
    with ZipFile(path) as archive:
        filename = next(name for name in archive.namelist() if "message" in name)
        with archive.open(filename) as stream:
            for timestamp, kind, order, _, _, _ in csv.reader(io.TextIOWrapper(stream)):
                if kind == "1":
                    submissions[order] = float(timestamp)
                elif kind == "3" and order in submissions:
                    pairs.append((submissions.pop(order), float(timestamp), order))
    return pairs


def replay(pairs, model):
    midnight = datetime(2012, 6, 21, tzinfo=timezone(timedelta(hours=-4)))
    records = []
    for start, end, order in pairs:
        for seconds, kind, event_id, fields in (
            (start, "ORDER", order, {}),
            (end, "CANCEL_ORDER", "c" + order, {"original_order_id": order}),
        ):
            timestamp = (midnight + timedelta(seconds=seconds)).isoformat(timespec="microseconds")
            event = NormalizedEvent(event_type=kind, event_id=event_id, timestamp=timestamp,
                                    account_id="fixture-account", session_id="fixture-session", **fields)
            records.append((seconds, event))
    store = RiskStore(":memory:")
    try:
        decisions = store.submit([event for _, event in sorted(records, key=lambda row: row[0])], model)
        return sum(row["review"] for row in decisions), max(row["risk_score"] for row in decisions)
    finally:
        store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    pairs = matched_pairs(parser.parse_args().archive)
    print("Matched pairs", len(pairs), "median seconds", median(end-start for start, end, _ in pairs))
    model = shared_model()
    print("Seed   60 pairs    66 original    66 clustered    (alert count, peak score)")
    for seed in range(41, 46):
        rng = random.Random(seed)
        sample = rng.sample(pairs, 60)
        selected = set(sample)
        extra = sorted(rng.sample([p for p in pairs if p not in selected and p[1]-p[0] < 1], 6))
        clustered = [(43200+i*2, 43200+i*2+end-start, order)
                     for i, (start, end, order) in enumerate(extra)]
        print(seed, *(replay(group, model) for group in (sample, sample+extra, sample+clustered)))
