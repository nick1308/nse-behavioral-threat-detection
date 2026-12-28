"""Compare cancellation lifetimes with existing LOBSTER samples. No incident labels inferred."""
import csv
from dataclasses import replace
from io import TextIOWrapper
import json
from math import ceil
from pathlib import Path
from statistics import median
from zipfile import ZipFile

from threat_detection.detection.risk import shared_model
from threat_detection.evaluation.broker_study import SEEDS
from threat_detection.evaluation.phase5 import replay
from threat_detection.evaluation.phase9 import TICKERS, archives, matched
from threat_detection.ingestion.simulation.benchmark import PRESETS, BrokerageEventSource, audit


def distribution(milliseconds):
    ordered = sorted(milliseconds)
    return dict(count=len(ordered), median_ms=round(median(ordered), 3),
                p95_ms=round(ordered[ceil(len(ordered)*.95)-1], 3),
                under_100ms=sum(x < 100 for x in ordered))


def compare(folder):
    samples = []
    for ticker, path in zip(TICKERS, archives(folder)[-len(TICKERS):], strict=True):
        name = f"{ticker}_2012-06-21_34200000_57600000_message_1.csv"
        with ZipFile(path) as archive, archive.open(name) as stream:
            observations = matched(csv.reader(TextIOWrapper(stream, encoding="ascii")))
        samples.extend(round(1000*(end-start), 6) for start, end, _ in observations)
    # Quantize to our event clock. Long tails can exceed a serial session.
    lifetimes = tuple(max(1, round(t)) for t in samples if t <= 60000)
    simulated = []
    strategies = []
    sampled = []
    model = shared_model()
    runs = {}
    for seed in SEEDS:
        config = replace(PRESETS["broker"], seed=seed)
        # Both streams measure submission to final deletion, including intervening updates.
        for record in BrokerageEventSource(config).records():
            event = record.event
            if event and event.event_type == "CANCEL_ORDER":
                simulated.append(event.time_since_order_ms)
                if record.scenario and record.scenario.name in ("automated_trading", "authorized_algo"):
                    strategies.append(event.time_since_order_ms)
        source = BrokerageEventSource(config, lifetime_sample=lifetimes)
        report = audit(source)
        for record in source.records():
            if (record.event and record.event.event_type == "CANCEL_ORDER"
                    and record.scenario and record.scenario.name in ("automated_trading", "authorized_algo")):
                sampled.append(record.event.time_since_order_ms)
        scored = replay(config, model, lifetime_sample=lifetimes)["candidate"]
        if scored["events"] != report["events"]:
            raise ValueError("Timing replay lost observations")
        runs[seed] = scored["by_type"]
    return {"lobster": distribution(samples), "broker_simulation": distribution(simulated),
            "automation_scenarios": distribution(strategies), "resampled": distribution(sampled),
            "eligible_lifetimes": len(lifetimes), "resampled_runs": runs}


if __name__ == "__main__":
    print(json.dumps(compare(Path(".local-data/phase9")), indent=2))
