"""Compare frozen Phase 4 priorities and actual persisted Phase 5 decisions."""

import argparse
from dataclasses import replace
from datetime import datetime
from itertools import islice
import json
from time import perf_counter

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.risk import POLICY, MODEL, shared_model
from threat_detection.evaluation.review_metrics import ReviewRow, summarize
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

# Different populations from tuning and Phase 4. All use the same simulator.
CHECK_SEEDS = (501, 502, 503, 504, 505)


def replay(config, model):
    source = BrokerageEventSource(config)
    store = RiskStore(":memory:")
    rows = {"baseline": [], "candidate": []}
    stream = (r for r in source.records() if r.event is not None)
    started = perf_counter()
    try:
        while batch := list(islice(stream, 2048)):
            decisions = store.submit([r.event for r in batch], model)
            for record, result in zip(batch, decisions, strict=True):
                event = record.event
                assert result["event_id"] == event.event_id and not result["duplicate"]
                at = datetime.fromisoformat(event.timestamp)
                for name, field in (("baseline", "baseline_score"), ("candidate", "risk_score")):
                    rows[name].append(ReviewRow(event.account_id, at, record.scenario,
                                               result[field], result["pattern"] if name == "candidate" else None,
                                               result["explanation"] if name == "candidate" else ""))
        elapsed = perf_counter() - started
        metrics = {name: summarize(entries) for name, entries in rows.items()}
        totals = store.summary()
        if (metrics["candidate"]["reviews"] != totals["cases"]
                or metrics["candidate"]["alerts"] != totals["alerts"]):
            raise RuntimeError("Stored cases and evaluation disagree")
        # Only the baseline score is retained by the backend.
        for field in ("correct_pattern_hits", "explanation_coverage"):
            del metrics["baseline"][field]
        return {"seed": config.seed, "summary": totals, "replay_seconds": elapsed, **metrics}
    finally:
        store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("demo", "stress", "fresh", "regression"), default="demo")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.suite == "fresh":
        configs = [replace(PRESETS["evaluation"], seed=seed) for seed in CHECK_SEEDS]
    elif args.suite == "regression":
        configs = [replace(PRESETS["evaluation"], seed=seed) for seed in range(309, 314)]
    else:
        configs = [PRESETS[args.suite]]
    model = shared_model()
    runs = []
    if not args.json:
        print("Seed  Method      Hits    Controls   Reviews   False reviews / 1000 active days")
    for config in configs:
        result = replay(config, model)
        runs.append(result)
        if not args.json:
            for key in ("baseline", "candidate"):
                m = result[key]
                print(f"{config.seed:<5} {key:<11} {m['hits']:>2}/{m['incidents']}   "
                      f"{m['controls_flagged']:>2}/{m['controls']}     {m['reviews']:>4}      "
                      f"{m['false_reviews_per_1000']:.2f}", flush=True)
    if args.json:
        print(json.dumps({"policy": POLICY, "model": MODEL, "runs": runs}, allow_nan=False))


if __name__ == "__main__":
    main()
