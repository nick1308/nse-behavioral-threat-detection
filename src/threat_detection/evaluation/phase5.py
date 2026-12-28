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


def replay(config, model, *, examples=False, lifetime_sample=()):
    source = BrokerageEventSource(config, lifetime_sample=lifetime_sample)
    store = RiskStore(":memory:")
    rows = {"baseline": [], "candidate": []}
    cases = {}
    changes = {"added_alerts": {}, "removed_alerts": {}}
    stream = (r for r in source.records() if r.event is not None)
    started = perf_counter()
    try:
        while batch := list(islice(stream, 2048)):
            if any(r.event.account_id in model.fitted_accounts for r in batch):
                raise ValueError("Evaluation overlaps fitting or calibration accounts")
            decisions = store.submit([r.event for r in batch], model)
            for record, result in zip(batch, decisions, strict=True):
                event = record.event
                if (result["event_id"] != event.event_id or result["duplicate"]
                        or result["account_id"] != event.account_id):
                    raise RuntimeError("Evaluation needs one ordered decision per event")
                before = result["baseline_score"] >= 50
                if before != result["review"]:
                    counts = changes["added_alerts" if result["review"] else "removed_alerts"]
                    counts[result["reason"]] = counts.get(result["reason"], 0) + 1
                if examples and record.scenario:
                    scenario = record.scenario
                    case = cases.setdefault(scenario.case_id, {
                        "account": event.account_id, "scenario": scenario.name,
                        "incident": scenario.incident, "baseline_peak": 0, "peak": -1,
                    })
                    case["baseline_peak"] = max(case["baseline_peak"], result["baseline_score"])
                    # For a zero-score miss, prefer the order over the preceding login.
                    if (result["risk_score"] > case["peak"] or
                            (case["peak"] == 0 and event.event_type == "ORDER")):
                        case.update(peak=result["risk_score"], at=event.timestamp,
                                    reason=result["reason"], explanation=result["explanation"])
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
        report = {"seed": config.seed, "summary": totals, "replay_seconds": elapsed,
                  "changes": changes, **metrics}
        if examples:
            report["cases"] = cases
        return report
    finally:
        store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("demo", "stress", "fresh", "regression"), default="demo")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--cases", action="store_true", help="Show the strongest evidence for each labelled case")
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
        result = replay(config, model, examples=args.cases)
        runs.append(result)
        if not args.json:
            for key in ("baseline", "candidate"):
                m = result[key]
                print(f"{config.seed:<5} {key:<11} {m['hits']:>2}/{m['incidents']}   "
                      f"{m['controls_flagged']:>2}/{m['controls']}     {m['reviews']:>4}      "
                      f"{m['false_reviews_per_1000']:.2f}", flush=True)
            if args.cases:
                for case in result["cases"].values():
                    print(f"  {case['account']} {case['scenario']} "
                          f"{case['baseline_peak']:.1f} -> {case['peak']:.1f} "
                          f"{case['reason']}  {case['explanation']}")
    if args.json:
        print(json.dumps({"policy": POLICY, "model": MODEL, "runs": runs}, allow_nan=False))


if __name__ == "__main__":
    main()
