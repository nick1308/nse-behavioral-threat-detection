"""Phase 4 offline experiment. No API startup, network or persistent state."""

import argparse
from collections import defaultdict
from dataclasses import replace
from datetime import datetime
import json
from time import perf_counter

from threat_detection.detection.review import Decision, ReviewExperiment, cutoff, priority
from threat_detection.features.behaviour import IST
from threat_detection.evaluation.legacy_replay import LegacyReplay
from threat_detection.evaluation.review_metrics import ReviewRow, summarize
from threat_detection.ingestion.simulation import BrokerageEventSource
from threat_detection.ingestion.simulation.benchmark import PRESETS

DEV_SEEDS = (43, 44, 45, 46, 47)
HOLDOUT_SEEDS = (309, 310, 311, 312, 313)


def prepare(budget=5):
    sources = [BrokerageEventSource(PRESETS[key]) for key in ("train", "calibration")]
    if any(source.plan for source in sources):
        raise ValueError("Unlabelled training and calibration require clean presets")
    candidate = ReviewExperiment()
    train, calibration = (list(source.observations()) for source in sources)
    candidate.fit(train, calibration, per_thousand=budget)
    legacy = LegacyReplay()
    for method, rows in legacy.score(calibration).items():
        peaks = defaultdict(float)
        for event, row in zip(calibration, rows, strict=True):
            day = (event.account_id, datetime.fromisoformat(event.timestamp).astimezone(IST).date())
            peaks[day] = max(peaks[day], row["risk_score"])
        limit = cutoff(list(peaks.values()), budget)
        candidate.calibration["cutoffs"][method] = limit
        candidate.calibration["review_days"][method] = sum(v > limit for v in peaks.values())
    return candidate, legacy


def compare(config, candidate, legacy, examples=False):
    source = BrokerageEventSource(config)
    events, truth = [], []
    for record in source.records():
        if record.event is not None:
            events.append(record.event)
            truth.append(record.scenario)
    # Neither scoring function receives records, case identifiers or the internal clock.
    started = perf_counter()
    results = candidate.score(events)
    seconds = perf_counter() - started
    for method, rows in legacy.score(events).items():
        results[method] = [Decision(row["risk_score"], row["attack_type_guess"], row["explanation"])
                           for row in rows]
        limit = candidate.calibration["cutoffs"][method]
        results[method + "_budget"] = [
            replace(d, score=priority(d.score, limit)) for d in results[method]
        ]
    times = [datetime.fromisoformat(e.timestamp) for e in events]
    report = {"seed": config.seed, "accounts": len(source.profiles),
              "events": len(events), "candidate_batch_seconds": seconds, "methods": {}}
    for name, scores in results.items():
        rows = (ReviewRow(e.account_id, at, case, score.score, score.pattern, score.explanation)
                for e, at, case, score in zip(events, times, truth, scores, strict=True))
        report["methods"][name] = summarize(rows)
    report["changes"] = {}

    def hits(name):
        return {case.case_id for case, decision in zip(truth, results[name], strict=True)
                if case and case.incident and decision.score >= 50}

    for method in ("with_forest", "with_lof"):
        base, combined = hits("correlated"), hits(method)
        report["changes"][method] = {"extra_hits": len(combined - base), "lost_hits": len(base - combined)}
    if examples:
        report["cases"] = {}
        for event, case, decision in zip(events, truth, results["with_forest"], strict=True):
            if not case:
                continue
            row = report["cases"].setdefault(case.case_id, {
                "account": event.account_id, "scenario": case.name, "incident": case.incident,
                "peak": -1, "review": False,
            })
            if decision.score > row["peak"] or (decision.score == row["peak"] and decision.explanation):
                row.update(peak=decision.score, review=decision.score >= 50,
                           pattern=decision.pattern, at=event.timestamp, reason=decision.explanation)
    return report


def pooled(reports):
    """Sum disjoint runs. Keep top-ten precision and simulated delay per run."""
    summary = {}
    for key in next(iter(reports.values()))["methods"]:
        metrics = [r["methods"][key] for r in reports.values()]
        row = {name: sum(m[name] for m in metrics)
               for name in ("events", "alerts", "false_alerts", "active_days", "reviews",
                            "false_reviews", "hits", "incidents", "controls_flagged", "controls")}
        row["review_precision"] = (1 - row["false_reviews"] / row["reviews"]
                                   if row["reviews"] else None)
        row["by_type"] = {
            name: {field: sum(m["by_type"][name][field] for m in metrics)
                   for field in ("hits", "total")}
            for name in metrics[0]["by_type"]
        }
        summary[key] = row
    return summary


def datasets(suite):
    if suite in ("development", "holdout"):
        preset, seeds = (("development", DEV_SEEDS) if suite == "development"
                         else ("evaluation", HOLDOUT_SEEDS))
        return {str(seed): replace(PRESETS[preset], seed=seed) for seed in seeds}
    if suite == "sensitivity":
        base = PRESETS["demo"]
        return {"demo": base, "no_device": replace(base, omit_devices=True),
                "seconds": replace(base, second_precision=True), "stress": PRESETS["stress"]}
    return {suite: PRESETS[suite]}


def print_result(name, report):
    print(f"\n{name} | {report['accounts']} accounts | {report['events']} events")
    print("Method          Hits  Controls   Alerts   Reviews   False   FPR %   Precision %   Top 10 %")
    for key in ("current", "zscore", "current_budget", "zscore_budget", "personal",
                "correlated", "forest", "lof", "with_forest", "with_lof"):
        m = report["methods"][key]
        hits = f"{m['hits']}/{m['incidents']}"
        controls = f"{m['controls_flagged']}/{m['controls']}"
        rates = ["-" if m[k] is None else f"{100*m[k]:.2f}"
                 for k in ("event_fpr", "review_precision", "precision_at_10")]
        print(f"{key:<14}{hits:>6}{controls:>10}{m['alerts']:>9}{m['reviews']:>10}"
              f"{m['false_reviews']:>8}{rates[0]:>8}{rates[1]:>14}{rates[2]:>11}")
    for row in report.get("cases", {}).values():
        print(row["account"], row["scenario"], "REVIEW" if row["review"] else "BELOW",
              f"{row['peak']:.2f}", row["reason"] or "Insufficient observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("development", "demo", "sensitivity", "holdout"),
                        default="development")
    parser.add_argument("--json", action="store_true", help="Print all per-run metrics")
    parser.add_argument("--cases", action="store_true", help="Inspect Forest-assisted case decisions")
    args = parser.parse_args()
    candidate, legacy = prepare()
    reports = {}
    for key, config in datasets(args.suite).items():
        reports[key] = compare(config, candidate, legacy, args.cases)
        if not args.json:
            print_result(key, reports[key])
    output = {"calibration": candidate.calibration, "runs": reports}
    if args.suite in ("development", "holdout"):
        output["pooled"] = pooled(reports)
        if not args.json:
            print("\nAll runs | Cases found | Lookalikes flagged | Investigations | False investigations")
            for method, m in output["pooled"].items():
                print(f"{method:<15} {m['hits']:>2}/{m['incidents']} {m['controls_flagged']:>12}/{m['controls']}"
                      f" {m['reviews']:>14} {m['false_reviews']:>14}")
    if args.json:
        print(json.dumps(output, allow_nan=False))


if __name__ == "__main__":
    main()
