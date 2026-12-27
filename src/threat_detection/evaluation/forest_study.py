"""Offline policy ablation. See docs/FOREST_PROTOCOL.md for frozen comparisons."""
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime
from itertools import islice
import json
from pathlib import Path

from threat_detection.detection.review import ReviewExperiment, Decision, cutoff, priority, _extract, _day
from threat_detection.detection.risk import assess
from threat_detection.evaluation.april_cases import load_days, pairs
from threat_detection.evaluation.review_metrics import ReviewRow, summarize
from threat_detection.features.behaviour import BehaviourHistory
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

METHODS = ("with_forest", "removed", "correlated", "with_lof", "with_knn", "forest")
SEEDS = range(8301, 8306)


def evidence(model, features):
    rows = [f.vector for f in features if f]
    raw = model.models.evidence(rows)
    # Query exactly the training sample and transformation used by novelty LOF.
    scaler, local = model.models._models["lof"].steps
    if rows:
        distances, _ = local[1].kneighbors(scaler[1].transform(rows))
        raw["knn"] = distances[:, -1].tolist()
    else:
        raw["knn"] = []
    return raw


def fit(training, calibration):
    model = ReviewExperiment()
    model.fit(training, calibration)
    features = _extract(calibration)
    raw = evidence(model, features)
    model.reference["knn"] = sorted(raw["knn"])
    peaks = defaultdict(float)
    for event, values in zip(calibration, model._strengths(features, raw), strict=True):
        day = _day(event)
        peaks[day] = max(peaks[day], values.get("with_knn", 0))
    limit = cutoff(list(peaks.values()), 5)
    model.limits["with_knn"] = limit
    model.calibration["cutoffs"]["with_knn"] = limit
    model.calibration["review_days"]["with_knn"] = sum(v > limit for v in peaks.values())
    return model


def score(model, events, features):
    if any(e.account_id in model.fitted_accounts for e in events):
        raise ValueError("Study overlaps calibration or training")
    raw = evidence(model, features)
    for event, item, values in zip(events, features, model._strengths(features, raw), strict=True):
        scores = {}
        for method in METHODS:
            key = "correlated" if method == "removed" else method
            boundary = "with_forest" if method == "removed" else method
            value = priority(values.get(key, 0), model.limits[boundary])
            if method == "forest":
                scores[method] = value
            else:
                scores[method] = assess(event, item, Decision(value, None, "")).risk_score
        yield scores


def contrasts():
    return {name: Counter() for name in METHODS}


def compare(stats, selected):
    old = selected["with_forest"]
    for method, new in selected.items():
        c = stats[method]
        c["hits"] += len(new)
        c["added"] += len(new.keys()-old.keys())
        c["lost"] += len(old.keys()-new.keys())
        c["earlier"] += sum(new[i] < old[i] for i in new.keys() & old.keys())
        c["later"] += sum(new[i] > old[i] for i in new.keys() & old.keys())


def count_events(stats, scores):
    baseline = scores["with_forest"]
    for method, value in scores.items():
        c = stats[method]
        c["changed"] += abs(value-baseline) > 1e-9
        c["up"] += value >= 50 > baseline
        c["down"] += baseline >= 50 > value
        c["alerts"] += value >= 50


def matched(model, samples):
    # Feature histories are isolated. Batch only the stateless model queries.
    events, features, labels = [], [], []
    for index, kind, prior, arms in samples:
        for arm, target in zip(("incident", "control"), arms, strict=True):
            stream = prior+target
            events.extend(stream)
            features.extend(_extract(stream))
            labels.extend([("history", kind, index) if arm == "incident" else None]*len(prior))
            labels.extend([(arm, kind, index)]*len(target))
    groups = defaultdict(contrasts)
    first = defaultdict(lambda: {m: {} for m in METHODS})
    for event, tag, scores in zip(events, labels, score(model, events, features), strict=True):
        if tag is None:
            continue
        arm, kind, index = tag
        group = kind+"/"+arm
        count_events(groups[group], scores)
        for name, value in scores.items():
            if value >= 50:
                first[group][name].setdefault(index, datetime.fromisoformat(event.timestamp))
    for group in groups:
        compare(groups[group], first[group])
    return groups


def population(model, config):
    history = BehaviourHistory()
    stream = (r for r in BrokerageEventSource(config).records() if r.event is not None)
    rows = {name: [] for name in METHODS}
    stats = contrasts()
    first = {name: {} for name in METHODS}
    while batch := list(islice(stream, 2048)):
        events = [r.event for r in batch]
        features = [history.observe(e) for e in events]
        for record, scores in zip(batch, score(model, events, features), strict=True):
            event, case = record.event, record.scenario
            at = datetime.fromisoformat(event.timestamp)
            count_events(stats, scores)
            for name, value in scores.items():
                rows[name].append(ReviewRow(event.account_id, at, case, value, None, ""))
                if case and case.incident and value >= 50:
                    first[name].setdefault(case.case_id, at)
    compare(stats, first)
    for name, entries in rows.items():
        results = summarize(entries)
        for key in ("hits", "alerts"):
            if stats[name][key] != results[key]:
                raise ValueError("Event and case counts disagree")
        for key in ("events", "active_days", "reviews", "false_reviews", "controls_flagged",
                    "incidents", "controls", "precision_at_10", "mean_delay_seconds", "by_type"):
            stats[name][key] = results[key]
    return stats


def run(folder):
    days = load_days(folder)
    model = fit(*(list(BrokerageEventSource(PRESETS[k]).observations()) for k in ("train", "calibration")))
    return {"calibration": model.calibration, "april": matched(model, pairs(days)),
            "populations": {seed: population(model, replace(PRESETS["evaluation"], seed=seed))
                            for seed in SEEDS}}


if __name__ == "__main__":
    print(json.dumps(run(Path(".local-data/if-study")), indent=2, allow_nan=False))
