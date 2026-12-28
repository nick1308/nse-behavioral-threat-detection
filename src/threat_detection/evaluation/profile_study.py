"""Fixed workload study of broker profiles. See docs/PROFILE_PROTOCOL.md."""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from datetime import datetime
from hashlib import sha256
from itertools import islice
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.profiles import Profiles
from threat_detection.detection.risk import POLICY, shared_model
from threat_detection.evaluation.phase9 import sampled_lifetimes
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS
from threat_detection.ingestion.simulation.market import IST
from threat_detection.ingestion.simulation.scenarios import PAIRS, Scenario

FAMILIES = dict(zip(("ORDER", "API_REQUEST", "CANCEL_ORDER"), (p[0] for p in PAIRS), strict=True))
BUDGET = 65
RESERVED = tuple(range(28111, 28116))
PRIMARY = "profiles"
ASSISTED = "profiles_forest"


def clean(seed):
    source = BrokerageEventSource(replace(PRESETS["broker"], seed=seed, incidents=0, controls=0))
    if source.plan:
        raise ValueError("Expected unlabelled routine population")
    profiles = Profiles()
    vectors = defaultdict(list)
    for event in source.observations():
        signal = profiles.observe(event)
        if signal:
            vectors[signal.family].append(signal.vector)
    return {p.account_id for p in source.profiles}, vectors


class Ranker:
    """Compare an observation only with routine observations from the same family."""

    def __init__(self):
        fit_ids, fit = clean(28101)
        cal_ids, calibration = clean(28102)
        if fit_ids & cal_ids:
            raise ValueError("Calibration overlaps model fitting")
        self.accounts = fit_ids | cal_ids
        self.models = {}
        for family in FAMILIES.values():
            model = IsolationForest(n_estimators=100, random_state=107).fit(fit[family])
            ranks = np.sort(-model.score_samples(calibration[family]))
            self.models[family] = (model, ranks)

    def priorities(self, signals):
        indices = defaultdict(list)
        adjusted = [0.] * len(signals)
        for i, signal in enumerate(signals):
            if signal:
                indices[signal.family].append(i)
        for family, positions in indices.items():
            model, reference = self.models[family]
            values = -model.score_samples([signals[i].vector for i in positions])
            # Strictly smaller scores only. Common tied values cannot promote each other.
            ranks = np.searchsorted(reference, values, side="left") / len(reference)
            for i, rank in zip(positions, ranks, strict=True):
                adjusted[i] = signals[i].strength + .1 * max(0., (float(rank) - .9) / .1)
        return adjusted


@dataclass(frozen=True)
class Entry:
    priority: float
    index: int
    family: str | None
    scenario: Scenario | None
    explanation: str


def select(queue, day, entry):
    if day not in queue or queue[day].priority < entry.priority:
        queue[day] = entry


def summarize(queue, budget=BUDGET, examples=False, *, slots=None):
    ranked = sorted(queue.values(), key=lambda e: (-e.priority, e.index))
    if slots is None:
        selected = ranked[:budget]
    else:
        if sum(slots.values()) != budget or set(slots) != set(FAMILIES.values()) or min(slots.values()) < 0:
            raise ValueError("Invalid family allocation")
        selected = []
        for family, count in slots.items():
            subset = [e for e in ranked if e.family == family and e.priority > 0]
            selected.extend(subset[:count])
        if len(selected) != budget:
            raise ValueError("Insufficient positive candidates for the allocation")
    counts = Counter()
    examples_by_kind = {}
    for entry in selected:
        case = entry.scenario
        if case and case.name in (entry.family, dict(PAIRS).get(entry.family)):
            label = case.name
        else:
            label = "other"
        counts[label] += 1
        if examples and label not in examples_by_kind:
            examples_by_kind[label] = dict(index=entry.index, priority=entry.priority,
                                           evidence=entry.explanation)
    summary = {label: counts[label] for pair in PAIRS for label in pair}
    hits = sum(counts[name] for name, _ in PAIRS)
    summary.update(other=counts["other"], hits=hits, uncredited=len(selected)-hits,
                   reviews=len(selected))
    if examples:
        summary["examples"] = examples_by_kind
    return summary


def replay(config, ranker, active, lifetimes=(), examples=False, *, slots=None):
    source = BrokerageEventSource(config, lifetime_sample=lifetimes)
    if {p.account_id for p in source.profiles} & (ranker.accounts | set(active.fitted_accounts)):
        raise ValueError("Evaluation overlaps training")
    profiles = Profiles()
    db = RiskStore(":memory:")
    stream = (r for r in source.records() if r.event is not None)
    queues = {name: {} for name in (POLICY, PRIMARY, ASSISTED)}
    digest = sha256()
    seen = {}
    index = 0
    try:
        while batch := list(islice(stream, 2048)):
            events = [r.event for r in batch]
            current = db.submit(events, active)
            signals = [profiles.observe(event) for event in events]
            adjusted = ranker.priorities(signals)
            for record, result, signal, boost in zip(batch, current, signals, adjusted, strict=True):
                event = record.event
                if result["duplicate"] or result["event_id"] != event.event_id:
                    raise ValueError("Expected one ordered decision per event")
                index += 1
                digest.update((event.model_dump_json(exclude_none=True) + "\n").encode())
                case = record.scenario
                if case:
                    seen[case.case_id] = case.name
                day = event.account_id, datetime.fromisoformat(event.timestamp).astimezone(IST).date()
                select(queues[POLICY], day, Entry(result["risk_score"], index,
                       FAMILIES.get(event.event_type), case, result["explanation"]))
                if signal:
                    for name, score in ((PRIMARY, signal.strength), (ASSISTED, boost)):
                        select(queues[name], day, Entry(score, index, signal.family, case, signal.explanation))
    finally:
        db.close()
    if (set(seen) != {case.case_id for case in source.plan.values()} or
            Counter(seen.values()) != Counter({name: 20 for pair in PAIRS for name in pair})):
        raise ValueError("Incomplete case coverage")
    scores = {name: summarize(queue, examples=examples) for name, queue in queues.items()}
    if slots is not None:
        for name in (POLICY, PRIMARY):
            scores[name + "_allocated"] = summarize(queues[name], examples=examples, slots=slots)
    if any(s["reviews"] != BUDGET for s in scores.values()):
        raise ValueError("Insufficient review candidates")
    return dict(events=index, sha256=digest.hexdigest(), scores=scores)


def verdict(runs):
    wins = sum(r["scores"][PRIMARY]["hits"] > r["scores"][POLICY]["hits"] for r in runs)
    totals = {}
    for name in (POLICY, PRIMARY, ASSISTED):
        totals[name] = {k: sum(r["scores"][name][k] for r in runs)
                        for k in runs[0]["scores"][name] if k != "examples"}
    old, new = totals[POLICY], totals[PRIMARY]
    passed = (len(runs) == 5 and wins >= 4 and new["hits"] > old["hits"] and
              all(new[a] >= old[a] and new[c] <= old[c] for a, c in PAIRS))
    return dict(wins=wins, passed=passed, totals=totals)


def run(suite, folder, examples=False):
    ranker, active = Ranker(), shared_model()
    def measure(seed, lifetimes=(), **changes):
        config = replace(PRESETS["broker"], seed=seed, **changes)
        return replay(config, ranker, active, lifetimes, examples)
    if suite == "development":
        return {28103: measure(28103)}
    if suite == "stress":
        times = tuple(max(1, round(t)) for t in sampled_lifetimes(folder) if t <= 60000)
        if not times:
            raise ValueError("Missing timing sample")
        return dict(missing_and_rounded=measure(28121, omit_devices=True, second_precision=True),
                    original=measure(28122), resampled=measure(28122, times), eligible=len(times))
    runs = {seed: measure(seed) for seed in RESERVED}
    return dict(runs=runs, **verdict(list(runs.values())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("development", "reserved", "stress"), default="development")
    parser.add_argument("--folder", type=Path, default=Path(".local-data/phase9"))
    parser.add_argument("--examples", action="store_true")
    args = parser.parse_args()
    print(json.dumps(run(args.suite, args.folder, args.examples), indent=2, allow_nan=False))
