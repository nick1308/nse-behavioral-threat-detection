"""Order-only ranking at the incumbent's review workload. See docs/TAKEOVER_PROTOCOL.md."""
from collections import Counter
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from itertools import islice
import json
from math import comb

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.profiles import Profiles
from threat_detection.detection.risk import POLICY, shared_model
from threat_detection.detection.takeover import TakeoverHistory
from threat_detection.evaluation.profile_study import BUDGET, Entry, FAMILIES, select
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS
from threat_detection.ingestion.simulation.market import IST
from threat_detection.ingestion.simulation.scenarios import PAIRS

TAKEOVER, REPLACEMENT = PAIRS[0]
PRIMARY = "opening"
PROFILE = "peak_only"
RESERVED = tuple(range(28311, 28321))
STRESS = (28331, 28332)


def top(queue, count):
    return dict(sorted(queue.items(), key=lambda item: (-item[1].priority, item[1].index))[:count])


def protected(selected):
    return {day: entry for day, entry in selected.items() if entry.family != TAKEOVER}


def allocate(incumbent, orders):
    locked = protected(incumbent)
    available = {day: e for day, e in orders.items()
                 if day not in locked and e.priority > 0 and e.family == TAKEOVER}
    selected = locked | top(available, len(incumbent) - len(locked))
    if len(selected) != len(incumbent) or protected(selected) != locked:
        raise ValueError("Cannot preserve review workload and protected decisions")
    return selected


def targets(selected, label):
    return {e.scenario.case_id for e in selected.values()
            if e.family == TAKEOVER and e.scenario and e.scenario.name == label}


def measure(selected, incumbent):
    old = targets(incumbent, TAKEOVER)
    hits = targets(selected, TAKEOVER)
    controls = targets(selected, REPLACEMENT)
    orders = len(selected) - len(protected(selected))
    return dict(hits=len(hits), replacements=len(controls), other=orders-len(hits)-len(controls),
                gained=len(hits-old), lost=len(old-hits))


def replay(seed, model, *, degraded=False):
    config = replace(PRESETS["broker"], seed=seed, omit_devices=degraded, second_precision=degraded)
    source = BrokerageEventSource(config)
    if model.fitted_accounts.intersection(p.account_id for p in source.profiles):
        raise ValueError("Population overlaps backend fitting")
    stream = (record for record in source.records() if record.event is not None)
    backend = RiskStore(":memory:")
    opening, profiles = TakeoverHistory(), Profiles()
    current, peaks, cumulative = {}, {}, {}
    observed, seen_orders = {}, set()
    index = 0
    digest = sha256()
    try:
        while batch := list(islice(stream, 2048)):
            decisions = backend.submit([r.event for r in batch], model)
            for record, decision in zip(batch, decisions, strict=True):
                event = record.event
                if (decision["duplicate"] or decision["event_id"] != event.event_id or
                        decision["account_id"] != event.account_id):
                    raise ValueError("Expected one ordered decision per observation")
                index += 1
                digest.update((event.model_dump_json(exclude_none=True) + "\n").encode())
                evidence = opening.observe(event)
                previous = profiles.observe(event)
                day = event.account_id, datetime.fromisoformat(event.timestamp).astimezone(IST).date()
                case = record.scenario
                if case:
                    observed[case.case_id] = case.name
                family = FAMILIES.get(event.event_type)
                select(current, day, Entry(decision["risk_score"], index, family, case,
                                           decision["explanation"]))
                if event.event_type != "ORDER":
                    if evidence:
                        raise ValueError("Non-order intervention")
                    continue
                if previous:
                    select(peaks, day, Entry(previous.strength, index, TAKEOVER, case,
                                             previous.explanation))
                if evidence:
                    select(cumulative, day, Entry(evidence.priority, index, TAKEOVER, case,
                                                  evidence.explanation))
                    if case:
                        seen_orders.add(case.case_id)
    finally:
        backend.close()
    if (set(observed) != {case.case_id for case in source.plan.values()} or
            Counter(observed.values()) != Counter({label: 20 for pair in PAIRS for label in pair})):
        raise ValueError("Incomplete case set")
    incumbent = top(current, BUDGET)
    if len(incumbent) != BUDGET:
        raise ValueError("Insufficient account-days")
    fixed = protected(incumbent)
    scores = {POLICY: measure(incumbent, incumbent)}
    examples = {}
    for name, queue in ((PROFILE, peaks), (PRIMARY, cumulative)):
        selected = allocate(incumbent, queue)
        scores[name] = measure(selected, incumbent)
        if name == PRIMARY:
            for entry in selected.values():
                if entry.family != TAKEOVER or not entry.scenario:
                    continue
                label = entry.scenario.name
                if label in (TAKEOVER, REPLACEMENT):
                    examples.setdefault(label, dict(index=entry.index, evidence=entry.explanation))
    return dict(events=index, sha256=digest.hexdigest(), scores=scores,
                protected={family: sum(e.family == family for e in fixed.values())
                           for family in FAMILIES.values() if family != TAKEOVER},
                protected_total=len(fixed), order_slots=BUDGET-len(fixed),
                with_history={name: sum(observed[k] == name for k in seen_orders)
                              for name in (TAKEOVER, REPLACEMENT)}, examples=examples)


def aggregate(runs):
    totals = {name: {key: sum(r["scores"][name][key] for r in runs.values())
                     for key in ("hits", "replacements", "other", "gained", "lost")}
              for name in (POLICY, PROFILE, PRIMARY)}
    differences = [r["scores"][PRIMARY]["hits"] - r["scores"][POLICY]["hits"] for r in runs.values()]
    wins, losses = sum(d > 0 for d in differences), sum(d < 0 for d in differences)
    n = wins + losses
    tail = sum(comb(n, j) for j in range(min(wins, losses)+1))
    return dict(totals=totals, wins=wins, losses=losses, ties=len(runs)-n,
                sign_test_p=min(1., 2 * tail / 2**n),
                events=sum(r["events"] for r in runs.values()),
                protected=sum(r["protected_total"] for r in runs.values()),
                order_slots=sum(r["order_slots"] for r in runs.values()))


def passed(primary, stress):
    new, old = primary["totals"][PRIMARY], primary["totals"][POLICY]
    return (primary["wins"] >= 7 and new["hits"] > old["hits"]
            and new["replacements"] <= old["replacements"] and new["other"] <= old["other"]
            and stress["totals"][PRIMARY]["hits"] >= stress["totals"][POLICY]["hits"])


def run():
    model = shared_model()
    runs = {seed: replay(seed, model) for seed in RESERVED}
    impaired = {seed: replay(seed, model, degraded=True) for seed in STRESS}
    primary, stress = aggregate(runs), aggregate(impaired)
    return dict(passed=passed(primary, stress), primary=primary, stress=stress,
                runs=runs, impaired=impaired)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, allow_nan=False))
