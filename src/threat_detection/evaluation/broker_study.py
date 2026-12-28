"""Replay a fixed detector on the Phase 3 broker populations. No parameter fitting."""
from collections import Counter, defaultdict
from dataclasses import replace
from hashlib import sha256
import json
from statistics import median

from threat_detection.detection.risk import MODEL, POLICY, shared_model
from threat_detection.evaluation.phase5 import replay
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS, audit
from threat_detection.ingestion.simulation.scenarios import PAIRS

SEEDS = (27001, 27002, 27003)


def describe(source):
    digest = sha256()
    properties = defaultdict(set)
    assignment = {}
    delays = defaultdict(list)
    channels = {p.account_id: p.channel for p in source.profiles}
    for record in source.records():
        event = record.event
        if event is None:
            continue
        digest.update((event.model_dump_json(exclude_none=True)+"\n").encode())
        case = record.scenario
        if not case:
            continue
        assignment[case.case_id] = case.name
        seen = properties[case.case_id]
        seen.add("profile_"+channels[event.account_id])
        if event.event_type == "LOGIN":
            seen.add(event.auth_method)
            if event.broker.device_notice_sent:
                seen.add("notice")
        if event.event_type == "API_REQUEST":
            seen.add("http_"+str(event.status_code))
            if event.broker.retry_of:
                seen.add("retry")
        if event.event_type == "CANCEL_ORDER":
            delays[case.name].append(event.time_since_order_ms)
            seen.add("declared" if event.broker.strategy_ref else "missing_declaration")
    counts = defaultdict(Counter)
    for key, name in assignment.items():
        counts[name].update(properties[key])
    if set(assignment) != {case.case_id for case in source.plan.values()}:
        raise ValueError("Missing scenario coverage")
    return dict(event_sha256=digest.hexdigest(), cases_with_observation=counts,
                median_cancel_ms={name: median(times) for name, times in delays.items()})


def run():
    model = shared_model()
    runs = {}
    for seed in SEEDS:
        config = replace(PRESETS["broker"], seed=seed)
        source = BrokerageEventSource(config)
        checks = audit(source)
        observations = describe(source)
        scores = replay(config, model)["candidate"]
        if checks["events"] != scores["events"] or any(
                scores["by_type"][name]["total"] != 20 for pair in PAIRS for name in pair):
            raise ValueError("Unexpected event or target counts")
        runs[seed] = dict(audit=checks, observations=observations, scores=scores)
    return dict(policy=POLICY, model=MODEL, runs=runs)


if __name__ == "__main__":
    print(json.dumps(run(), allow_nan=False, sort_keys=True, indent=2))
