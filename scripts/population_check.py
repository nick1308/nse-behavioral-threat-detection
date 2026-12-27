"""Secondary workload check for the frozen March challenger on new populations."""
from dataclasses import replace
from datetime import datetime
from itertools import islice

from threat_detection.detection.risk import assess, shared_model
from threat_detection.evaluation.followup import extra_signal
from threat_detection.evaluation.review_metrics import ReviewRow, summarize
from threat_detection.features.behaviour import BehaviourHistory
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS


def replay(source, model):
    history = BehaviourHistory()
    rows = {"baseline": [], "candidate": []}
    records = (r for r in source.records() if r.event is not None)
    while batch := list(islice(records, 1024)):
        evidence, signals = [], []
        for record in batch:
            event = record.event
            if event.account_id in model.fitted_accounts:
                raise ValueError("Population overlaps model training")
            item = history.observe(event)
            evidence.append(item)
            signals.append(extra_signal(history.accounts[event.account_id], event, item))
        decisions = model.score_evidence(evidence)["with_forest"]
        for record, item, raw, signal in zip(batch, evidence, decisions, signals, strict=True):
            event = record.event
            candidate = raw
            if signal and raw.score < 50:
                candidate = replace(raw, score=50, pattern=item.pattern, explanation=signal)
            for name, decision in (("baseline", raw), ("candidate", candidate)):
                result = assess(event, item, decision)
                rows[name].append(ReviewRow(event.account_id, datetime.fromisoformat(event.timestamp),
                                            record.scenario, result.risk_score, result.pattern,
                                            result.explanation))
    return {name: summarize(entries) for name, entries in rows.items()}


if __name__ == "__main__":
    model = shared_model()
    fields = ("events", "hits", "incidents", "controls_flagged", "reviews", "false_reviews", "active_days")
    print("seed", "policy", *fields)
    for seed in (1901, 1902, 1903):
        config = replace(PRESETS["evaluation"], seed=seed)
        for name, result in replay(BrokerageEventSource(config), model).items():
            print(seed, name, *(result[key] for key in fields), flush=True)
