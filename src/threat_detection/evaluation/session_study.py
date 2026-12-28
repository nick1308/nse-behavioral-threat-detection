"""Phase 9 paired trial, using the real transaction and checkpoint path."""
from contextlib import closing
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from itertools import islice
import json
from pathlib import Path
from statistics import median

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.risk import POLICY, shared_model
from threat_detection.evaluation.may_sessions import GROUPS, load_days, pairs
from threat_detection.evaluation.review_metrics import ReviewRow, summarize
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

FIXTURES = "818804704807bf2b85c83b7ada0194ca62137bab9626ab47ebd0cf6b77797e75"
METHODS = ("active", "volume", "sequence")
SEEDS = range(9601, 9606)


def fingerprint(samples):
    digest = sha256()
    for seed, group, depth, prior, arms in samples:
        # May predates the optional broker observation. Retain every populated field.
        streams = [[e.model_dump(exclude={"broker"} if e.broker is None else set())
                    for e in stream] for stream in [prior, *arms]]
        line = [seed, group, depth, streams]
        digest.update(json.dumps(line, sort_keys=True, separators=(",", ":")).encode()+b"\n")
    return digest.hexdigest()


def flagged(row, method):
    return row["review"] or bool(row.get("session_evidence", {}).get(method+"_signal"))


def trial(results, warm):
    first = datetime.fromisoformat(results[warm]["timestamp"])
    out = {}
    for method in METHODS:
        times = [(datetime.fromisoformat(r["timestamp"])-first).total_seconds()
                 for r in results[warm:] if flagged(r, method)]
        out[method] = dict(delay=times[0] if times else None, alerts=len(times),
                           prior=sum(flagged(r, method) for r in results[:warm]))
    return out


def study(samples, model):
    for seed, group, depth, prior, arms in samples:
        results = []
        for arm in arms:
            stream = prior+arm
            if any(e.account_id in model.fitted_accounts for e in stream):
                raise ValueError("Account overlap")
            with closing(RiskStore(":memory:")) as store:
                scored = store.submit(stream, model)
                if len(scored) != len(stream) or any(r["duplicate"] for r in scored):
                    raise ValueError("Lost or repeated event")
                results.append(trial(scored, len(prior)))
        if arms[0] == arms[1] and results[0] != results[1]:
            raise ValueError("Identical observations differ")
        yield dict(seed=seed, group=group, depth=depth, identical=arms[0] == arms[1],
                   incident=results[0], control=results[1])


def aggregate(rows):
    report = {"pairs": len(rows), "identical": sum(r["identical"] for r in rows)}
    for method in METHODS:
        stats = dict(prior_alerts=sum(r["incident"][method]["prior"] for r in rows))
        for arm in ("incident", "control"):
            times = [(r[arm]["active"]["delay"], r[arm][method]["delay"]) for r in rows]
            common = [(a, b) for a, b in times if a is not None and b is not None]
            delays = [b for _, b in times if b is not None]
            saves = [a-b for a, b in common if b < a]
            stats[arm] = dict(flagged=len(delays), alerts=sum(r[arm][method]["alerts"] for r in rows),
                              gained=sum(a is None and b is not None for a, b in times),
                              lost=sum(a is not None and b is None for a, b in times),
                              earlier=len(saves), later=sum(a < b for a, b in common),
                              median_saved_seconds=median(saves) if saves else None,
                              median_delay_seconds=median(delays) if delays else None)
        report[method] = stats
    return report


def population(seed, model):
    source = BrokerageEventSource(replace(PRESETS["evaluation"], seed=seed))
    records = (r for r in source.records() if r.event is not None)
    rows = {name: [] for name in METHODS}
    with closing(RiskStore(":memory:")) as store:
        while batch := list(islice(records, 1024)):
            events = [r.event for r in batch]
            if any(e.account_id in model.fitted_accounts for e in events):
                raise ValueError("Account overlap")
            for record, result in zip(batch, store.submit(events, model), strict=True):
                at = datetime.fromisoformat(result["timestamp"])
                for method in METHODS:
                    added = not result["review"] and flagged(result, method)
                    rows[method].append(ReviewRow(result["account_id"], at, record.scenario,
                                                 50 if added else result["risk_score"],
                                                 "account_takeover" if added else result["pattern"],
                                                 result["explanation"] if not added else "Session evidence"))
        output = {name: summarize(values) for name, values in rows.items()}
        if store.summary()["cases"] != output["active"]["reviews"]:
            raise ValueError("Store and evaluation disagree")
        return output


def run(folder):
    samples = list(pairs(load_days(folder)))
    if fingerprint(samples) != FIXTURES:
        raise ValueError("Unexpected challenge stream")
    model = shared_model()
    rows = list(study(samples, model))
    return dict(policy=POLICY, fixtures=FIXTURES, overall=aggregate(rows),
                groups={k: aggregate([r for r in rows if r["group"] == k]) for k in GROUPS},
                depths={d: aggregate([r for r in rows if r["depth"] == d]) for d in (2, 6, 12)},
                populations={s: population(s, model) for s in SEEDS}, trials=rows)


if __name__ == "__main__":
    print(json.dumps(run(Path(".local-data/session9")), allow_nan=False, separators=(",", ":")))
