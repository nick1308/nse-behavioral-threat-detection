"""Compare one offline candidate with frozen review-5.1 using identical evidence."""
from collections import Counter
import csv
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from io import TextIOWrapper
from pathlib import Path
from statistics import stdev
from zipfile import ZipFile

from threat_detection.detection.risk import assess, shared_model
from threat_detection.evaluation import phase9
from threat_detection.evaluation.march_cases import fixtures
from threat_detection.features.behaviour import BehaviourHistory


def market(folder, march):
    if march:
        lines = phase9.MANIFEST.with_name("march9.sha256").read_text().splitlines()
        files = []
        for line in lines:
            digest, name = line.split()
            path = folder/name
            if sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f"Changed input {name}")
            files.append(path)
    else:
        files = phase9.archives(folder)[:20]
    days = []
    for path in files:
        day = datetime.strptime(path.name.split("_")[-3], "%Y%m%d").date()
        with ZipFile(path) as archive, archive.open(path.stem) as stream:
            prices = phase9.read_day(csv.DictReader(TextIOWrapper(stream, encoding="utf-8-sig")),
                                     day, price_field="OpnPric")
        days.append((day, prices))
    dates = [day for day, _ in days]
    if len(days) != (19 if march else 20) or dates != sorted(set(dates)):
        raise ValueError("Missing or repeated input dates")
    return days


def february(folder):
    days = market(folder, False)
    previous = phase9.archives(folder)[14]
    with ZipFile(previous) as archive, archive.open(previous.stem) as stream:
        close = phase9.read_day(csv.DictReader(TextIOWrapper(stream, encoding="utf-8-sig")), days[14][0])
    for index, symbol in enumerate(phase9.SYMBOLS):
        prior = list(phase9.history([prices for _, prices in days], symbol))
        for kind, sizes in phase9.SIZES.items():
            for position, n in enumerate(sizes):
                arms = [list(phase9.probe(kind, n, symbol, close[symbol], benign))
                        for benign in (False, True)]
                yield 4*index+position, kind, n, prior, arms


def extra_signal(state, event, item):
    """Only past and current observations. No arm, target size or truth."""
    if item is None:
        return ""
    if item.kind == "API_REQUEST" and event.client_id and not item.limited:
        client = state.clients[event.client_id]
        if (len(client.peaks) >= 7 and item.fast >= 5 and item.fast > 2*max(client.peaks)
                and all(code is not None and 200 <= code < 300 for _, _, code in client.recent)):
            return "Successful burst exceeds twice the largest prior daily minute peak"
    if item.kind == "CANCEL_ORDER" and item.precise and item.same_device:
        window = state.cancels[event.session_id]
        delays = [delay for _, delay in window]
        if (max(delays) < 1000 and stdev(delays) <= 50
                and (window[-1][0]-window[0][0]).total_seconds() <= 10):
            return "Repeated subsecond cancellations with little timing variation"
    return ""


def compare(prior, observations, model, grants=()):
    history = BehaviourHistory()
    evidence, signals = [], []
    events = prior + observations
    for event in events:
        item = history.observe(event)
        evidence.append(item)
        signals.append(extra_signal(history.accounts[event.account_id], event, item))
    base = model.score_evidence(evidence)["with_forest"]
    counts = Counter()
    for i, (event, item, decision, signal) in enumerate(zip(events, evidence, base, signals, strict=True)):
        candidate = decision
        if signal and decision.score < 50:
            candidate = replace(decision, score=50, pattern=item.pattern, explanation=signal)
        for name, raw in (("baseline", decision), ("candidate", candidate)):
            result = assess(event, item, raw)
            if i < len(prior):
                counts[name+"_prior"] += int(result.review)
            else:
                counts[name] += int(result.review)
                scoped = assess(event, item, raw, grants) if grants else result
                counts[name+"_scoped"] += int(scoped.review)
    return counts


def evaluate(samples, model, march):
    eligible = Counter()
    for index, category, size, prior, arms in samples:
        supported = category == "account_takeover" or (
            category == "automated_trading" and (not march or index % 3 != 0))
        available = supported and eligible[category] % 3 < 2
        eligible[category] += int(supported)
        grants = (phase9.permission(category, arms[1][0]),) if supported else ()
        for arm, observations in zip(("incident", "lookalike"), arms, strict=True):
            counts = compare(prior, observations, model, grants)
            row = dict(index=index, category=category, size=size, arm=arm,
                       eligible=int(supported), available=int(available))
            for name in ("baseline", "candidate"):
                row[name] = counts[name]
                row[name+"_prior"] = counts[name+"_prior"]
                row[name+"_partial"] = counts[name+"_scoped"] if available and arm == "lookalike" else counts[name]
                row[name+"_all_grants"] = counts[name+"_scoped"]
            yield row


def summary(rows):
    for category in phase9.SIZES:
        for arm in ("incident", "lookalike"):
            group = [r for r in rows if r["category"] == category and r["arm"] == arm]
            print(category, arm, len(group), "base/candidate, partial, all, prior alerts")
            for name in ("baseline", "candidate"):
                print(name, *(sum(r[name+s] > 0 for r in group) for s in ("", "_partial", "_all_grants")),
                      sum(r[name+"_prior"] for r in group))
            print("added/lost", sum(not r["baseline"] and r["candidate"] > 0 for r in group),
                  sum(r["baseline"] > 0 and not r["candidate"] for r in group))


if __name__ == "__main__":
    root = Path(".local-data")
    model = shared_model()
    for name, inputs in (("feb", february(root/"phase9")), ("march", fixtures(market(root/"p9fresh", True)))):
        rows = list(evaluate(inputs, model, name == "march"))
        print(name)
        summary(rows)
        with (root/f"{name}-comparison.csv").open("w", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
