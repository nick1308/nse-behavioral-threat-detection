"""Predeclared order evidence experiment. No scenario labels or model-driven replies."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from random import Random

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.order_check import OrderReply
from threat_detection.detection.risk import shared_model
from threat_detection.ingestion.schema import NormalizedEvent

SEEDS = range(28501, 28561)
CUTOFFS = (0, 120, 600)
# Seconds from order to observation and receipt, supplied by a separate test clock.
SCHEDULES = {
    "absent": (),
    "recognizes": (("confirmed", 30, 40),),
    "denies": (("disputed", 30, 40),),
    "uncertain": (("inconclusive", 30, 40),),
    "delivery_lag": (("disputed", 30, 420),),
    "disagreement": (("confirmed", 30, 40), ("disputed", 180, 200)),
}
EXPECTED = {
    "absent": ("unavailable", "unavailable", "unavailable"),
    "recognizes": ("unavailable", "confirmed", "confirmed"),
    "denies": ("unavailable", "disputed", "disputed"),
    "uncertain": ("unavailable", "inconclusive", "inconclusive"),
    "delivery_lag": ("unavailable", "unavailable", "disputed"),
    "disagreement": ("unavailable", "confirmed", "conflicting"),
}


def history(seed):
    rng = Random(seed)
    start = datetime(2026, 3, 2, 5, tzinfo=timezone.utc)
    symbol = rng.choice(("ITC", "TCS", "INFY"))
    units = rng.randint(1, 50)
    price = rng.randint(100, 3000)
    events = []

    def emit(kind, seconds, **fields):
        stamp = start + timedelta(days=day, seconds=seconds)
        events.append(NormalizedEvent(event_id=f"e{len(events)}", account_id=f"example-{seed}",
                      timestamp=stamp.isoformat(), session_id=f"s{day}", device_id=device,
                      event_type=kind, **fields))

    for day in (0, 1, 2, 3, 4, 7):
        device = "known" if day != 7 else rng.choice(("new", "known", None))
        emit("LOGIN", 0, success=True, auth_method=rng.choice(("mfa", "password")))
        size = units if day != 7 else units * rng.choice((1, 2, 4, 6))
        terms = dict(order_type="buy", symbol=symbol, price=price, quantity=size, order_value=price*size)
        emit("ORDER", 30, **terms)
        if day != 7:
            emit("LOGOUT", 90)
    anchor = events[-1]
    emit("ORDER", 35, **terms)
    sibling = events[-1]
    emit("API_REQUEST", 42, client_id="app", method="GET", endpoint="/positions", status_code=200)
    emit("CANCEL_ORDER", 46, original_order_id=sibling.event_id, time_since_order_ms=11000)
    emit("LOGOUT", 60)
    return events, anchor, sibling


def responses(anchor, schedule):
    at = datetime.fromisoformat(anchor.timestamp)
    for i, (answer, observed, delivered) in enumerate(schedule):
        yield OrderReply(order=anchor, reference=f"response-{i}", outcome=answer,
                         channel="registered_callback", observed_at=at+timedelta(seconds=observed)), (
                             at+timedelta(seconds=delivered))


def snapshot(store):
    return {table: [tuple(row) for row in store.db.execute(f"SELECT * FROM {table} ORDER BY rowid")]
            for table in ("risk_accounts", "risk_peers", "risk_events", "risk_cases", "risk_actions")}


def trial(events, anchor, sibling, model, schedule):
    store = RiskStore(":memory:")
    try:
        first = store.submit(events, model)
        before = snapshot(store)
        for reply, received in responses(anchor, schedule):
            if store.record_reply(reply, clock=received)["duplicate"]:
                raise ValueError("Unexpected duplicate")
            if not store.record_reply(reply, clock=received)["duplicate"]:
                raise ValueError("Retry not idempotent")
        if snapshot(store) != before:
            raise ValueError("Response changed scoring or cases")
        if store.submit(events, model) != [dict(row, duplicate=True) for row in first]:
            raise ValueError("Original decisions changed")
        at = datetime.fromisoformat(anchor.timestamp)
        projected = [store.order_check(anchor.account_id, anchor.event_id, as_of=at+timedelta(seconds=t))
                     for t in CUTOFFS]
        if store.order_check(sibling.account_id, sibling.event_id)["status"] != "unavailable":
            raise ValueError("Response applied to another order")
        disputes = store.event_page(10, 0, disputed=True)["events"]
        return first, projected, [e["event_id"] for e in disputes]
    finally:
        store.close()


def run(seeds=SEEDS):
    model = shared_model()
    digest = sha256()
    counts = {t: Counter() for t in CUTOFFS}
    checked = flags = below = 0
    for seed in seeds:
        events, anchor, sibling = history(seed)
        if anchor.account_id in model.fitted_accounts:
            raise ValueError("Training overlap")
        for event in events:
            digest.update((event.model_dump_json(exclude_none=True)+"\n").encode())
        baseline = None
        for name, schedule in SCHEDULES.items():
            first, projected, disputes = trial(events, anchor, sibling, model, schedule)
            if name == "absent":
                baseline = first
            if first != baseline:
                raise ValueError("Model decisions differ across schedules")
            expected = EXPECTED[name]
            for t, record, status in zip(CUTOFFS, projected, expected, strict=True):
                wanted = status in ("disputed", "conflicting")
                if record["status"] != status or record["needs_review"] != wanted:
                    raise ValueError("Incorrect state at decision time")
                if len(record["responses"]) != sum(received <= t for _, _, received in schedule):
                    raise ValueError("Incorrect evidence availability")
                counts[t][status] += 1
            target = [anchor.event_id] if expected[-1] in ("disputed", "conflicting") else []
            if disputes != target:
                raise ValueError("Missing or extra order flag")
            flags += len(disputes)
            below += sum(r["event_id"] in disputes and not r["review"] for r in first)
            checked += 1
    return dict(histories=len(seeds), stream_sha256=digest.hexdigest(), schedules_per_history=len(SCHEDULES),
                trials=checked, projections=checked*len(CUTOFFS), states_by_second=counts,
                expected_flags=3*len(seeds), actual_flags=flags, flagged_below_model_cutoff=below,
                unchanged_trials=checked, sibling_checks=checked)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
