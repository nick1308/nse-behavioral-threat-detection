"""Named reproducible datasets, audit and optional export. No scoring or DB writes."""

from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import date
from hashlib import sha256
import json
from pathlib import Path
from typing import TextIO

from .market import CLOSE, OPEN
from .broker import simulated_check
from .population import SimulationConfig
from .source import BrokerageEventSource, opening_cash

# Distinct seeds partition account IDs and market paths. Same calendar throughout.
PRESETS = {
    "broker": SimulationConfig(accounts=500, seed=27001, incidents=60, controls=60,
                               broker_context=True, volatile_days=frozenset({date(2026, 1, 20)})),
    "train": SimulationConfig(accounts=500, seed=107),
    "calibration": SimulationConfig(accounts=250, seed=208),
    "development": SimulationConfig(accounts=50, seed=43, incidents=6, controls=6),
    "demo": SimulationConfig(accounts=500, seed=42, incidents=10, controls=10),
    "evaluation": SimulationConfig(accounts=500, seed=309, incidents=10, controls=10),
    "stress": SimulationConfig(accounts=500, seed=410, newcomers=25, returning=25,
                               incidents=10, controls=10, omit_devices=True,
                               second_precision=True, volatile_days=frozenset({date(2026, 1, 20)})),
}


def audit(source: BrokerageEventSource, events: TextIO | None = None,
          truth: TextIO | None = None, ledger: TextIO | None = None,
          checks: TextIO | None = None) -> dict:
    """Stream through the records and independently reconcile fill deltas and days."""
    cash = {p.account_id: opening_cash(p) for p in source.profiles}
    positions = Counter()
    traded = defaultdict(set)
    observations, outcomes, cases = Counter(), Counter(), {}
    orders = {}
    event_ids = set()
    failed_requests = {}
    cancelled = {}
    checked = set()
    replies = []
    retry_count = 0
    current_day = None
    previous = None
    for record in source.records():
        a = record.account_id
        at = record.at
        if (previous and at < previous) or not OPEN <= at.time() < CLOSE:
            raise ValueError("Invalid time or record order")
        previous = at
        if at.date() != current_day:
            if at.date() not in source.days:
                raise ValueError("Activity outside the trading calendar")
            if orders:
                raise ValueError("Unclosed orders at end of session")
            current_day = at.date()
            event_ids.clear()
            failed_requests.clear()
            checked.clear()
        event = record.event
        if event is not None:
            if event.account_id != a or event.session_id != record.session_id:
                raise ValueError("Mismatched event identity")
            if event.event_id in event_ids:
                raise ValueError("Duplicate event ID within a trading day")
            event_ids.add(event.event_id)
            observations[event.event_type] += 1
            if source.config.broker_context:
                if not event.broker:
                    raise ValueError("Missing broker observation")
                if event.event_type == "API_REQUEST":
                    key = (a, event.session_id, event.client_id, event.method, event.endpoint)
                    if event.broker.retry_of:
                        if failed_requests.get(event.broker.retry_of) != key:
                            raise ValueError("Invalid retry link")
                        retry_count += 1
                    if event.status_code in (429, 503):
                        failed_requests[event.event_id] = key
                if event.event_type == "CANCEL_ORDER":
                    original = cancelled.pop(event.original_order_id, None)
                    if (not original or original.broker != event.broker or original.client_id != event.client_id
                            or original.account_id != a or original.session_id != event.session_id):
                        raise ValueError("Cancellation context differs from order")
                scope = (a, event.session_id, event.event_type, event.broker.strategy_ref)
                if scope not in checked and event.success is not False:
                    checked.add(scope)
                    check = simulated_check(record)
                    if check:
                        if not check.applies_to(event, check.available_at):
                            raise ValueError("Invalid check reference")
                        replies.append(check)
            if event.event_type == "ORDER":
                orders[event.event_id] = (event, event.quantity, 0)
            if events:
                events.write(event.model_dump_json(exclude_none=True) + "\n")
            if record.scenario:
                case = record.scenario
                if source.plan.get((a, current_day)) != case:
                    raise ValueError("Unexpected case assignment")
                cases[case.case_id] = case.name
                if truth:
                    truth.write(json.dumps({"event_id": event.event_id, **asdict(case)}) + "\n")
            continue

        update = record.update
        if update.order_id not in orders:
            raise ValueError("Update for missing or closed order")
        order, quantity, filled = orders[update.order_id]
        if order.account_id != a or order.session_id != record.session_id:
            raise ValueError("Order linked to wrong account or session")
        if update.status == "modified" and filled == 0:
            quantity = update.quantity
        filled += update.last_fill
        if (update.price_paise != round(order.price * 100)
                or update.quantity != quantity or quantity <= 0
                or update.filled != filled or update.last_fill < 0 or filled > quantity
                or (update.status == "completed") != (filled == quantity)
                or (update.status in ("partial", "completed")) != bool(update.last_fill)):
            raise ValueError("Invalid fill or price")
        orders[update.order_id] = (order, quantity, filled)
        outcomes[update.status] += 1
        if update.last_fill:
            traded[a].add(current_day)
            units = update.last_fill if order.order_type == "buy" else -update.last_fill
            cash[a] -= units * update.price_paise
            positions[a, order.symbol] += units
        if (cash[a] != update.cash_paise or positions[a, order.symbol] != update.holding
                or min(update.holding, update.cash_paise) < 0):
            raise ValueError("Ledger reconciliation failed")
        if ledger:
            ledger.write(json.dumps({"at": at.isoformat(), "account_id": a, **asdict(update)}) + "\n")
        if update.status in ("completed", "cancelled", "rejected"):
            if source.config.broker_context and update.status == "cancelled":
                cancelled[update.order_id] = order
            del orders[update.order_id]

    if orders or cancelled or set(cases) != {c.case_id for c in source.plan.values()}:
        raise ValueError("Incomplete orders or case coverage")
    frequencies = defaultdict(Counter)
    for p in source.profiles:
        if traded[p.account_id] != p.active_days:
            raise ValueError("Execution schedule differs from planned trading days")
        if p.cohort == "reference":
            counts = Counter(day.strftime("%Y-%m") for day in traded[p.account_id])
            for month, count in counts.items():
                frequencies[month][count] += 1
    if checks is not None:
        for check in sorted(replies, key=lambda item: item.available_at):
            checks.write(check.model_dump_json() + "\n")
    return {
        **({"checks": len(replies), "retry_links": retry_count} if source.config.broker_context else {}),
        "accounts": len(source.profiles),
        "trading_days": len(source.days),
        "events": observations.total(),
        "event_types": dict(observations),
        "order_updates": dict(outcomes),
        "cases": dict(Counter(cases.values())),
        "monthly_active_days": {
            month: dict(sorted(counts.items())) for month, counts in sorted(frequencies.items())
        },
    }


def export(source: BrokerageEventSource, destination: Path) -> dict:
    """Publish a manifest last. Absence of the manifest indicates an incomplete run."""
    destination.mkdir(parents=True, exist_ok=False)
    with (
        (destination / "events.jsonl").open("w", encoding="utf-8") as events,
        (destination / "truth.jsonl").open("w", encoding="utf-8") as truth,
        (destination / "ledger.jsonl").open("w", encoding="utf-8") as ledger,
    ):
        if source.config.broker_context:
            with (destination / "checks.jsonl").open("w", encoding="utf-8") as checks:
                report = audit(source, events, truth, ledger, checks)
        else:
            report = audit(source, events, truth, ledger)
    config = asdict(source.config)
    config["volatile_days"] = sorted(config["volatile_days"])
    manifest = {"format_version": 2 if source.config.broker_context else 1,
                "config": config, "summary": report}
    if source.lifetime_sample:
        manifest["lifetime_sample_sha256"] = sha256(json.dumps(source.lifetime_sample).encode()).hexdigest()
    (destination / "manifest.json").write_text(
        json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8"
    )
    return report
