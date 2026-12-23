from collections import Counter, defaultdict
from datetime import date, datetime, time
from decimal import Decimal
from itertools import pairwise

import pytest

from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.market import IST, market_days
from threat_detection.ingestion.simulation.orders import Order, Portfolio
from threat_detection.ingestion.simulation.population import SimulationConfig
from threat_detection.ingestion.simulation.source import BrokerageEventSource, Session, opening_cash


def test_fully_invested_order_uses_existing_position():
    source = BrokerageEventSource(SimulationConfig(accounts=1))
    market = next(market_days(source.days, 42, frozenset()))
    profile = source.profiles[0]
    book = Portfolio(0)
    book.holdings[profile.symbols[0]] = 3
    session = Session(profile, market, book, source.config)
    session.unusual_order()
    assert session.records[0].event.order_type == "sell"
    assert session.records[-1].update.status == "completed"
    assert book.cash_paise > 0
    assert book.holdings[profile.symbols[0]] >= 0


def test_invalid_order_updates_leave_balances_unchanged():
    order = Order("1", "TCS", "buy", 5, 100, datetime(2025, 11, 3, 10, tzinfo=IST))
    book = Portfolio(300)
    with pytest.raises(ValueError):
        order.transition(book, "fill", 1)
    order.transition(book, "accept")
    with pytest.raises(ValueError):
        order.transition(book, "fill", 4)
    order.transition(book, "fill", 2)
    with pytest.raises(ValueError):
        order.transition(book, "modify", 1)
    order.transition(book, "cancel")
    with pytest.raises(ValueError):
        order.transition(book, "fill", 1)
    assert (book.cash_paise, book.holdings["TCS"], order.filled) == (100, 2, 2)


def test_replayable_chronological_and_schema_compatible():
    config = SimulationConfig(accounts=8, end=date(2025, 11, 30))
    source = BrokerageEventSource(config)
    events = list(source.events())
    assert events == list(source.events())
    assert all(a["timestamp"] <= b["timestamp"] for a, b in pairwise(events))
    assert len({e["event_id"] for e in events}) == len(events)
    for event in events:
        assert event.pop("is_attack") is False
        assert event.pop("attack_type") is None
        NormalizedEvent.model_validate(event)
    assert events == [e.model_dump(exclude_none=True) for e in source.observations()]


def test_sessions_and_financial_reconciliation():
    source = BrokerageEventSource(SimulationConfig(
        accounts=30, newcomers=3, returning=2, volatile_days=frozenset({date(2025, 11, 3)}),
    ))
    cash = {p.account_id: opening_cash(p) for p in source.profiles}
    holdings = Counter()
    trades = defaultdict(set)
    submitted, latest, prices = {}, {}, {}
    opened, closed, statuses = set(), set(), set()
    cancellations = set()
    for r in source.records():
        assert r.session_id not in closed
        assert r.at.tzinfo == IST and time(9, 15) <= r.at.time() < time(15, 30)
        a = r.account_id
        e = r.event
        if e and e.event_type == "LOGIN":
            assert r.session_id not in opened
            if e.success:
                opened.add(r.session_id)
            continue
        assert r.session_id in opened
        if e:
            if e.event_type == "LOGOUT":
                closed.add(r.session_id)
            elif e.event_type == "ORDER":
                submitted[e.event_id] = e
                key = (r.at.replace(second=0, microsecond=0), e.symbol)
                assert prices.setdefault(key, e.price) == e.price
                assert Decimal(str(e.price)) * e.quantity == Decimal(str(e.order_value))
            elif e.event_type == "CANCEL_ORDER":
                order = submitted[e.original_order_id]
                assert order.account_id == a and order.session_id == r.session_id
                delay = r.at - datetime.fromisoformat(order.timestamp)
                assert round(delay.total_seconds() * 1000) == e.time_since_order_ms
                assert latest[e.original_order_id].status == "cancelled"
                cancellations.add(e.original_order_id)
            continue
        u = r.update
        statuses.add(u.status)
        order = submitted[u.order_id]
        assert order.account_id == a and order.session_id == r.session_id
        assert u.price_paise == Decimal(str(order.price)) * 100
        if u.order_id in latest:
            assert latest[u.order_id].status not in {"cancelled", "completed", "rejected"}
            assert latest[u.order_id].filled + u.last_fill == u.filled
        latest[u.order_id] = u
        if u.last_fill:
            trades[a].add(r.at.date())
            units = u.last_fill if order.order_type == "buy" else -u.last_fill
            cash[a] -= units * u.price_paise
            holdings[a, order.symbol] += units
        assert cash[a] == u.cash_paise >= 0
        assert holdings[a, order.symbol] == u.holding >= 0
        assert 0 <= u.filled <= u.quantity
    assert opened == closed
    assert statuses == {"open", "modified", "partial", "completed", "cancelled", "rejected"}
    assert submitted.keys() == latest.keys()
    assert all(u.status in {"cancelled", "completed", "rejected"} for u in latest.values())
    assert cancellations == {k for k, u in latest.items() if u.status == "cancelled"}
    for p in source.profiles:
        assert trades[p.account_id] == p.active_days
