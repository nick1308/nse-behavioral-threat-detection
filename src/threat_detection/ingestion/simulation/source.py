"""Deterministic brokerage activity. Observation, ledger and truth are separate."""

from dataclasses import dataclass
from functools import partial
from datetime import datetime, timedelta
from random import Random
from typing import Any, Iterator

from ..base import EventSource
from ..schema import NormalizedEvent
from .market import IST, OPEN, MarketDay, market_days, trading_days
from .orders import Order, OrderUpdate, Portfolio
from .population import Profile, SimulationConfig, population
from .scenarios import Scenario, schedule


@dataclass(frozen=True)
class Record:
    at: datetime
    account_id: str
    session_id: str
    event: NormalizedEvent | None = None
    update: OrderUpdate | None = None
    scenario: Scenario | None = None


def opening_cash(profile: Profile) -> int:
    # A simulated capital allowance. No margin, fees or short positions.
    return profile.budget_paise * 30


class Session:
    """One simulated session with serial orders, each settled before the next."""

    def __init__(self, profile: Profile, market: MarketDay, book: Portfolio,
                 config: SimulationConfig):
        self.profile = profile
        self.market = market
        self.book = book
        self.config = config
        self.scenario: Scenario | None = None
        self.key = f"{profile.account_id}-{market.day}"
        self.rng = Random(f"session/{self.key}")
        minute = max(0, min(320, profile.preferred_minute + self.rng.randint(-40, 40)))
        self.at = datetime.combine(market.day, OPEN, IST) + timedelta(minutes=minute)
        self.records: list[Record] = []
        self.sequence = 0
        self.device = f"{profile.account_id}-device-{int(self.rng.random() < 0.09)}"
        self.ip = f"192.0.2.{self.rng.randint(1, 254)}" if self.rng.random() < 0.12 else None

    def advance(self, milliseconds: int):
        self.at += timedelta(milliseconds=milliseconds)

    def emit(self, kind: str, **fields: Any) -> str:
        self.sequence += 1
        event_id = f"{self.key}-{self.sequence}"
        precision = "seconds" if self.config.second_precision else "milliseconds"
        event = NormalizedEvent(
            account_id=self.profile.account_id, session_id=self.key, event_id=event_id,
            timestamp=self.at.isoformat(timespec=precision), event_type=kind,
            device_id=None if self.config.omit_devices else self.device,
            ip_address=self.ip, **fields,
        )
        self.records.append(Record(self.at, self.profile.account_id, self.key,
                                   event=event, scenario=self.scenario))
        return event_id

    def update(self, order: Order, action: str, units: int = 0):
        update = order.transition(self.book, action, units)
        self.records.append(Record(self.at, self.profile.account_id, self.key, update=update))
        if action == "cancel":
            start, end = order.submitted, self.at
            if self.config.second_precision:
                start, end = start.replace(microsecond=0), end.replace(microsecond=0)
            delay = (end - start) // timedelta(milliseconds=1)
            self.emit("CANCEL_ORDER", original_order_id=order.order_id, time_since_order_ms=delay)

    def request(self, endpoint: str, status: int = 200):
        self.emit("API_REQUEST", client_id=f"app-{self.profile.account_id}",
                  endpoint=endpoint, method="GET", status_code=status)

    def submit(self, symbol: str, side: str, quantity: int) -> Order:
        price = self.market.quote(symbol, self.at)
        event_id = self.emit("ORDER", symbol=symbol, order_type=side, quantity=quantity,
                             price=price / 100, order_value=price * quantity / 100)
        return Order(event_id, symbol, side, quantity, price, self.at)

    def normal_order(self, ensure_trade: bool):
        rng = self.rng
        book = self.book
        symbol = rng.choice(self.profile.symbols)
        price = self.market.quote(symbol, self.at)
        available = [s for s in self.profile.symbols if book.holdings[s]]
        side = "buy"
        if available and (rng.random() < 0.4 or book.cash_paise < price):
            side = "sell"
            symbol = rng.choice(available)
            price = self.market.quote(symbol, self.at)
        capacity = book.cash_paise // price if side == "buy" else book.holdings[symbol]
        budget = self.profile.budget_paise * rng.choice((60, 90, 100, 110, 140)) // 100
        quantity = min(capacity, max(1, budget // price))
        order = self.submit(symbol, side, quantity)
        self.advance(rng.randint(10, 150))
        if not ensure_trade and rng.random() < 0.08:
            self.update(order, "reject")
            return
        self.update(order, "accept")
        if quantity > 1 and rng.random() < 0.15:
            self.advance(rng.randint(50, 2000))
            self.update(order, "modify", quantity - 1)
        if order.quantity > 1 and rng.random() < 0.25:
            self.advance(rng.randint(20, 1500))
            self.update(order, "fill", order.quantity // 2)
        self.advance(rng.randint(100, 18000))
        cancel_probability = 0.55 if self.profile.channel == "algo" else 0.25
        if not ensure_trade and rng.random() < cancel_probability:
            self.update(order, "cancel")
        else:
            self.update(order, "fill", order.quantity - order.filled)

    def unusual_order(self):
        """Use existing funds and the same price path as the reference population."""
        symbol = self.rng.choice(self.profile.symbols)
        price = self.market.quote(symbol, self.at)
        target = self.profile.budget_paise * self.rng.randint(3, 6)
        amount = min(target, self.book.cash_paise)
        if amount >= price:
            order = self.submit(symbol, "buy", amount // price)
        else:
            # A fully invested account can only sell its existing position.
            symbol = max(self.profile.symbols, key=lambda s: self.book.holdings[s]
                         * self.market.quote(s, self.at))
            price = self.market.quote(symbol, self.at)
            quantity = min(self.book.holdings[symbol], max(1, target // price))
            order = self.submit(symbol, "sell", quantity)
        self.advance(120)
        self.update(order, "accept")
        self.advance(750)
        self.update(order, "fill", order.quantity)

    def activity_fixture(self, scenario: Scenario):
        """Generate in-memory brokerage records only. No external API calls."""
        self.scenario = scenario
        if scenario.name in ("api_abuse", "service_recovery"):
            for _ in range(self.rng.randint(15, 35)):
                self.advance(self.rng.randint(300, 1300))
                error = scenario.name == "service_recovery" and self.rng.random() < 0.65
                self.request(self.rng.choice(("/quotes", "/positions")), 503 if error else 200)
        else:
            delay = self.rng.randint(300, 1600)
            for _ in range(self.rng.randint(4, 9)):
                self.advance(self.rng.randint(1200, 4700))
                symbol = self.rng.choice(self.profile.symbols)
                side = "buy" if self.book.cash_paise >= self.market.quote(symbol, self.at) else "sell"
                if side == "sell":
                    symbol = next(s for s in self.profile.symbols if self.book.holdings[s])
                order = self.submit(symbol, side, 1)
                self.advance(50)
                self.update(order, "accept")
                self.advance(delay + self.rng.randint(-10, 10))
                self.update(order, "cancel")
        self.scenario = None

    def generate(self, trading: bool, scenario: Scenario | None = None) -> list[Record]:
        rng = self.rng
        profile = self.profile
        purchase = scenario is not None and scenario.name in ("account_takeover", "replacement_device")
        if purchase:
            minute = (profile.preferred_minute + 180) % 320
            self.at = datetime.combine(self.market.day, OPEN, IST) + timedelta(minutes=minute)
        if rng.random() < 0.06:
            self.emit("LOGIN", success=False, auth_method="password")
            self.advance(rng.randint(5000, 25000))
        method = "token" if profile.channel != "manual" else rng.choice(("mfa", "mfa", "password"))
        if purchase:
            self.scenario = scenario
            self.device = f"{profile.account_id}-device-{rng.randrange(2, 999)}"
            method = "mfa" if scenario.name == "replacement_device" else rng.choice(("mfa", "password"))
        self.emit("LOGIN", success=True, auth_method=method)
        if purchase:
            self.advance(rng.randint(30000, 220000))
            self.unusual_order()
            self.scenario = None
        for _ in range(rng.randint(1, 4)):
            self.advance(rng.randint(1000, 45000))
            self.emit("VIEW_STOCK", symbol=rng.choice(profile.symbols))
        if profile.channel != "manual" or rng.random() < 0.2:
            requests = rng.randint(6, 14) if profile.channel == "algo" else rng.randint(1, 5)
            for _ in range(requests):
                self.advance(rng.randint(1100, 8500))
                self.request(rng.choice(("/quotes", "/positions", "/orderbook")),
                             200 if rng.random() > 0.03 else 503)
        if scenario and not purchase:
            self.activity_fixture(scenario)
        if trading and not purchase:
            maximum = {"occasional": 2, "long_term": 2, "active": 4, "intraday": 8}
            count = rng.randint(1, maximum[profile.style])
            if profile.channel == "algo" or self.market.volatile:
                count += 2
            for i in range(count):
                self.advance(rng.randint(2000, 65000))
                # The schedule specifies days with at least one executed trade.
                self.normal_order(ensure_trade=(i == 0))
        self.advance(rng.randint(5000, 60000))
        self.emit("LOGOUT")
        return self.records


class BrokerageEventSource(EventSource):
    """Replay from fresh state on every call. Buffer at most one trading day."""

    def __init__(self, config: SimulationConfig = SimulationConfig(), *,
                 lifetime_sample: tuple[int, ...] = ()):
        if lifetime_sample and (not config.broker_context or config.second_precision or
                                any(type(t) is not int or not 1 <= t <= 60000 for t in lifetime_sample)):
            raise ValueError("Broker timing samples require millisecond events and durations of 1–60000 ms")
        self.lifetime_sample = lifetime_sample
        self.config = config
        self.profiles = tuple(population(config))
        self.days = trading_days(config.start, config.end)
        self.plan = schedule(config, self.profiles)

    def records(self) -> Iterator[Record]:
        session_type = Session
        if self.config.broker_context:
            from .broker import BrokerSession

            session_type = partial(BrokerSession, lifetime_sample=self.lifetime_sample)
        books = {p.account_id: Portfolio(opening_cash(p)) for p in self.profiles}
        for market in market_days(self.days, self.config.seed, self.config.volatile_days):
            batch = []
            for profile in self.profiles:
                trading = market.day in profile.active_days
                if not trading:
                    if profile.cohort == "new" and market.day < min(profile.active_days):
                        continue
                    if profile.cohort == "returning" and market.day.month == 12:
                        continue
                    if Random(f"browse/{profile.account_id}/{market.day}").random() >= 0.05:
                        continue
                session = session_type(profile, market, books[profile.account_id], self.config)
                batch.extend(session.generate(trading, self.plan.get((profile.account_id, market.day))))
            yield from sorted(batch, key=lambda record: record.at)

    def observations(self) -> Iterator[NormalizedEvent]:
        for record in self.records():
            if record.event is not None:
                yield record.event

    def events(self) -> Iterator[dict[str, Any]]:
        """Legacy evaluation adapter. Never put case IDs in a detector input."""
        for record in self.records():
            if record.event is None:
                continue
            case = record.scenario
            label = case.name if case and case.incident else None
            yield dict(record.event.model_dump(exclude_none=True),
                       is_attack=bool(label), attack_type=label)
