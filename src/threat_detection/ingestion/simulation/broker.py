"""Broker-context experiment. All distributions are simulation hypotheses."""
from dataclasses import replace
from datetime import datetime, timedelta
from random import Random

from ..schema import BrokerObservation, IndependentCheck
from .market import IST, OPEN
from .scenarios import PAIRS, Scenario
from .source import Record, Session


class BrokerSession(Session):
    """Reuse the market, order lifecycle and event clock from the original simulation."""

    def __init__(self, profile, market, book, config, *, lifetime_sample=()):
        # A change in budget and schedule can persist across several sessions.
        drift = Random(f"habits/{profile.account_id}/{market.day:%Y-%m}")
        profile = replace(profile, budget_paise=profile.budget_paise * drift.choice((80, 100, 125)) // 100,
                          preferred_minute=max(0, min(320, profile.preferred_minute + drift.randint(-25, 25))))
        super().__init__(profile, market, book, config)
        # Routine upgrades and reconnects can occur outside labelled cases.
        if market.day.year == 2026 and Random(f"upgrade/{profile.account_id}").random() < 0.15:
            self.device = f"{profile.account_id}-upgrade"
        self.path = "api" if profile.channel != "manual" else self.rng.choice(("app", "web"))
        self.strategy = None
        self.lifetime_sample = lifetime_sample
        self.client = f"app-{profile.account_id}"
        self.device_notice = self.rng.choices((True, False, None), weights=(4, 76, 20))[0]

    def emit(self, kind, **fields):
        context = {"access_path": self.path}
        if kind == "LOGIN" and self.path != "api":
            context["device_notice_sent"] = self.device_notice
        if kind == "API_REQUEST":
            context["access_path"] = "api"
            context["retry_of"] = fields.pop("retry_of", None)
        if kind in ("ORDER", "CANCEL_ORDER") and self.path == "api":
            fields["client_id"] = self.client
            context["strategy_ref"] = self.strategy
        return super().emit(kind, broker=BrokerObservation(**context), **fields)

    def access(self, scenario):
        # Both actors may use the same sign-in factors and trigger a device notice.
        rng = self.rng
        self.scenario = scenario
        self.path = rng.choice(("app", "web"))
        self.device = f"{self.profile.account_id}-device-{rng.randrange(2, 999)}"
        self.device_notice = rng.choice((True, True, False, None))
        method = rng.choice(("mfa", "mfa", "password"))
        if rng.random() < 0.5:
            self.at = datetime.combine(self.market.day, OPEN, IST) + timedelta(minutes=rng.randint(0, 310))
        self.emit("LOGIN", success=True, auth_method=method)
        self.advance(rng.randint(15000, 95000))
        if rng.random() < 0.3:
            self.emit("PASSWORD_CHANGE", success=True, initiated_by="user")
            self.advance(rng.randint(5000, 35000))
        self.browse()
        # A change of trading intent is possible for either actor.
        shift = rng.random() < (0.65 if scenario.incident else 0.35)
        if shift:
            self.profile = replace(self.profile, budget_paise=self.profile.budget_paise * rng.randint(2, 4))
        for i in range(rng.randint(1, 4)):
            self.advance(rng.randint(2000, 120000))
            self.normal_order(ensure_trade=i == 0)
        self.scenario = None

    def browse(self):
        for _ in range(self.rng.randint(0, 4)):
            self.advance(self.rng.randint(1000, 25000))
            self.emit("VIEW_STOCK", symbol=self.rng.choice(self.profile.symbols))

    def burst(self, scenario):
        rng = self.rng
        self.scenario = scenario
        # Recovery can follow a previous service interruption. Both groups can
        # see success, throttling, server errors and retries within the observation.
        recovering = rng.random() < (0.25 if scenario.incident else 0.75)
        concentrated = rng.random() < (0.7 if scenario.incident else 0.35)
        pending = None
        for _ in range(rng.randint(7, 35)):
            self.advance(rng.randint(250, 1200) if concentrated else rng.randint(750, 2200))
            retry = pending is not None and rng.random() < 0.75
            endpoint = pending[1] if retry else rng.choice(("/quotes", "/positions", "/orderbook"))
            failure = rng.random() < (0.45 if recovering else 0.06)
            status = 503 if failure else (429 if rng.random() < 0.1 else 200)
            event_id = self.emit("API_REQUEST", client_id=self.client, method="GET",
                                 endpoint=endpoint, status_code=status,
                                 retry_of=pending[0] if retry else None)
            pending = (event_id, endpoint) if status in (429, 503) else None
        self.scenario = None

    def automated_orders(self, scenario):
        rng = self.rng
        self.scenario = scenario
        self.strategy = rng.choice(("strategy-1", "strategy-2", None))
        regular = rng.random() < (0.65 if scenario.incident else 0.45)
        delay = rng.randint(200, 2200)
        for index in range(rng.randint(2, 9)):
            self.advance(rng.randint(500, 6200))
            symbol = rng.choice(self.profile.symbols)
            price = self.market.quote(symbol, self.at)
            side = "buy"
            capacity = self.book.cash_paise // price
            if not capacity:
                symbol = next(s for s in self.profile.symbols if self.book.holdings[s])
                capacity = self.book.holdings[symbol]
                side = "sell"
            order = self.submit(symbol, side, min(capacity, rng.randint(1, 8)))
            acknowledgement = rng.randint(20, 100)
            wait = delay + rng.randint(-30, 30) if regular else rng.randint(100, 3900)
            if self.lifetime_sample:
                # Separate random stream preserves strategy, orders and spacing draws.
                clock = Random(f"lifetime/{self.key}/{index}")
                lifetime = clock.choice(self.lifetime_sample)
                acknowledgement = min(acknowledgement, lifetime // 2)
                wait = lifetime - acknowledgement
            self.advance(acknowledgement)
            self.update(order, "accept")
            self.advance(wait)
            self.update(order, "cancel")
        self.strategy = None
        self.scenario = None

    def generate(self, trading: bool, scenario: Scenario | None = None):
        rng = self.rng
        family = scenario.name if scenario else None
        if family in PAIRS[0]:
            self.access(scenario)
        else:
            if family in PAIRS[1] or family in PAIRS[2]:
                self.path = "api"
            method = "token" if self.path == "api" else rng.choice(("mfa", "password"))
            if rng.random() < 0.06:
                self.emit("LOGIN", success=False, auth_method=method)
                self.advance(rng.randint(5000, 25000))
            self.emit("LOGIN", success=True, auth_method=method)
            self.browse()
            if family in PAIRS[1]:
                self.burst(scenario)
            elif family in PAIRS[2]:
                self.automated_orders(scenario)
            elif self.path == "api" or rng.random() < 0.2:
                for _ in range(rng.randint(1, 8)):
                    self.advance(rng.randint(400, 7200))
                    self.request(rng.choice(("/quotes", "/positions", "/orderbook")),
                                 rng.choices((200, 429, 503), weights=(94, 3, 3))[0])
            if trading:
                if self.profile.channel == "algo" and self.path == "api":
                    self.strategy = rng.choice(("strategy-1", "strategy-2", None))
                maximum = {"occasional": 2, "long_term": 2, "active": 4, "intraday": 8}
                count = rng.randint(1, maximum[self.profile.style]) + int(self.market.volatile)
                for i in range(count):
                    self.advance(rng.randint(2000, 65000))
                    self.normal_order(ensure_trade=i == 0)
        self.advance(rng.randint(5000, 25000))
        self.emit("LOGOUT")
        return self.records


def simulated_check(record: Record) -> IndependentCheck | None:
    """Offline, noisy evidence from a hypothetical external source. Never score it."""
    event = record.event
    if event is None or event.broker is None:
        return None
    if event.event_type == "LOGIN" and event.success and event.broker.device_notice_sent:
        subject, subject_id = "device", event.device_id
    elif event.event_type == "API_REQUEST":
        subject, subject_id = "api_client", event.client_id
    elif event.event_type == "ORDER":
        subject, subject_id = "strategy", event.broker.strategy_ref
    else:
        return None
    rng = Random(f"check/{event.event_id}")
    if not subject_id or rng.random() < 0.35:
        return None
    # Scenario truth influences a simulated reply. Replies can be wrong in
    # either direction. This stream cannot measure independent model accuracy.
    incident = record.scenario is not None and record.scenario.incident
    outcome = rng.choices(("confirmed", "disputed", "inconclusive"),
                          weights=(15, 60, 25) if incident else (60, 15, 25))[0]
    observed = record.at + timedelta(seconds=rng.choice((0, 10, 120)))
    return IndependentCheck(account_id=event.account_id, session_id=event.session_id,
                            event_id=event.event_id, subject=subject, subject_id=subject_id,
                            outcome=outcome, observed_at=observed,
                            available_at=observed + timedelta(seconds=rng.choice((0, 5, 300))))
