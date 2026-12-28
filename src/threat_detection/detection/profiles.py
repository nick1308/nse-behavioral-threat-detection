"""Experimental event-time evidence. The caller supplies validated, unique ordered events."""
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from math import log2
from statistics import median

from threat_detection.ingestion.schema import NormalizedEvent


@dataclass(frozen=True)
class Signal:
    family: str
    strength: float
    vector: tuple[float, ...]
    explanation: str


@dataclass
class Session:
    device: str | None = None
    signed_in: bool = False
    peak: float = 0
    orders: deque = field(default_factory=lambda: deque(maxlen=128))
    requests: deque = field(default_factory=lambda: deque(maxlen=128))


@dataclass
class Account:
    last: datetime | None = None
    peaks: deque = field(default_factory=lambda: deque(maxlen=32))
    devices: deque = field(default_factory=lambda: deque(maxlen=32))
    sessions: OrderedDict = field(default_factory=OrderedDict)


@dataclass
class Submission:
    event_id: str
    client: str | None
    at: datetime
    lifetime: float | None = None


@dataclass
class Request:
    event: NormalizedEvent
    at: datetime
    recovery: bool
    used: bool = False


class Profiles:
    """One partition per account. Only completed sessions enter the reference profile."""

    def __init__(self):
        self.accounts: dict[str, Account] = {}

    def observe(self, event: NormalizedEvent) -> Signal | None:
        now = datetime.fromisoformat(event.timestamp)
        account = self.accounts.setdefault(event.account_id, Account())
        if account.last and now < account.last:
            raise ValueError("Out-of-order observation")
        account.last = now
        key = event.session_id
        if event.event_type == "LOGOUT":
            session = account.sessions.pop(key, None)
            if session and session.signed_in:
                if session.peak:
                    account.peaks.append(session.peak)
                if session.device:
                    account.devices.append(session.device)
            return None
        if key not in account.sessions:
            if len(account.sessions) == 16:
                account.sessions.popitem(last=False)
            account.sessions[key] = Session()
        account.sessions.move_to_end(key)
        session = account.sessions[key]
        if event.event_type == "LOGIN":
            if event.success is True:
                account.sessions[key] = Session(device=event.device_id, signed_in=True)
            return None
        if event.event_type == "ORDER":
            session.orders.append(Submission(event.event_id, event.client_id, now))
            if event.order_value and session.signed_in:
                session.peak = max(session.peak, event.order_value)
                return _order(account, session, event.order_value)
        if event.event_type == "API_REQUEST" and event.client_id:
            return _request(session, event, now)
        if event.event_type == "CANCEL_ORDER" and event.original_order_id:
            return _cancellation(session, event, now)
        return None


def _order(account, session, value):
    # Each completed session supplies at most one observation, regardless of activity.
    if len(account.peaks) < 2:
        return None
    reference = median(account.peaks)
    ratio = value / reference
    change = min(1., max(0., log2(max(1., ratio))) / 2)
    comparable = bool(session.device and account.devices)
    new = comparable and session.device not in account.devices
    support = min(1., len(account.peaks) / 5)
    score = (.72 * change + .28 * new) * (.75 + .25 * support)
    context = ("unseen" if new else "known") if comparable else "unknown"
    return Signal("account_takeover", score, (change, float(new), support),
                  f"Order {value:.2f} vs median peak {reference:.2f} across "
                  f"{len(account.peaks)} earlier sessions ({ratio:.2f}x). Login device {context}.")


def _request(session, event, now):
    # A broker's retry link can explain one repeat of a matching failed operation.
    # Keep rate-limit responses distinct from server unavailability.
    link = event.broker.retry_of if event.broker else None
    recovery = False
    if link and event.method and event.endpoint:
        for prior in reversed(session.requests):
            previous = prior.event
            if (now - prior.at).total_seconds() > 60:
                break
            if (not prior.used and previous.event_id == link and previous.status_code == 503
                    and previous.client_id == event.client_id and previous.method == event.method
                    and previous.endpoint == event.endpoint):
                prior.used = recovery = True
                break
    session.requests.append(Request(event, now, recovery))
    window = [r for r in session.requests if r.event.client_id == event.client_id
              and (now - r.at).total_seconds() < 60]
    fast = sum((now - r.at).total_seconds() < 10 for r in window)
    failures = sum(r.event.status_code == 503 for r in window)
    retries = sum(r.recovery for r in window)
    throttles = sum(r.event.status_code == 429 for r in window)
    # Partial discount only. A service incident can coexist with excess traffic.
    explained = sum(r.recovery or r.event.status_code == 503 for r in window)
    pressure = (fast + len(window) / 2) * (1 - .5 * explained / len(window))
    pressure += .5 * throttles
    return Signal("api_abuse", pressure / (pressure + 6),
                  (len(window), failures, retries, throttles, fast),
                  f"{fast} calls in 10s, {len(window)} in 60s for this client. {failures} unavailable, "
                  f"{retries} linked recovery retries, {throttles} rate limited.")


def _cancellation(session, event, now):
    orders = [o for o in session.orders if o.client == event.client_id
              and (now - o.at).total_seconds() < 60]
    match = next((o for o in orders if o.event_id == event.original_order_id), None)
    if match is None or match.lifetime is not None:
        return None
    match.lifetime = (now - match.at).total_seconds()
    times = [o.lifetime for o in orders if o.lifetime is not None]
    if len(times) < 2:
        return None
    share = len(times) / len(orders)
    typical = median(times)
    spread = median(abs(t - typical) for t in times)
    # Do not infer precise regularity from tied or rounded clocks.
    precise = len(times) >= 3 and len(set(times)) >= 3 and any(t % 1 for t in times)
    regularity = typical / (typical + 4 * spread) if precise and typical else 0.
    count = len(times) / (len(times) + 4)
    score = share * (.50 * count + .20 + .30 * regularity)
    timing = f"median absolute deviation {spread:.3f}s" if precise else "limited timing evidence"
    return Signal("automated_trading", score, (len(times), share, typical, regularity),
                  f"{len(times)}/{len(orders)} orders placed in 60s cancelled. "
                  f"Median lifetime {typical:.3f}s, {timing}. Permission unknown.")
