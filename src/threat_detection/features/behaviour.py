"""Causal, in-memory features for the Phase 4 offline experiments."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from math import log1p
from statistics import median, stdev

from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.features.session import SessionHistory

IST = timezone(timedelta(hours=5, minutes=30))


@dataclass(frozen=True, slots=True)
class Evidence:
    """Only observable behaviour and prior history enter a detector."""

    kind: str
    vector: tuple[float, ...]
    personal: float
    correlated: float
    pattern: str
    detail: str
    context: str
    degraded_service: bool = False
    requests: int = 0
    fast: int = 0
    limited: bool = False
    matched: int = 0
    precise: bool = False
    fresh: bool = False
    rare: bool = False
    method: str | None = None
    ratio: float = 0
    value: float = 0
    remote_hour: bool = False
    rapid_cycle: bool = False
    related_at: datetime | None = None
    same_device: bool = False


@dataclass
class _Client:
    recent: deque = field(default_factory=lambda: deque(maxlen=500))
    peaks: deque = field(default_factory=lambda: deque(maxlen=30))
    day: object = None
    peak: int = 0


@dataclass
class _Account:
    sessions: SessionHistory = field(default_factory=SessionHistory)
    orders: deque = field(default_factory=lambda: deque(maxlen=60))
    recent_value: float | None = None
    devices: set = field(default_factory=set)
    hours: Counter = field(default_factory=Counter)
    logins: dict = field(default_factory=dict)
    submitted: dict = field(default_factory=dict)
    cancels: dict = field(default_factory=dict)
    clients: dict = field(default_factory=dict)


class BehaviourHistory:
    """One ordered replay. Reject late events before changing any history."""

    def __init__(self):
        self.accounts = defaultdict(_Account)
        self.peers = defaultdict(dict)
        self.seen = set()
        self.last_at = None

    def observe(self, event: NormalizedEvent) -> Evidence | None:
        key = (event.account_id, event.event_id)
        if key in self.seen:
            return None
        at = datetime.fromisoformat(event.timestamp).astimezone(IST)
        if self.last_at and at < self.last_at:
            raise ValueError("Out-of-order account event in shared market history")
        self.last_at = at
        state = self.accounts[event.account_id]
        self.seen.add(key)
        session = event.session_id
        if event.event_type == "LOGIN":
            state.logins.pop(session, None)
            if event.success is True:
                prior = state.hours.total()
                rare = prior >= 2 and state.hours[at.hour] / prior < 0.1
                fresh = bool(event.device_id and state.devices and event.device_id not in state.devices)
                remote = prior >= 3 and all(2 <= abs(at.hour - h) <= 22 for h in state.hours)
                state.logins[session] = (at, event.device_id, fresh, rare, event.auth_method, remote)
                if event.device_id:
                    state.devices.add(event.device_id)
                state.hours[at.hour] += 1
        elif event.event_type == "LOGOUT":
            state.logins.pop(session, None)
            state.cancels.pop(session, None)
            state.submitted = {k: v for k, v in state.submitted.items() if k[0] != session}
        elif event.event_type == "ORDER":
            state.submitted[session, event.event_id] = (at, _fine(event.timestamp), event.device_id)
            if len(state.submitted) > 500:
                del state.submitted[next(iter(state.submitted))]
            return self._order(state, event, at)
        elif event.event_type == "API_REQUEST":
            return _requests(state, event, at)
        elif event.event_type == "CANCEL_ORDER":
            return _cancel(state, event, at)
        return None

    def _order(self, state, event, at):
        value = event.order_value
        if value is None and event.price and event.quantity:
            value = event.price * event.quantity
        if value is None:
            return None
        # Use each other account's last submission in this instrument once.
        cohort = self.peers[event.symbol] if event.symbol else {}
        count = len(state.orders)
        baseline = state.orders
        if count < 3:
            baseline = [v for a, v in cohort.items() if a != event.account_id]
        personal = ratio = deviation = drift = 0.0
        if len(baseline) >= (3 if count >= 3 else 10):
            typical = median(baseline)
            mad = median(abs(x - typical) for x in baseline)
            ratio = value / typical
            deviation = max(0.0, (value - typical) / max(1.4826 * mad, 0.25 * typical))
            drift = (state.recent_value or typical) / typical
            # Require both a material increase and a robust deviation.
            personal = min(deviation / 3, max(0, ratio - 1))
            source = "account observations" if count >= 3 else "same-instrument peers, limited personal history"
            detail = (f"INR {value:,.2f} order vs INR {typical:,.2f} median "
                      f"({len(baseline)} {source})")
        else:
            detail = f"INR {value:,.2f} order with insufficient history"
        login = state.logins.get(event.session_id)
        fresh = rare = mfa = remote = False
        method = None
        context = "No matching recent login"
        if login and at - login[0] <= timedelta(minutes=5) and login[1] == event.device_id:
            _, device, fresh, rare, method, remote = login
            mfa = method == "mfa"
            device_info = ("Unseen device" if fresh else "No established device change") if device else "Device unknown"
            context = f"{device_info}, {'rare' if rare else 'no unusual'} login hour, {method or 'unknown'} authentication"
        state.orders.append(value)
        state.recent_value = value if state.recent_value is None else 0.2 * value + 0.8 * state.recent_value
        cohort[event.account_id] = value
        strength = min(personal, 3.0)
        # The correlated assessment needs a recent same-session identity signal.
        correlated = strength * (float(fresh) + float(rare)) / 2
        if count < 3:
            correlated *= 0.5
        vector = (1, 0, 0, log1p(ratio), log1p(deviation), log1p(drift),
                  float(fresh), float(rare), float(mfa), 0, 0, 0, 0, 0, 0, 0)
        return Evidence("ORDER", vector, strength, correlated, "account_takeover", detail, context,
                        limited=count < 3, fresh=fresh, rare=rare, method=method,
                        ratio=ratio, value=value, remote_hour=remote,
                        related_at=login[0] if login and method else None)


def _requests(state, event, at):
    client = state.clients.setdefault(event.client_id, _Client())
    if client.day != at.date():
        if client.peak:
            client.peaks.append(client.peak)
        client.day, client.peak = at.date(), 0
    while client.recent and (at - client.recent[0][0]).total_seconds() >= 60:
        client.recent.popleft()
    client.recent.append((at, event.endpoint, event.status_code))
    count = len(client.recent)
    fast = sum((at - t).total_seconds() < 10 for t, _, _ in client.recent)
    same = sum(ep == event.endpoint for _, ep, _ in client.recent) if event.endpoint else 0
    failures = sum(code is not None and 500 <= code < 600 for _, _, code in client.recent)
    # Upper quartile of prior daily peaks, never the ongoing burst.
    prior = sorted(client.peaks)
    reference = prior[(3 * len(prior) - 1) // 4] if len(prior) >= 3 else None
    client.peak = max(client.peak, count)
    ratio = count / max(5, reference or 0)
    strength = max(0, ratio - 1)
    # Short intense activity can still merit review on a high-volume client.
    pressure = max(strength, max(0, fast / 4 - 1))
    degraded = failures >= 3 and failures * 3 >= count
    correlated = pressure * (1 - failures / count)
    if degraded:
        # Repeated server errors support a retry explanation. Retain half
        # the remaining pressure so a sustained burst can still escalate.
        correlated *= 0.5
    vector = (0, 1, 0, 0, 0, 0, 0, 0, 0, log1p(count), log1p(fast),
              log1p(ratio), failures / count, same / count, 0, 0)
    baseline = f"prior daily peak p75 {reference}" if reference else "limited client history"
    detail = f"{count} requests in 60s, {fast} in 10s, {baseline}"
    endpoint = f"{same} requests to the current endpoint" if event.endpoint else "Endpoint unavailable"
    identity = "" if event.client_id else ". Client unknown, grouped by account"
    context = f"{failures} server errors, {endpoint}{identity}"
    if degraded:
        context += ". Possible retries during service disruption"
    return Evidence("API_REQUEST", vector, strength, correlated, "api_abuse", detail, context,
                    degraded_service=degraded, requests=count, fast=fast, limited=reference is None)


def _fine(timestamp):
    # An integer second alone cannot establish millisecond precision.
    return len(timestamp[19:].split("+")[0].split("-")[0].rstrip("Z").lstrip(".").lstrip(",")) >= 3


def _cancel(state, event, at):
    submitted = state.submitted.pop((event.session_id, event.original_order_id), None)
    if not submitted:
        return None
    start, fine, device = submitted
    delay = (at - start).total_seconds() * 1000
    if not 0 <= delay <= 30_000:
        return None
    window = state.cancels.setdefault(event.session_id, deque(maxlen=100))
    while window and (at - window[0][0]).total_seconds() >= 60:
        window.popleft()
    window.append((at, delay if fine and _fine(event.timestamp) else None))
    count = len(window)
    precise = count >= 3 and all(d is not None for _, d in window)
    spread = stdev(d for _, d in window) if precise else None
    regularity = 1 / (1 + spread / 100) if precise else 0.0
    strength = max(0, count - 2) / 2
    correlated = strength * (1 + regularity) / 2
    vector = (0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, log1p(count), regularity)
    detail = f"{count} matched cancellations in 60s in this session"
    timing = f"Delay standard deviation {spread:.1f} ms" if precise else "Timing regularity unavailable"
    context = f"{timing}. Automation permission unknown"
    return Evidence("CANCEL_ORDER", vector, strength, correlated, "automated_trading", detail, context,
                    matched=count, precise=precise,
                    rapid_cycle=count >= 4 and (at - window[-4][0]).total_seconds() <= 20,
                    related_at=start, same_device=bool(device and event.device_id == device))
