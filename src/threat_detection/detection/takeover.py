"""Order-only shadow evidence. Use an ordered, deduplicated broker stream."""
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from math import isfinite, log2
from statistics import median

from threat_detection.ingestion.schema import NormalizedEvent

WINDOW = timedelta(minutes=10)


@dataclass(frozen=True)
class OrderEvidence:
    prior_sessions: int
    device: str
    amount: float
    submitted: float
    typical_peak: float
    typical_total: float
    priority: float

    @property
    def explanation(self):
        return (f"Order INR {self.amount:,.2f} vs median peak {self.typical_peak:,.2f}. "
                f"Gross submitted INR {self.submitted:,.2f} vs median {self.typical_total:,.2f} "
                f"across {self.prior_sessions} earlier opening windows. "
                f"Login device {self.device}. Ownership unverified.")


@dataclass
class Opening:
    start: datetime
    device: str | None
    history: tuple
    peak: float = 0
    total: float = 0


@dataclass
class History:
    last: datetime | None = None
    closed: deque = field(default_factory=lambda: deque(maxlen=32))
    active: OrderedDict = field(default_factory=OrderedDict)


def _growth(value, reference):
    # Two doublings supply full evidence. Bound extreme submissions.
    return min(1., max(0., (log2(value) - log2(reference)) / 2))


def _evidence(opening, amount):
    if len(opening.history) < 2:
        return None
    peak = median(row[0] for row in opening.history)
    total = median(row[1] for row in opening.history)
    known = {row[2] for row in opening.history if row[2]}
    device = "unknown"
    if opening.device and known:
        device = "familiar" if opening.device in known else "unseen"
    individual = _growth(amount, peak)
    cumulative = _growth(opening.total, total)
    # Both amounts describe overlapping activity. Average rather than add two alarms.
    change = .7 * individual + .3 * cumulative
    support = .8 + .2 * min(1., len(opening.history) / 5)
    priority = support * (.65 * change + .35 * (device == "unseen"))
    return OrderEvidence(len(opening.history), device, amount, opening.total, peak, total, priority)


class TakeoverHistory:
    """Freeze the reference at successful login. Never consume recovery or authority data."""

    def __init__(self):
        self.accounts: dict[str, History] = {}

    def observe(self, event: NormalizedEvent) -> OrderEvidence | None:
        state = self.accounts.setdefault(event.account_id, History())
        at = datetime.fromisoformat(event.timestamp)
        if state.last and at < state.last:
            raise ValueError("Out-of-order event")
        state.last = at
        key = event.session_id
        for session, opening in tuple(state.active.items()):
            if at - opening.start > WINDOW or (session == key and event.event_type == "LOGOUT"):
                del state.active[session]
                if opening.total:
                    state.closed.append((opening.peak, opening.total, opening.device))

        if event.event_type == "LOGIN":
            state.active.pop(key, None)
            if event.success is True:
                if len(state.active) >= 16:
                    state.active.popitem(last=False)
                state.active[key] = Opening(at, event.device_id, tuple(state.closed))
            return None
        opening = state.active.get(key)
        if opening is None or event.event_type != "ORDER" or event.success is False:
            return None
        amount = event.order_value
        if amount is None and event.price and event.quantity:
            amount = event.price * event.quantity
        if (not amount or not isfinite(opening.total + amount)
                or (opening.device and event.device_id and opening.device != event.device_id)):
            # Never learn an incomplete window or attribute another device's orders.
            del state.active[key]
            return None
        opening.peak = max(opening.peak, amount)
        opening.total += amount
        return _evidence(opening, amount)
