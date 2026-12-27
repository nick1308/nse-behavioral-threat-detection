"""Causal, bounded login-to-order evidence. Never alters the live case policy."""
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from statistics import median

from threat_detection.ingestion.schema import NormalizedEvent

WINDOW = timedelta(minutes=10)
VERSION = "session-1"


@dataclass
class Window:
    start: datetime
    device: str
    identity: str | None
    prior: int
    typical: float | None
    threshold: float | None
    count: int = 0
    total: float = 0
    changed: datetime | None = None
    after_count: int = 0
    after_total: float = 0
    complete: bool = True


@dataclass
class SessionHistory:
    """One instance per account. The store checks IDs and order before calling observe."""
    totals: deque = field(default_factory=lambda: deque(maxlen=30))
    active: dict[str, Window] = field(default_factory=dict)

    def _close(self, key):
        window = self.active.pop(key, None)
        if window and window.complete and window.count:
            self.totals.append(window.total)

    def observe(self, event: NormalizedEvent, at: datetime, login, value: float | None):
        # Close elapsed windows in event time even when the next event is hours later.
        expired = [(w.start, key) for key, w in self.active.items() if at-w.start > WINDOW]
        for _, key in sorted(expired):
            self._close(key)

        key = event.session_id
        if event.event_type == "LOGOUT":
            self._close(key)
            return None
        if event.event_type == "LOGIN":
            # A reused identifier or failed re-login invalidates an unfinished window.
            self.active.pop(key, None)
            if not login or event.success is not True or not (event.device_id or "").strip():
                return None
            _, device, fresh, rare, method, _ = login
            identity = None
            if fresh and method == "password":
                identity = "new_device_password"
            elif fresh and rare:
                identity = "new_device_unusual_hour"
            typical = threshold = None
            if len(self.totals) >= 5:
                typical = median(self.totals)
                mad = median(abs(x-typical) for x in self.totals)
                threshold = max(3*typical, typical+4*1.4826*mad)
            self.active[key] = Window(at, device, identity, len(self.totals), typical, threshold)
            return None

        w = self.active.get(key)
        if not w:
            return None
        if event.event_type == "DEVICE_CHANGE" or (
                event.device_id is not None and event.device_id != w.device):
            # A new observed device needs its own successful login.
            self.active.pop(key)
            return None
        if event.event_type == "PASSWORD_CHANGE":
            if event.success is True and event.device_id == w.device:
                w.changed, w.after_count, w.after_total = at, 0, 0
            return None
        if event.event_type != "ORDER" or event.success is False:
            return None
        if not value or event.device_id != w.device:
            w.complete = False
            return None
        w.count += 1
        w.total += value
        if w.changed is not None:
            w.after_count += 1
            w.after_total += value
        # Missing evidence cannot establish a complete historical comparison.
        if not w.complete:
            return None
        changed_only = w.changed is not None and not w.identity
        count, amount = (w.after_count, w.after_total) if changed_only else (w.count, w.total)
        identity = w.identity or ("password_change" if changed_only else None)
        enough = w.threshold is not None
        volume = enough and w.count >= 2 and w.total >= w.threshold
        signal = bool(identity and enough and count >= 2 and amount >= w.threshold)
        return dict(version=VERSION, elapsed_seconds=(at-w.start).total_seconds(),
                    prior_windows=w.prior, median_value=w.typical, threshold=w.threshold,
                    order_count=w.count, submitted_value=w.total, identity=identity,
                    qualifying_orders=count, qualifying_value=amount,
                    volume_signal=volume, sequence_signal=signal)

    def dump(self):
        return {"version": VERSION, "totals": list(self.totals),
                "active": {k: asdict(v) for k, v in self.active.items()}}

    @classmethod
    def load(cls, data):
        obj = cls()
        if data is None:  # Previously saved profiles have no verified session totals.
            return obj
        if data["version"] != VERSION:
            raise ValueError("Unsupported session checkpoint")
        obj.totals.extend(data["totals"])
        for key, fields in data["active"].items():
            window = Window(**fields)
            window.start = datetime.fromisoformat(fields["start"])
            if fields["changed"] is not None:
                window.changed = datetime.fromisoformat(fields["changed"])
            obj.active[key] = window
        return obj
