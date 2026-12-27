"""Versioned, JSON-only checkpoints for a single account's behaviour."""

import json
from collections import Counter, deque
from datetime import date, datetime

from .behaviour import _Account, _Client
from .session import SessionHistory


def encode(state: _Account) -> str:
    data = {
        "version": 1,
        "sessions": state.sessions.dump(),
        "orders": list(state.orders),
        "recent_value": state.recent_value,
        "devices": sorted(state.devices),
        "hours": list(state.hours.items()),
        "logins": state.logins,
        "submitted": [[session, order, *entry] for (session, order), entry in state.submitted.items()],
        "cancels": {key: list(window) for key, window in state.cancels.items()},
        "clients": [[key, list(client.recent), list(client.peaks), client.day, client.peak]
                    for key, client in state.clients.items()],
    }
    return json.dumps(data, default=lambda value: value.isoformat(), allow_nan=False, separators=(",", ":"))


def decode(blob: str) -> _Account:
    data = json.loads(blob)
    if data["version"] != 1:
        raise ValueError("Unsupported behavioural checkpoint")
    state = _Account()
    state.sessions = SessionHistory.load(data.get("sessions"))
    state.orders.extend(data["orders"])
    state.recent_value = data["recent_value"]
    state.devices.update(data["devices"])
    state.hours = Counter(dict(data["hours"]))
    parse = datetime.fromisoformat
    state.logins = {key: (parse(entry[0]), *entry[1:]) for key, entry in data["logins"].items()}
    # Earlier checkpoints did not retain the submitting device. Treat it as unknown.
    state.submitted = {(session, order): (parse(at), fine, device[0] if device else None)
                       for session, order, at, fine, *device in data["submitted"]}
    for key, window in data["cancels"].items():
        state.cancels[key] = deque(((parse(t), delay) for t, delay in window), maxlen=100)
    for key, requests, peaks, day, peak in data["clients"]:
        client = _Client(day=date.fromisoformat(day), peak=peak)
        client.recent.extend((parse(t), endpoint, code) for t, endpoint, code in requests)
        client.peaks.extend(peaks)
        state.clients[key] = client
    return state
