import json
from datetime import datetime, timedelta, timezone

import pytest

from threat_detection.features.behaviour import _Account
from threat_detection.features.checkpoint import decode, encode
from threat_detection.features.session import SessionHistory
from threat_detection.ingestion.schema import NormalizedEvent

START = datetime(2026, 5, 4, 10, tzinfo=timezone.utc)


def send(history, second, kind="ORDER", amount=1500, session="s", device="d",
         success=True, fresh=True, rare=False, method="password"):
    at = START + timedelta(seconds=second)
    event = NormalizedEvent(event_id=f"{second}-{session}", account_id="a", session_id=session,
                            event_type=kind, device_id=device, timestamp=at.isoformat(), success=success,
                            auth_method=method if kind == "LOGIN" else None,
                            order_value=amount if kind == "ORDER" else None)
    login = (at, device, fresh, rare, method, False) if kind == "LOGIN" and success else None
    return history.observe(event, at, login, event.order_value)


def start(totals=(1000,)*5, **kwargs):
    history = SessionHistory()
    history.totals.extend(totals)
    send(history, 0, "LOGIN", **kwargs)
    return history


def test_cutoffs_expiry_and_gross_value():
    h = start()
    assert not send(h, 1)["volume_signal"]
    send(h, 2, "CANCEL_ORDER")
    send(h, 3, amount=3000, success=False)
    result = send(h, 600)
    assert result["submitted_value"] == result["threshold"] == 3000
    assert result["order_count"] == 2 and result["sequence_signal"]
    assert send(h, 600.001) is None
    assert h.totals[-1] == 3000 and not h.active


def test_history_uses_only_closed_windows_frozen_at_login():
    h = start([1000]*4)
    send(h, 1, session="s", amount=5000)
    send(h, 2, "LOGIN", session="b")
    send(h, 3, "LOGOUT", session="s")
    send(h, 4, session="b")
    before = send(h, 5, session="b")
    assert before["prior_windows"] == 4 and before["threshold"] is None
    assert not before["volume_signal"] and not before["sequence_signal"]
    send(h, 6, "LOGIN", session="c")
    after = send(h, 7, session="c", amount=5000)
    assert after["median_value"] == 1000 and after["prior_windows"] == 5
    assert not after["volume_signal"]  # one large order


def test_variable_history_and_rolling_capacity():
    h = start([100, 200, 1000, 1800, 1900])
    send(h, 1)
    evidence = send(h, 2)
    assert evidence["threshold"] == pytest.approx(1000+4*1.4826*800)
    assert not evidence["volume_signal"]
    send(h, 3, "LOGOUT")
    for i in range(35):
        send(h, 10+3*i, "LOGIN")
        send(h, 11+3*i, amount=i+1)
        send(h, 12+3*i, "LOGOUT")
    assert list(h.totals) == list(range(6, 36))


@pytest.mark.parametrize("kwargs", [{"success": False}, {"success": None}, {"device": None}, {"device": " "}])
def test_login_needs_success_and_device(kwargs):
    h = start(**kwargs)
    assert not h.active and send(h, 1) is None


@pytest.mark.parametrize("kind,kwargs", [
    ("LOGIN", {"success": False}), ("ORDER", {"device": "other"}),
    ("DEVICE_CHANGE", {}), ("ORDER", {"amount": None}), ("ORDER", {"device": None}),
])
def test_incomplete_or_broken_window_never_becomes_history(kind, kwargs):
    h = start()
    send(h, 1)
    send(h, 2, kind, **kwargs)
    assert send(h, 3) is None
    send(h, 4, "LOGOUT")
    assert len(h.totals) == 5


@pytest.mark.parametrize("fresh,rare,expected", [
    (True, False, None), (True, True, "new_device_unusual_hour"), (False, True, None),
])
def test_mfa_needs_new_device_and_rare_hour(fresh, rare, expected):
    h = start(method="mfa", rare=rare, fresh=fresh)
    send(h, 1)
    result = send(h, 2)
    assert result["volume_signal"] and result["identity"] == expected
    assert result["sequence_signal"] == bool(expected)


def test_password_change_only_counts_later_orders_in_same_session_across_restart():
    h = start(fresh=False)
    send(h, 1, amount=6000)
    send(h, 2, "PASSWORD_CHANGE", success=False)
    send(h, 3, "PASSWORD_CHANGE", session="b")
    send(h, 4, "PASSWORD_CHANGE", device=None)
    assert send(h, 5)["identity"] is None
    send(h, 6, "PASSWORD_CHANGE")
    h = decode(encode(_Account(sessions=h))).sessions
    first = send(h, 7, amount=3100)
    assert first["qualifying_orders"] == 1 and first["volume_signal"] and not first["sequence_signal"]
    send(h, 8, "PASSWORD_CHANGE")
    assert not send(h, 9)["sequence_signal"]
    result = send(h, 10)
    assert result["identity"] == "password_change" and result["sequence_signal"]
    assert result["qualifying_value"] == 3000 and result["submitted_value"] == 13600


def test_legacy_checkpoint_starts_empty_and_unknown_version_rejected():
    old = json.loads(encode(_Account()))
    del old["sessions"]
    assert decode(json.dumps(old)).sessions == SessionHistory()
    old["sessions"] = {"version": "future"}
    with pytest.raises(ValueError, match="session checkpoint"):
        decode(json.dumps(old))
