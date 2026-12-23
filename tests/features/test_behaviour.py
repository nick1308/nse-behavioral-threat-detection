"""Phase 4 features must use only prior activity and the current observation."""

from datetime import datetime, timedelta, timezone
from math import log1p

import pytest

from threat_detection.features.behaviour import BehaviourHistory
from threat_detection.ingestion.schema import NormalizedEvent


START = datetime(2025, 11, 3, 10, tzinfo=timezone(timedelta(hours=5, minutes=30)))
DAY = 86400


def event(kind, seconds, *, account="A", session="s", device="phone",
          identifier=None, precision="milliseconds", **fields):
    return NormalizedEvent(
        account_id=account,
        session_id=session,
        device_id=device,
        event_id=identifier or f"{kind}-{seconds}",
        event_type=kind,
        timestamp=(START + timedelta(seconds=seconds)).isoformat(timespec=precision),
        **fields,
    )


def order(seconds, value=100, symbol="TCS", **fields):
    return event("ORDER", seconds, order_value=value, symbol=symbol, **fields)


def test_account_median_precedes_current_order_and_skips_unpriced_submissions():
    history = BehaviourHistory()
    assert history.observe(order(0, None, price=45, quantity=2)).personal == 0
    assert history.observe(order(1, None, price=200)) is None
    history.observe(order(2, 100))
    assert history.observe(order(3, 110)).personal == 0
    evidence = history.observe(order(4, 300))
    assert "INR 100.00 median" in evidence.detail
    assert "3 account observations" in evidence.detail
    assert evidence.personal == pytest.approx(2)
    assert evidence.correlated == 0
    assert "INR 105.00 median" in history.observe(order(5)).detail


def test_peer_backoff_requires_ten_other_accounts_on_the_same_instrument():
    history = BehaviourHistory()
    for i in range(9):
        history.observe(order(i, 100, account=f"peer{i}"))
    history.observe(order(10, 5000, "INFY", account="unrelated"))
    for i in range(11, 21):
        history.observe(order(i, 900, account="peer0"))
    history.observe(order(21, 200))
    assert "insufficient history" in history.observe(order(22, 200)).detail
    history.observe(order(23, 100, account="peer9"))
    backed_off = history.observe(order(24, 300))
    assert "10 same-instrument peers" in backed_off.detail
    assert "INR 100.00 median" in backed_off.detail
    assert backed_off.personal == pytest.approx(2)
    personal = history.observe(order(25, 300))
    assert "INR 200.00 median" in personal.detail
    assert "3 account observations" in personal.detail


@pytest.mark.parametrize("change", [
    "matching", "failed", "logged_out", "other_session", "other_device", "expired",
])
def test_order_context_requires_recent_successful_login_in_matching_session(change):
    history = BehaviourHistory()
    for i in range(3):
        history.observe(event("LOGIN", i * DAY, success=True))
        history.observe(order(i * DAY + 1))
    at = 3 * DAY + 3 * 3600
    history.observe(event("LOGIN", at, success=change != "failed", device="tablet"))
    if change == "logged_out":
        history.observe(event("LOGOUT", at + 1, device="tablet"))
    result = history.observe(order(
        at + (301 if change == "expired" else 300), 500,
        device="phone" if change == "other_device" else "tablet",
        session="second" if change == "other_session" else "s",
    ))
    assert result.personal > 0
    if change == "matching":
        assert result.correlated > 0
        assert "Unseen device" in result.context and "rare" in result.context
    else:
        assert result.correlated == 0
        assert "No matching recent login" in result.context


def request(t, client="one", status=200, **fields):
    return event("API_REQUEST", t, client_id=client, status_code=status,
                 endpoint="/quotes", **fields)


def test_request_peaks_exclude_current_day_and_other_clients_and_accounts():
    history = BehaviourHistory()
    for day, peak in enumerate((6, 7, 8, 15)):
        for i in range(peak):
            history.observe(request(day * DAY + i))
    for i in range(16):
        result = history.observe(request(4 * DAY + i))
    assert "prior daily peak p75 8" in result.detail
    assert result.personal == pytest.approx(1)
    for row in (request(4 * DAY + 16, client="two"), request(4 * DAY + 17, account="B")):
        independent = history.observe(row)
        assert "limited client history" in independent.detail
        assert independent.personal == independent.correlated == 0


def test_request_windows_exclude_exact_boundary_and_count_recent_errors():
    history = BehaviourHistory()
    for t in (0, 0.001, 50, 50.001, 60):
        result = history.observe(request(t))
    assert "4 requests in 60s, 2 in 10s" in result.detail
    for i in range(8):
        normal = history.observe(request(100 + i, client="normal"))
        errors = history.observe(request(100 + i, client="errors", identifier=f"error-{i}",
                                         status=503 if i % 2 else 200))
    assert normal.personal == errors.personal > 0
    assert errors.correlated == pytest.approx(normal.correlated / 4)
    assert errors.degraded_service and not normal.degraded_service
    assert "4 server errors" in errors.context


def test_server_error_context_does_not_hide_a_sustained_burst_or_count_client_errors():
    history = BehaviourHistory()
    for i in range(60):
        retry = history.observe(request(i / 10, client="retries", identifier=f"retry-{i}",
                                        status=503 if i % 2 else 200))
        denied = history.observe(request(i / 10, client="denied", status=403))
    assert retry.degraded_service and retry.correlated > 2
    assert not denied.degraded_service and denied.correlated > retry.correlated


def cancel(t, original, **fields):
    return event("CANCEL_ORDER", t, original_order_id=original, **fields)


@pytest.mark.parametrize("coarse", ["neither", "order", "cancel"])
def test_cancel_timing_requires_precision_on_both_observations(coarse):
    history = BehaviourHistory()
    for i in range(4):
        history.observe(order(2 * i, identifier=str(i),
                              precision="seconds" if coarse == "order" else "milliseconds"))
        result = history.observe(cancel(
            2 * i + 1, str(i), time_since_order_ms=1000,
            precision="seconds" if coarse == "cancel" else "milliseconds",
        ))
    assert result.personal == 1
    if coarse == "neither":
        assert result.correlated == 1
        assert "0.0 ms" in result.context
    else:
        assert result.correlated < result.personal
        assert "unavailable" in result.context


def test_cancel_matches_once_per_session_and_expires_on_logout_and_timeout():
    history = BehaviourHistory()
    history.observe(order(0, identifier="o1"))
    assert history.observe(cancel(1, "o1", session="wrong")) is None
    assert history.observe(cancel(2, "o1", account="B")) is None
    assert history.observe(cancel(30, "o1")).vector[-2] == pytest.approx(log1p(1))
    assert history.observe(cancel(30.1, "o1")) is None
    history.observe(order(31, identifier="o2"))
    history.observe(event("LOGOUT", 32))
    assert history.observe(cancel(33, "o2")) is None
    history.observe(order(34, identifier="o3"))
    assert history.observe(cancel(35, "o3")).vector[-2] == pytest.approx(log1p(1))
    history.observe(order(36, identifier="o4"))
    assert history.observe(cancel(66.001, "o4")) is None
    history.observe(order(94, identifier="o5"))
    assert history.observe(cancel(95, "o5")).vector[-2] == pytest.approx(log1p(1))


def test_duplicate_and_late_events_leave_history_unchanged():
    history = BehaviourHistory()
    first = request(1, identifier="first")
    history.observe(first)
    assert history.observe(first) is None
    with pytest.raises(ValueError, match="Out-of-order"):
        history.observe(request(0, identifier="retry"))
    corrected = history.observe(request(1, identifier="retry"))
    assert "2 requests in 60s" in corrected.detail
    independent = history.observe(request(1, account="B", identifier="first"))
    assert independent.vector[9] == pytest.approx(log1p(1))


def test_out_of_order_peer_queries_cannot_consume_future_orders():
    history = BehaviourHistory()
    for i in range(10):
        history.observe(order(i, account=f"peer{i}"))
    with pytest.raises(ValueError, match="Out-of-order"):
        history.observe(order(8, 300, identifier="retry"))
    corrected = history.observe(order(10, 300, identifier="retry"))
    assert "10 same-instrument peers" in corrected.detail
