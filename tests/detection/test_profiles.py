from datetime import datetime, timedelta, timezone

import pytest

from threat_detection.detection.profiles import Profiles
from threat_detection.ingestion.schema import NormalizedEvent


def event(kind, second, **fields):
    at = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=second)
    return NormalizedEvent(timestamp=at.isoformat(), event_type=kind,
                           **dict({"account_id": "a", "session_id": "s",
                                   "event_id": f"{kind}-{second}"}, **fields))


def history():
    detector = Profiles()
    for i in range(5):
        detector.observe(event("LOGIN", 3*i, success=True, device_id="known"))
        detector.observe(event("ORDER", 3*i+1, order_value=100))
        detector.observe(event("LOGOUT", 3*i+2))
    return detector


def test_reference_uses_only_completed_sessions():
    detector = history()
    detector.observe(event("LOGIN", 20, success=True, device_id="known"))
    first = detector.observe(event("ORDER", 21, order_value=400))
    later = detector.observe(event("ORDER", 22, order_value=400))
    assert first == later and first.strength > 0
    assert "100.00" in first.explanation
    assert detector.observe(event("ORDER", 23, account_id="b", order_value=400)) is None
    with pytest.raises(ValueError, match="Out-of-order"):
        detector.observe(event("LOGOUT", 19))


def test_identical_phone_change_gets_identical_result_regardless_of_notice():
    def score(device, notice, amount):
        detector = history()
        detector.observe(event("LOGIN", 20, device_id=device, success=True, auth_method="mfa",
                               broker={"access_path": "app", "device_notice_sent": notice}))
        return detector.observe(event("ORDER", 21, order_value=amount))
    assert score("new", True, 300) == score("new", False, 300)
    assert score("new", False, 100).strength < score("new", False, 300).strength
    assert "unknown" in score(None, None, 300).explanation
    assert score(None, None, 300).strength == score("known", False, 300).strength


def test_no_order_inference_from_failed_or_cold_login():
    detector = history()
    detector.observe(event("LOGIN", 20, success=False))
    assert detector.observe(event("ORDER", 21, order_value=800)) is None
    detector.observe(event("LOGIN", 22, account_id="new", success=True))
    assert detector.observe(event("ORDER", 23, account_id="new", order_value=800)) is None


def call(second, retry=None, **changes):
    args = dict(client_id="c", method="GET", endpoint="/positions", status_code=200,
                broker={"access_path": "api", "retry_of": retry})
    return event("API_REQUEST", second, **{**args, **changes})


@pytest.mark.parametrize("changes", [{"account_id": "b"}, {"session_id": "s2"},
                                    {"client_id": "other"}, {"endpoint": "/quotes"},
                                    {"method": "POST"}])
def test_retry_evidence_requires_matching_operation(changes):
    detector = Profiles()
    detector.observe(call(0, status_code=503))
    assert detector.observe(call(1, "API_REQUEST-0", **changes)).vector[2] == 0


def test_recovery_is_partial_and_link_cannot_be_reused():
    detector = Profiles()
    detector.observe(call(0, status_code=503))
    retry = detector.observe(call(1, "API_REQUEST-0"))
    assert retry.vector == (2, 1, 1, 0, 2)
    assert detector.observe(call(2, "API_REQUEST-0")).vector == (3, 1, 1, 0, 3)
    assert detector.observe(call(10)).vector == (4, 1, 1, 0, 3)
    throttled = Profiles()
    throttled.observe(call(0, status_code=429))
    other = throttled.observe(call(1, "API_REQUEST-0"))
    assert other.vector == (2, 0, 0, 1, 2) and other.strength > retry.strength > 0


def test_retry_expiry():
    detector = Profiles()
    detector.observe(call(0, status_code=503))
    assert detector.observe(call(61, "API_REQUEST-0")).vector == (1, 0, 0, 0, 1)


def test_sustained_activity_and_failure_chains():
    normal, outage = Profiles(), Profiles()
    for i in range(18):
        first = normal.observe(call(i * 2))
        failure = outage.observe(call(i * 2, f"API_REQUEST-{2*i-2}" if i else None, status_code=503))
        if i == 4:
            early = first.strength
    assert first.strength > early
    assert first.strength > failure.strength > 0


def cycle(detector, i, lifetime, declared=None):
    broker = {"access_path": "api", "strategy_ref": declared}
    detector.observe(event("ORDER", i, client_id="c", broker=broker))
    return detector.observe(event("CANCEL_ORDER", i+lifetime, original_order_id=f"ORDER-{i}",
                                  client_id="c", broker=broker, time_since_order_ms=7))


def test_cancellation_is_linked_once_and_uses_observed_clock():
    detector = Profiles()
    assert cycle(detector, 0, 1) is None
    assert detector.observe(event("CANCEL_ORDER", 2, original_order_id="ORDER-0", client_id="c")) is None
    detector.observe(event("ORDER", 3, client_id="c"))
    assert detector.observe(event("CANCEL_ORDER", 4, original_order_id="ORDER-3", client_id="x")) is None
    assert cycle(detector, 5, 1).vector == (2, 2/3, 1, 0)
    assert cycle(detector, 65, 1) is None


def test_declaration_is_not_authority_and_seconds_do_not_imply_precision():
    def score(declaration, lifetimes):
        detector = Profiles()
        for i, delay in enumerate(lifetimes):
            signal = cycle(detector, 4*i, delay, declaration)
        return signal
    regular = [.73, .71, .72, .75]
    assert score("algo", regular) == score(None, regular)
    assert score(None, regular).strength > score(None, [.1, 1.1, 2.6, 3.4]).strength
    assert score(None, [0, 1, 2, 3]).vector[-1] == 0
