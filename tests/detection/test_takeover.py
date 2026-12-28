from datetime import datetime, timedelta, timezone

import pytest

from threat_detection.detection.context_review import review_context
from threat_detection.detection.takeover import TakeoverHistory
from threat_detection.ingestion.schema import IndependentCheck, NormalizedEvent


START = datetime(2026, 1, 6, 4, tzinfo=timezone.utc)


def event(kind, t, device="usual", session="s", **fields):
    return NormalizedEvent(event_id=f"{session}-{kind}-{t}", account_id="customer",
                           timestamp=(START + timedelta(seconds=t)).isoformat(),
                           session_id=session, device_id=device, event_type=kind, **fields)


def history(n=5):
    detector = TakeoverHistory()
    for k in range(n):
        detector.observe(event("LOGIN", k*3, success=True))
        detector.observe(event("ORDER", k*3+1, order_value=1000))
        detector.observe(event("LOGOUT", k*3+2))
    return detector


def test_small_orders_accumulate_against_a_frozen_reference():
    detector = history()
    detector.observe(event("LOGIN", 20, success=True))
    orders = [detector.observe(event("ORDER", t, order_value=1000)) for t in (21, 22, 23)]
    assert orders[0].priority == 0 < orders[1].priority < orders[2].priority
    assert orders[2].submitted == 3000
    assert all(e.typical_total == e.typical_peak == 1000 for e in orders)
    assert "Gross submitted" in orders[2].explanation


def test_new_phone_can_belong_to_either_actor_and_notice_has_no_weight():
    def score(notice, amount, device):
        detector = history()
        detector.observe(event("LOGIN", 20, device, success=True, auth_method="mfa",
                               broker={"access_path": "app", "device_notice_sent": notice}))
        return detector.observe(event("ORDER", 25, device, order_value=amount))

    assert score(True, 3000, "new") == score(False, 3000, "other")
    assert score(True, 1000, "new").priority < score(True, 3000, "new").priority
    assert score(None, 3000, None).device == "unknown"
    assert score(None, 3000, None).priority == score(True, 3000, "usual").priority > 0


def test_late_device_reply_does_not_change_order_evidence():
    detector = history()
    login = event("LOGIN", 20, "new", success=True)
    detector.observe(login)
    order = event("ORDER", 40, "new", order_value=4000)
    evidence = detector.observe(order)
    reply = IndependentCheck(account_id=login.account_id, session_id=login.session_id,
                             event_id=login.event_id, subject="device", subject_id="new",
                             outcome="confirmed", observed_at=START + timedelta(seconds=30),
                             available_at=START + timedelta(seconds=65))
    before, after = [review_context(login, [reply], START + timedelta(seconds=t),
                                    session_events=[order]) for t in (40, 65)]
    assert (before.status, after.status) == ("unavailable", "confirmed")
    assert before.gross_submitted == after.gross_submitted == evidence.submitted == 4000
    assert "Ownership unverified" in evidence.explanation


@pytest.mark.parametrize("n", [0, 1])
def test_insufficient_history_abstains(n):
    detector = history(n)
    detector.observe(event("LOGIN", 20, success=True))
    assert detector.observe(event("ORDER", 30, order_value=20000)) is None


def test_failed_relogin_and_missing_value_invalidate_current_window():
    detector = history()
    detector.observe(event("LOGIN", 20, success=True))
    detector.observe(event("LOGIN", 21, success=False))
    assert detector.observe(event("ORDER", 22, order_value=1000)) is None
    detector.observe(event("LOGIN", 23, success=True))
    assert detector.observe(event("ORDER", 24, price=250, quantity=4)).amount == 1000
    assert detector.observe(event("ORDER", 25)) is None
    assert detector.observe(event("ORDER", 26, order_value=9000)) is None
    detector.observe(event("LOGOUT", 27))
    assert len(detector.accounts["customer"].closed) == 5


def test_parallel_sessions_do_not_rewrite_reference_or_share_orders():
    detector = history()
    detector.observe(event("LOGIN", 20, success=True))
    detector.observe(event("LOGIN", 21, session="parallel", success=True))
    detector.observe(event("ORDER", 22, session="parallel", order_value=3000))
    detector.observe(event("LOGOUT", 23, session="parallel"))
    result = detector.observe(event("ORDER", 24, order_value=700))
    assert result.prior_sessions == 5 and result.submitted == 700
    assert detector.observe(event("ORDER", 25, "changed", order_value=4000)) is None


def test_opening_boundary_and_out_of_order():
    detector = history()
    detector.observe(event("LOGIN", 20, success=True))
    assert detector.observe(event("ORDER", 620, order_value=5000))
    assert detector.observe(event("ORDER", 621, order_value=6000)) is None
    with pytest.raises(ValueError, match="Out-of-order"):
        detector.observe(event("LOGOUT", 619))


@pytest.mark.parametrize("kind", ["API_REQUEST", "CANCEL_ORDER"])
def test_non_order_events_cannot_trigger_or_change_amounts(kind):
    detector = history()
    detector.observe(event("LOGIN", 20, success=True))
    assert detector.observe(event(kind, 21)) is None
    assert detector.observe(event("ORDER", 22, order_value=1000)).submitted == 1000
