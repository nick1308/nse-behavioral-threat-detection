from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from threat_detection.detection.context_review import review_context
from threat_detection.ingestion.schema import IndependentCheck, NormalizedEvent


NOW = datetime(2026, 1, 6, 5, tzinfo=timezone.utc)
LATER = NOW + timedelta(seconds=30)


def event(kind, key, **fields):
    return NormalizedEvent(event_type=kind, event_id=key, timestamp=NOW.isoformat(),
                           account_id="acct", session_id="session", **fields)


def check(subject, outcome="confirmed"):
    return IndependentCheck(account_id="acct", session_id="session", event_id="start",
                            observed_at=NOW, available_at=LATER, subject=subject,
                            subject_id="ref", outcome=outcome)


LOGIN = event("LOGIN", "start", device_id="ref", success=True)
ORDERS = [event("ORDER", str(i), order_value=600.10) for i in range(2)]


def test_delayed_or_wrong_device_reply_cannot_erase_cumulative_submissions():
    reply = check("device")
    before = review_context(LOGIN, [reply], NOW, session_events=ORDERS)
    after = review_context(LOGIN, [reply], LATER, session_events=ORDERS)
    assert before.status == "unavailable" and after.status == "confirmed"
    assert before.gross_submitted == after.gross_submitted == Decimal("1200.20")
    assert "separately" in after.explanation
    conflict = review_context(LOGIN, [reply, check("device", "disputed")], LATER, session_events=ORDERS)
    assert conflict.status == "conflicting" and conflict.gross_submitted == after.gross_submitted


@pytest.mark.parametrize("anchor,subject", [
    (event("API_REQUEST", "start", client_id="ref"), "api_client"),
    (event("ORDER", "start", client_id="c", broker={"access_path": "api", "strategy_ref": "ref"}),
     "strategy"),
])
def test_scoped_confirmation_never_implies_authority(anchor, subject):
    result = review_context(anchor, [check(subject)], LATER)
    assert result.subject == subject and result.status == "confirmed"
    assert "only" in result.explanation and result.gross_submitted is None
    wrong = check(subject).model_copy(update={"event_id": "other"})
    assert review_context(anchor, [wrong], LATER).status == "unavailable"


def test_no_understated_total_for_missing_or_invalid_prefix():
    unknown = event("ORDER", "unknown")
    assert review_context(LOGIN, [], NOW).gross_submitted is None
    assert review_context(LOGIN, [], NOW, session_events=[unknown]).gross_submitted is None
    for events in ([LOGIN], ORDERS * 2, [event("LOGOUT", "end"), unknown],
                   [unknown.model_copy(update={"session_id": "other"})],
                   [unknown.model_copy(update={"timestamp": LATER.isoformat()})]):
        with pytest.raises(ValueError):
            review_context(LOGIN, [], NOW, session_events=events)
