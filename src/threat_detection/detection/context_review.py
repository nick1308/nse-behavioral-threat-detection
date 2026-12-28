"""Analyst context for one observed subject. This layer cannot lower a priority."""
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Iterable

from threat_detection.ingestion.schema import IndependentCheck, NormalizedEvent


@dataclass(frozen=True)
class ContextReview:
    subject: str
    status: str
    explanation: str
    gross_submitted: Decimal | None = None


def review_context(anchor: NormalizedEvent, checks: Iterable[IndependentCheck], as_of: datetime,
                   *, session_events: Iterable[NormalizedEvent] | None = None) -> ContextReview:
    """Use a trusted source and a complete session prefix from the caller.

    The login is the anchor for device reviews. An API call or strategy
    order anchors only its own subject. No synthetic reply feed is required.
    """
    observed = datetime.fromisoformat(anchor.timestamp)
    if as_of < observed:
        raise ValueError("Observation unavailable")
    if anchor.event_type == "LOGIN" and anchor.success is True and anchor.device_id:
        subject = "device"
        detail = "Device only. Verify the orders separately."
    elif anchor.event_type == "API_REQUEST" and anchor.client_id:
        subject = "api_client"
        detail = "Client only. Check endpoint limits and service health."
    elif anchor.event_type == "ORDER" and anchor.broker and anchor.broker.strategy_ref and anchor.client_id:
        subject = "strategy"
        detail = "Strategy reference only. Check the mandate and applicable bounds."
    else:
        raise ValueError("No reviewable subject")
    outcomes = {c.outcome for c in checks if c.subject == subject and c.applies_to(anchor, as_of)}
    status = "unavailable"
    if outcomes:
        status = next(iter(outcomes)) if len(outcomes) == 1 else "conflicting"
    if subject != "device":
        return ContextReview(subject, status, detail)
    if session_events is None:
        return ContextReview(subject, status, detail + " Order history unavailable.")

    # Sum submitted notional, even if later cancelled. Never represent it as a fill or loss.
    gross = Decimal(0)
    complete = True
    closed = False
    seen = {anchor.event_id}
    for event in session_events:
        if (event.account_id, event.session_id) != (anchor.account_id, anchor.session_id):
            raise ValueError("Mixed session")
        at = datetime.fromisoformat(event.timestamp)
        if closed or at < observed or at > as_of or event.event_id in seen or event.event_type == "LOGIN":
            raise ValueError("Invalid session prefix")
        observed = at
        closed = event.event_type == "LOGOUT"
        seen.add(event.event_id)
        if event.event_type == "ORDER":
            if not event.order_value:
                complete = False
            else:
                gross += Decimal(str(event.order_value))
    if not complete:
        return ContextReview(subject, status, detail + " Incomplete order values.")
    return ContextReview(subject, status, detail + f" Gross submitted {gross:.2f}.", gross)
