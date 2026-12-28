"""Order-specific statements, outside scoring and case decisions."""
from datetime import datetime
import json
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from threat_detection.ingestion.schema import NormalizedEvent


class OrderReply(BaseModel):
    """The independent provider attests to a response about this exact submission."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    reference: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
    order: NormalizedEvent
    channel: Literal["registered_callback", "separate_app"]
    outcome: Literal["confirmed", "disputed", "inconclusive"]
    observed_at: AwareDatetime

    @model_validator(mode="after")
    def require_specific_order(self):
        e = self.order
        if (e.event_type != "ORDER" or e.success is False or not (e.symbol or "").strip()
                or not e.order_type or not (e.order_value or (e.quantity and e.price))):
            raise ValueError("Expected a submitted order with instrument, side and value")
        if datetime.fromisoformat(e.timestamp) > self.observed_at:
            raise ValueError("Response precedes the order")
        return self


def describe(replies, as_of: datetime):
    """Project only statements received and observed by the requested instant."""
    visible = [dict(row) for row in replies
               if datetime.fromisoformat(row["observed_at"]) <=
               datetime.fromisoformat(row["received_at"]) <= as_of]
    outcomes = {row["outcome"] for row in visible}
    if "disputed" in outcomes:
        status = "conflicting" if "confirmed" in outcomes else "disputed"
    elif "confirmed" in outcomes:
        status = "confirmed"
    else:
        status = "inconclusive" if outcomes else "unavailable"
    terms = None
    for row in visible:
        terms = json.loads(row.pop("terms"))
    return dict(status=status, needs_review="disputed" in outcomes, responses=visible, terms=terms)
