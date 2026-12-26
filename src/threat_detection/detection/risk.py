"""Streaming assessment and observable policy context for analyst review."""

from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from threading import Lock
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from threat_detection.detection.review import Decision, ReviewExperiment
from threat_detection.features.behaviour import Evidence
from threat_detection.ingestion.schema import NormalizedEvent

POLICY = "review-5.1"
MODEL = "synthetic-forest-107-208-v1"


class Confirmation(BaseModel):
    """Operator supplied, scoped to a single account, session and device."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    reference: str = Field(min_length=1, max_length=100)
    account_id: str = Field(min_length=1)
    session_id: str = Field(min_length=1)
    device_id: str = Field(min_length=1)
    valid_from: AwareDatetime
    valid_until: AwareDatetime
    kind: Literal["automation", "replacement"]
    max_cancels_per_minute: int | None = Field(None, gt=0, lt=100)
    max_order_value: float | None = Field(None, gt=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def check_scope(self):
        if self.valid_until <= self.valid_from:
            raise ValueError("Invalid confirmation interval")
        if ((self.kind == "automation") != (self.max_cancels_per_minute is not None)
                or (self.kind == "replacement") != (self.max_order_value is not None)):
            raise ValueError("Specify exactly the bound for the confirmation kind")
        return self

    def covers(self, event, item):
        if (event.account_id, event.session_id, event.device_id) != (
            self.account_id, self.session_id, self.device_id
        ):
            return False
        if not self.valid_from <= datetime.fromisoformat(event.timestamp) < self.valid_until:
            return False
        if item.related_at is None or not self.valid_from <= item.related_at < self.valid_until:
            return False
        if self.kind == "automation":
            return (item.kind == "CANCEL_ORDER" and item.same_device
                    and item.matched <= self.max_cancels_per_minute)
        return (item.kind == "ORDER" and item.method == "mfa" and item.fresh
                and item.value <= self.max_order_value)


@dataclass(frozen=True)
class Assessment:
    risk_score: float
    baseline_score: float
    pattern: str | None
    explanation: str
    confidence: str
    reason: str
    confirmation: str | None
    policy: str = POLICY
    model: str = MODEL

    @property
    def review(self):
        return self.risk_score >= 50


def assess(event: NormalizedEvent, item: Evidence | None, baseline: Decision,
           confirmations: tuple[Confirmation, ...] = ()) -> Assessment:
    """Keep the original score for audit, even when context changes priority."""
    if not item:
        reason = {
            "ORDER": "Order value unavailable",
            "CANCEL_ORDER": "No recent matching order in this session",
            "LOGIN": {True: "Successful login. Awaiting session activity",
                      False: "Failed login. No successful session established",
                      None: "Login outcome unavailable"}[event.success],
        }.get(event.event_type, "Context recorded")
        return Assessment(0, 0, None, reason, "limited", "context", None)

    score = baseline.score
    detail = baseline.explanation or f"{item.detail}. {item.context}"
    reason = "behaviour"
    confidence = "moderate"
    if item.limited or (item.kind == "ORDER" and not event.device_id):
        confidence = "limited"
    if item.kind == "API_REQUEST":
        # Avoid escalating a single ordinary minute on an unestablished client.
        if item.limited and item.fast < 6 and item.requests < 20 and score >= 50:
            score, reason = 45, "limited_client"
            detail += ". Limited history and no concentrated burst"
    elif item.kind == "ORDER":
        if score < 50 and item.fresh and item.remote_hour and item.method == "password":
            score, reason = 55, "identity_change"
            detail += ". Password login at least two hourly bins from prior login hours, followed by an order"
        elif (score < 50 and not event.device_id and item.rare and item.ratio >= 5
              and item.method == "password"):
            score, reason = 55, "unusual_value"
            detail += ". Large relative order after an unusual password login. Verify the device"
    elif item.kind == "CANCEL_ORDER":
        confidence = "limited"
        if item.rapid_cycle and score < 50:
            score, reason = 55, "rapid_cancellations"
            detail += ". Four matched cancellations within 20 seconds"
    reference = None
    if score >= 50 and item.kind in ("ORDER", "CANCEL_ORDER"):
        grant = next((c for c in confirmations if c.covers(event, item)), None)
        if grant:
            reference = grant.reference
            reason, score = "confirmed_" + grant.kind, 35
            detail = detail.replace(". Automation permission unknown", "")
            detail += f". Within confirmed {grant.kind} scope ({reference})"
        elif item.kind == "ORDER" and item.method == "mfa":
            detail += ". MFA alone cannot confirm an approved device replacement"
    return Assessment(score, baseline.score, item.pattern if score >= 50 else None,
                      detail, confidence, reason, reference)


def build_model() -> ReviewExperiment:
    """Rebuild once per process from the two clean Phase 4 presets."""
    from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

    sources = [BrokerageEventSource(PRESETS[key]) for key in ("train", "calibration")]
    if any(s.plan for s in sources):
        raise ValueError("Clean model inputs required")
    model = ReviewExperiment()
    model.fit(*(list(s.observations()) for s in sources), forest_only=True)
    return model


_model_lock = Lock()


@lru_cache(maxsize=1)
def _shared_model():
    return build_model()


def shared_model():
    with _model_lock:
        return _shared_model()
