from datetime import datetime, timedelta, timezone
from dataclasses import replace

import pytest
from pydantic import ValidationError

from threat_detection.detection.review import Decision, ReviewExperiment
from threat_detection.detection.risk import Confirmation, assess
from threat_detection.features.behaviour import BehaviourHistory, Evidence
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
BASE = Decision(78, "automated_trading", "Regular cancellations. Automation permission unknown")


def event(kind="CANCEL_ORDER", **changes):
    data = dict(event_type=kind, event_id="1", account_id="A", session_id="S", device_id="d",
                timestamp=START.isoformat())
    return NormalizedEvent(**{**data, **changes})


def confirmation(**changes):
    data = dict(reference="test-1", account_id="A", session_id="S", device_id="d",
                valid_from=START, valid_until=START + timedelta(hours=1),
                kind="automation", max_cancels_per_minute=5)
    return Confirmation(**{**data, **changes})


def cancellation():
    return Evidence("CANCEL_ORDER", (), 1, 1, "automated_trading", "Four", "", matched=4,
                    same_device=True, related_at=START)


@pytest.mark.parametrize("change", [
    {"session_id": "other"}, {"account_id": "other"}, {"device_id": "other"},
    {"device_id": None}, {"timestamp": (START - timedelta(seconds=1)).isoformat()},
    {"timestamp": (START + timedelta(hours=1)).isoformat()},
])
def test_evidence_cannot_clear_another_session_or_time(change):
    result = assess(event(**change), cancellation(), BASE, (confirmation(),))
    assert result.review and result.confirmation is None


def test_authorisation_has_a_bound_and_preserves_the_original_score():
    grant = confirmation()
    normal = assess(event(), cancellation(), BASE, (grant,))
    assert not normal.review and normal.baseline_score == 78
    assert normal.confirmation == "test-1" and "unknown" not in normal.explanation
    excessive = assess(event(), replace(cancellation(), matched=6), BASE, (grant,))
    assert excessive.review
    for changes in ({"same_device": False}, {"related_at": START-timedelta(seconds=1)}):
        assert assess(event(), replace(cancellation(), **changes), BASE, (grant,)).review
    with pytest.raises(ValidationError):
        confirmation(max_order_value=1)
    with pytest.raises(ValidationError):
        confirmation(valid_until=START)


def test_mfa_is_insufficient_without_independent_confirmation():
    order = event("ORDER")
    grant = confirmation(kind="replacement", max_cancels_per_minute=None, max_order_value=1000)
    item = Evidence("ORDER", (), 1, 1, "account_takeover", "Order", "",
                    fresh=True, method="mfa", value=999, related_at=START)
    assert assess(order, item, BASE).review
    assert not assess(order, item, BASE, (grant,)).review
    assert assess(order, replace(item, value=1001), BASE, (grant,)).review
    assert assess(order, replace(item, method="password"), BASE, (grant,)).review
    assert assess(order, replace(item, related_at=START-timedelta(seconds=5)), BASE, (grant,)).review
    assert assess(order, item, BASE, (confirmation(),)).review


def test_identity_route_handles_small_order_and_missing_device_conservatively():
    item = Evidence("ORDER", (), 0, 0, "account_takeover", "Small order", "",
                    fresh=True, method="password", remote_hour=True, rare=True)
    quiet = Decision(0, None, "")
    assert assess(event("ORDER"), item, quiet).reason == "identity_change"
    assert not assess(event("ORDER"), replace(item, remote_hour=False), quiet).review
    absent = replace(item, fresh=False, ratio=6)
    assert assess(event("ORDER", device_id=None), absent, quiet).reason == "unusual_value"
    assert not assess(event("ORDER", device_id=None), replace(absent, ratio=1), quiet).review


def test_burst_or_sustained_volume_still_routes_new_clients_to_review():
    item = Evidence("API_REQUEST", (), 1, 1, "api_abuse", "Requests", "",
                    limited=True, requests=13, fast=3)
    api = event("API_REQUEST")
    assert not assess(api, item, BASE, (confirmation(),)).review
    for change in ({"fast": 7}, {"requests": 21}, {"limited": False}):
        assert assess(api, replace(item, **change), BASE).review


def test_streaming_policy_preserves_batch_baseline_even_at_chunk_boundaries():
    def observations(key):
        config = replace(PRESETS[key], accounts=8)
        return list(BrokerageEventSource(config).observations())

    train, calibration = observations("train"), observations("calibration")
    reference, model = ReviewExperiment(), ReviewExperiment()
    reference.fit(train, calibration)
    model.fit(train, calibration, forest_only=True)
    stream = list(BrokerageEventSource(PRESETS["development"]).observations())
    expected = reference.score(stream)["with_forest"]
    history = BehaviourHistory()
    features = [history.observe(e) for e in stream]
    actual = []
    for start in range(0, len(stream), 512):
        actual.extend(model.score_evidence(features[start:start+512])["with_forest"])
    assert actual == expected
    for i in range(0, len(stream), 137):
        assert model.score_evidence([features[i]])["with_forest"] == [expected[i]]
