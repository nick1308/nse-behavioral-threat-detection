from dataclasses import replace
from datetime import timedelta
import json

import pytest
from pydantic import ValidationError

from threat_detection.evaluation.broker_study import describe
from threat_detection.ingestion.base import ConfiguredFieldMapAdapter
from threat_detection.ingestion.schema import IndependentCheck, NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import PRESETS, BrokerageEventSource, audit, export
from threat_detection.ingestion.simulation.scenarios import PAIRS


def payload(**changes):
    data = dict(account_id="a", session_id="s", event_id="2", event_type="API_REQUEST",
                client_id="c", timestamp="2026-01-01T10:00:00+05:30",
                broker={"access_path": "api", "retry_of": "1"})
    return data | changes


@pytest.mark.parametrize("changes", [
    {"broker": {"access_path": "app", "retry_of": "1"}},
    {"broker": {"access_path": "api", "retry_of": "2"}},
    {"broker": {"access_path": "api", "retry_of": " "}},
    {"broker": {"access_path": "api", "device_notice_sent": True}},
    {"broker": {"access_path": "api", "strategy_ref": "declared"}},
    {"broker": {"access_path": "api", "confirmed": True}},
    {"broker": {"access_path": "api", "incident": False}},
    {"broker": {"access_path": "api", "outcome": "confirmed"}},
    {"client_id": None},
    {"event_type": "ORDER"},
    {"event_type": "ORDER", "client_id": None, "broker": {"access_path": "api", "strategy_ref": "x"}},
])
def test_broker_context_constraints(changes):
    with pytest.raises(ValidationError):
        NormalizedEvent(**payload(**changes))


def test_optional_observations_survive_configured_mapping():
    data = payload()
    adapter = ConfiguredFieldMapAdapter(field_map={"broker": "gateway"})
    expected = NormalizedEvent(**data)
    data["gateway"] = data.pop("broker")
    assert adapter.normalize(data) == expected
    assert NormalizedEvent(**payload(broker=None)).broker is None


def test_three_families_overlap_and_reconcile(tmp_path):
    config = replace(PRESETS["broker"], accounts=120)
    source = BrokerageEventSource(config)
    summary = describe(source)
    assert summary == describe(BrokerageEventSource(config))
    assert describe(BrokerageEventSource(replace(config, seed=27002))) != summary
    counts = summary["cases_with_observation"]
    for pair, shared in zip(PAIRS, [("mfa", "password"), ("http_200", "http_429", "http_503", "retry"),
                                   ("declared", "missing_declaration", "profile_manual")], strict=True):
        for name in pair:
            assert all(counts[name][key] > 0 for key in shared)
    folder = tmp_path/"export"
    report = export(source, folder)
    assert report["checks"] and report["retry_links"]
    assert set(report["cases"].values()) == {20}
    assert json.loads((folder/"manifest.json").read_text())["format_version"] == 2
    events = {}
    for line in (folder/"events.jsonl").read_text().splitlines():
        event = NormalizedEvent.model_validate_json(line)
        assert event.broker and event.event_id not in events
        assert not {"outcome", "incident", "scenario", "is_attack", "attack_type", "case_id"} & json.loads(line).keys()
        events[event.event_id] = event
    checks = [IndependentCheck.model_validate_json(line) for line in (folder/"checks.jsonl").read_text().splitlines()]
    assert len(checks) == report["checks"]
    assert {c.subject for c in checks} == {"device", "api_client", "strategy"}
    assert {c.outcome for c in checks} == {"confirmed", "disputed", "inconclusive"}
    assert checks == sorted(checks, key=lambda c: c.available_at)
    for check in checks:
        event = events[check.event_id]
        assert check.applies_to(event, check.available_at)
        assert not check.applies_to(event, check.available_at - timedelta(microseconds=1))
        assert not check.applies_to(event.model_copy(update={"session_id": "wrong"}), check.available_at)
        assert not check.applies_to(event.model_copy(update={"account_id": "wrong"}), check.available_at)
        assert not check.model_copy(update={"subject_id": "wrong"}).applies_to(event, check.available_at)
    with pytest.raises(ValidationError):
        IndependentCheck.model_validate(checks[0].model_dump() | {
            "available_at": checks[0].observed_at - timedelta(seconds=1)})
    with pytest.raises(ValidationError):
        NormalizedEvent.model_validate(checks[0].model_dump())


def test_missing_devices_and_rounded_clock():
    config = replace(PRESETS["broker"], accounts=30, incidents=15, controls=15,
                     second_precision=True, omit_devices=True)
    source = BrokerageEventSource(config)
    assert audit(source)["accounts"] == 30
    assert all(e.device_id is None and "." not in e.timestamp for e in source.observations())


def test_empirical_lifetimes_affect_both_automation_arms_and_reconcile():
    config = replace(PRESETS["broker"], accounts=24, incidents=12, controls=12)
    original = BrokerageEventSource(config)
    sampled = BrokerageEventSource(config, lifetime_sample=(12,))
    assert sampled.plan == original.plan
    assert audit(sampled)["event_types"] == audit(original)["event_types"]
    report = describe(sampled)
    for name in PAIRS[2]:
        assert report["median_cancel_ms"][name] == 12
    assert report == describe(BrokerageEventSource(config, lifetime_sample=(12,)))
    for invalid in ((0,), (60001,), (0.1,), (True,)):
        with pytest.raises(ValueError, match="millisecond"):
            BrokerageEventSource(config, lifetime_sample=invalid)
    with pytest.raises(ValueError, match="millisecond"):
        BrokerageEventSource(replace(config, second_precision=True), lifetime_sample=(12,))


def test_removing_simulated_checks_preserves_observed_stream(monkeypatch):
    import threat_detection.ingestion.simulation.benchmark as benchmark

    config = replace(PRESETS["broker"], accounts=24, incidents=12, controls=12)
    source = BrokerageEventSource(config)
    before = describe(source)
    monkeypatch.setattr(benchmark, "simulated_check", lambda _: None)
    assert audit(source)["checks"] == 0
    assert before == describe(source)


def test_audit_rejects_unlinked_retry():
    source = BrokerageEventSource(replace(PRESETS["broker"], accounts=12, incidents=6, controls=6))
    original = source.records

    def corrupt():
        for record in original():
            if record.event and record.event.broker.retry_of:
                context = record.event.broker.model_copy(update={"retry_of": "nonexistent"})
                yield replace(record, event=record.event.model_copy(update={"broker": context}))
            else:
                yield record

    source.records = corrupt
    with pytest.raises(ValueError, match="Invalid retry"):
        audit(source)
