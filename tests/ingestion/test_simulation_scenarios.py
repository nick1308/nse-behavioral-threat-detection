from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime

import pytest

from threat_detection.evaluation.harness import evaluate
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.source import BrokerageEventSource, SimulationConfig

CONFIG = SimulationConfig(accounts=50, incidents=6, controls=6)


@pytest.mark.parametrize("seed", [42, 43, 44])
def test_labeled_pairs_and_clean_inputs(seed):
    source = BrokerageEventSource(replace(CONFIG, seed=seed))
    assert Counter(case.name for case in source.plan.values()) == {
        "replacement_device": 2, "service_recovery": 2, "authorized_algo": 2,
        "account_takeover": 2, "api_abuse": 2, "automated_trading": 2,
    }
    assert len({a for a, _ in source.plan}) == 12
    assert len({s.case_id for s in source.plan.values()}) == 12
    permissions = {p.account_id: p.channel for p in source.profiles}
    for (account, day), case in source.plan.items():
        assert day.month == 1
        if case.name == "authorized_algo":
            assert permissions[account] == "algo"
        if case.name == "automated_trading":
            assert permissions[account] != "algo"

    by_case = defaultdict(list)
    for record in source.records():
        if record.scenario:
            by_case[record.scenario].append(record.event.event_type)
    assert set(by_case) == set(source.plan.values())
    for case, kinds in by_case.items():
        if case.name in ("replacement_device", "account_takeover"):
            assert kinds == ["LOGIN", "ORDER"]
        elif case.name in ("service_recovery", "api_abuse"):
            assert set(kinds) == {"API_REQUEST"}
        else:
            assert kinds == ["ORDER", "CANCEL_ORDER"] * (len(kinds) // 2)
    for raw, observation in zip(source.events(), source.observations(), strict=True):
        attack = raw.pop("is_attack")
        label = raw.pop("attack_type")
        assert attack == (label is not None)
        assert NormalizedEvent.model_validate(raw) == observation
        assert "case_id" not in raw and "scenario" not in raw and "channel" not in raw


def test_legacy_evaluation_exposes_only_observations_to_feature_extractor():
    class Spy:
        def extract(self, event):
            NormalizedEvent.model_validate(event)
            assert not {"is_attack", "attack_type", "case_id"}.intersection(event)
            return {}

    report = evaluate(BrokerageEventSource(CONFIG), feature_extractor=Spy())
    assert report["attack_scenarios"] == 6
    assert report["actual_attacks"] > 6


def test_telemetry_degradation_preserves_order_and_hides_precision():
    clean = BrokerageEventSource(CONFIG)
    coarse = BrokerageEventSource(replace(CONFIG, second_precision=True, omit_devices=True))
    times = {}
    for a, b in zip(clean.observations(), coarse.observations(), strict=True):
        assert a.event_id == b.event_id
        assert b.device_id is None
        t = datetime.fromisoformat(b.timestamp)
        assert t.microsecond == 0
        if b.event_type == "ORDER":
            times[b.event_id] = t
        if b.event_type == "CANCEL_ORDER":
            assert (t - times[b.original_order_id]).total_seconds() * 1000 == b.time_since_order_ms


def test_case_assignment_does_not_change_other_customers():
    source = BrokerageEventSource(CONFIG)
    untouched = {p.account_id for p in source.profiles} - {a for a, _ in source.plan}
    baseline = BrokerageEventSource(replace(CONFIG, incidents=0, controls=0))
    assert [e for e in source.observations() if e.account_id in untouched] == [
        e for e in baseline.observations() if e.account_id in untouched
    ]


def test_invalid_or_impossible_case_assignments_fail_explicitly():
    with pytest.raises(ValueError, match="Cases must fit"):
        SimulationConfig(accounts=3, incidents=2, controls=2)
    with pytest.raises(ValueError, match="No eligible account"):
        BrokerageEventSource(SimulationConfig(accounts=30, controls=30))
