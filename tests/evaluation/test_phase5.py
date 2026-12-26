from dataclasses import replace

import pytest

from threat_detection.detection.review import ReviewExperiment
from threat_detection.evaluation import phase4, phase5
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS


@pytest.fixture(scope="module")
def model():
    fitted = ReviewExperiment()
    fitted.fit(*(list(BrokerageEventSource(replace(PRESETS[key], accounts=8)).observations())
                 for key in ("train", "calibration")), forest_only=True)
    return fitted


def test_evaluation_excludes_training_and_calibration_accounts(model):
    assert set(phase5.CHECK_SEEDS).isdisjoint(phase4.HOLDOUT_SEEDS + phase4.DEV_SEEDS)
    assert set(phase5.CHECK_SEEDS).isdisjoint(p.seed for p in PRESETS.values())
    for key in ("train", "calibration"):
        with pytest.raises(ValueError, match="overlaps"):
            phase5.replay(replace(PRESETS[key], accounts=8), model)


def test_label_changes_cannot_alter_saved_risk_or_explanations(model, monkeypatch):
    config = PRESETS["development"]
    original = phase5.RiskStore.submit
    decisions = []

    def check_inputs(store, events, fitted):
        assert all(isinstance(e, NormalizedEvent) for e in events)
        batch = original(store, events, fitted)
        decisions.extend(batch)
        return batch

    monkeypatch.setattr(phase5.RiskStore, "submit", check_inputs)
    first = phase5.replay(config, model, examples=True)
    assert len(first["cases"]) == config.incidents + config.controls
    assert first["candidate"]["hits"] == sum(
        c["incident"] and c["peak"] >= 50 for c in first["cases"].values())
    added = sum(first["changes"]["added_alerts"].values())
    removed = sum(first["changes"]["removed_alerts"].values())
    assert first["candidate"]["alerts"] == first["baseline"]["alerts"] + added - removed
    expected = decisions.copy()
    decisions.clear()

    class WithoutLabels(BrokerageEventSource):
        def records(self):
            for record in super().records():
                yield replace(record, scenario=None)

    monkeypatch.setattr(phase5, "BrokerageEventSource", WithoutLabels)
    second = phase5.replay(config, model)
    assert "cases" not in second
    assert second["candidate"]["incidents"] == 0
    assert first["summary"] == second["summary"]
    assert decisions == expected
