from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from threat_detection.detection.review import METHODS, ReviewExperiment, cutoff, priority
from threat_detection.evaluation import phase4
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import PRESETS


def requests(account, n=24):
    start = datetime(2025, 11, 3, 5, tzinfo=timezone.utc)
    return [NormalizedEvent(account_id=account, event_id=str(i), session_id="s",
                            timestamp=(start + timedelta(seconds=i/2)).isoformat(),
                            event_type="API_REQUEST", client_id="client", status_code=200)
            for i in range(n)]


def test_budget_rejects_ties_and_keeps_priority_monotone():
    peaks = [0] * 996 + [2, 2, 3, 4]
    assert cutoff(peaks, 3) == 2
    assert sum(priority(v, 2) >= 50 for v in peaks) == 2
    assert priority(0, 0) == 0
    assert 0 < priority(1, 2) < priority(2, 2) < 50 <= priority(3, 2) < priority(4, 2) <= 100
    with pytest.raises(ValueError):
        cutoff([], 3)
    with pytest.raises(ValueError):
        cutoff(peaks, 0)
    with pytest.raises(ValueError):
        priority(float("nan"), 1)


def test_separation_reset_duplicates_and_no_future_information():
    model = ReviewExperiment()
    with pytest.raises(RuntimeError):
        model.score([])
    with pytest.raises(ValueError, match="separate"):
        model.fit(requests("a"), requests("a"))
    model.fit(requests("fit", 12), requests("calibrate", 8))
    for account in ("fit", "calibrate"):
        with pytest.raises(ValueError, match="overlaps"):
            model.score(requests(account))
    stream = requests("new")
    prefix = model.score(stream[:14])
    whole = model.score(stream)
    assert set(whole) == set(METHODS)
    assert model.score(stream) == whole
    duplicate = model.score([stream[0], *stream])
    for method, rows in whole.items():
        assert prefix[method] == rows[:14]
        assert duplicate[method][1].score == 0
        assert duplicate[method][2:] == rows[1:]
        assert all(0 <= row.score <= 100 for row in rows)
        assert all(row.explanation for row in rows if row.score >= 50)
    assert whole["with_forest"][-1].pattern == "api_abuse"
    assert whole["with_forest"][1].score == 0


def test_reports_use_observations_only_and_preserve_identical_case_counts(monkeypatch):
    for key in ("train", "calibration"):
        monkeypatch.setitem(PRESETS, key, replace(PRESETS[key], accounts=6))
    model, legacy = phase4.prepare()
    original = model.score

    def spy(events):
        assert all(isinstance(e, NormalizedEvent) for e in events)
        forbidden = {"case_id", "incident", "is_attack", "channel", "attack_type", "scenario"}
        assert all(not forbidden.intersection(e.model_dump()) for e in events)
        return original(events)

    monkeypatch.setattr(model, "score", spy)
    report = phase4.compare(PRESETS["development"], model, legacy, examples=True)
    assert len(report["cases"]) == 12
    assert len(report["methods"]) == 10
    for metrics in report["methods"].values():
        assert metrics["events"] == report["events"]
        assert metrics["incidents"] == metrics["controls"] == 6
        assert metrics["reviews"] <= metrics["alerts"]
    for method, delta in report["changes"].items():
        difference = report["methods"][method]["hits"] - report["methods"]["correlated"]["hits"]
        assert difference == delta["extra_hits"] - delta["lost_hits"]
    aggregate = phase4.pooled({"one": report, "two": report})
    for key, result in aggregate.items():
        assert result["reviews"] == report["methods"][key]["reviews"] * 2
        assert result["incidents"] == 12
        assert result["by_type"]["authorized_algo"]["total"] == 4


def test_suites_are_disjoint_and_degraded_replays_use_same_seed():
    seeds = {config.seed for config in phase4.datasets("holdout").values()}
    assert seeds.isdisjoint(phase4.DEV_SEEDS)
    assert seeds.isdisjoint(PRESETS[name].seed for name in ("train", "calibration", "demo", "stress"))
    sensitivity = phase4.datasets("sensitivity")
    assert replace(sensitivity["no_device"], omit_devices=False) == sensitivity["demo"]
    assert replace(sensitivity["seconds"], second_precision=False) == sensitivity["demo"]


def test_alert_decision_independent_of_truth_and_hidden_clock(monkeypatch):
    from threat_detection.ingestion.simulation.scenarios import Scenario
    from threat_detection.ingestion.simulation.source import Record
    from threat_detection.detection.review import Decision

    events = requests("unseen", 2)
    at = datetime.fromisoformat(events[0].timestamp)
    case = Scenario("id", "api_abuse", True)

    class Source:
        profiles = ["unseen"]

        def records(self):
            for event in events:
                yield Record(at, event.account_id, "s", event=event, scenario=case)

    class Candidate:
        def score(self, inputs):
            assert inputs == events
            return {method: [Decision(0, None, ""), Decision(60, "api_abuse", "Rate increased")]
                    for method in METHODS}

    class Reference:
        def score(self, inputs):
            return {}

    monkeypatch.setattr(phase4, "BrokerageEventSource", lambda config: Source())
    result = phase4.compare(PRESETS["demo"], Candidate(), Reference())
    assert result["methods"]["correlated"]["mean_delay_seconds"] == 0.5
    case = Scenario("other", "service_recovery", False)
    control = phase4.compare(PRESETS["demo"], Candidate(), Reference())
    assert control["methods"]["correlated"]["controls_flagged"] == 1
    assert control["methods"]["correlated"]["hits"] == 0
