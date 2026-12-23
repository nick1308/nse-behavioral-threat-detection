from datetime import datetime, timedelta, timezone

from threat_detection.detection.ensemble import ZScoreIsolationForestEnsemble
from threat_detection.detection.zscore import ZScoreAnomalyDetector
from threat_detection.evaluation import legacy_replay
from threat_detection.evaluation.harness import fit_isolation_forest
from threat_detection.features.rolling_stats import RollingStatsFeatureExtractor
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.synthetic import SyntheticEventSource


def test_batched_reference_matches_single_event_path_and_resets_history(monkeypatch):
    start = datetime(2026, 9, 18, tzinfo=timezone.utc)
    forest, _ = fit_isolation_forest(
        SyntheticEventSource(num_accounts=20, num_attack_accounts=0, seed=7, start_time=start),
        calibration_event_source=SyntheticEventSource(
            num_accounts=20, num_attack_accounts=0, seed=8, start_time=start,
        ),
        target_false_positive_rate=0.05,
    )
    rules = ZScoreAnomalyDetector()
    detector = ZScoreIsolationForestEnsemble(rules, forest)
    stream = [
        ("A", "LOGIN", {"auth_method": "password"}),
        ("A", "ORDER", {"quantity": 5}),
        ("B", "LOGIN", {"auth_method": "mfa"}),
        ("A", "ORDER", {"quantity": 5}),
        ("A", "ORDER", {"quantity": 500}),
        ("B", "API_REQUEST", {"client_id": "app"}),
        ("B", "LOGOUT", {}),
    ]
    events = [
        NormalizedEvent(
            event_type=kind, event_id=str(i), account_id=account, session_id=account,
            timestamp=(start + timedelta(seconds=i)).isoformat(), device_id="phone",
            **fields,
        )
        for i, (account, kind, fields) in enumerate(stream)
    ]
    extractor = RollingStatsFeatureExtractor()
    rows = [extractor.extract(event.model_dump(exclude_none=True)) for event in events]
    expected = {
        "zscore": [rules.score(row) for row in rows],
        "current": [detector.score(row) for row in rows],
    }
    assert expected["zscore"][4]["risk_score"] > 0
    assert expected["current"][2]["layer_scores"]["isolation_forest"] == 0
    monkeypatch.setattr(legacy_replay, "_BATCH_SIZE", 3)
    reference = legacy_replay.LegacyReplay()
    assert reference.score(events) == expected
    assert reference.score([]) == {"zscore": [], "current": []}
    assert reference.score(events) == expected
