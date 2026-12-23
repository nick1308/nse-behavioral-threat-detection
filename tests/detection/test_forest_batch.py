from unittest.mock import patch

import pytest

from threat_detection.detection.isolation_forest import IsolationForestAnomalyDetector


@pytest.mark.parametrize("calibrated", [False, True])
def test_batch_preserves_order_and_single_event_scores(calibrated):
    detector = IsolationForestAnomalyDetector(n_estimators=24)
    detector.fit({"order_size_zscore": i / 10} for i in range(-40, 41))
    if calibrated:
        detector.calibrate({"order_size_zscore": i / 12} for i in range(-37, 38))
    rows = [
        {"order_size_zscore": 0.1, "matched_cancel_delay_variance_ms": float("inf")},
        {"order_size_zscore": -15.0},
        {"order_size_zscore": 0.1},
        {"order_size_zscore": float("nan")},
        {"order_size_zscore": 30.0},
    ]
    expected = [detector.score(row) for row in rows]
    assert len({result["model_decision_value"] for result in expected}) > 1
    model = detector._model
    with patch.object(model, "decision_function", wraps=model.decision_function) as decisions:
        assert detector.score_many(iter(rows)) == expected
        decisions.assert_called_once()


def test_batch_requires_training_and_accepts_empty_replay():
    detector = IsolationForestAnomalyDetector(n_estimators=10)
    with pytest.raises(RuntimeError, match="fit"):
        detector.score_many([{}])
    detector.fit([{}, {"order_size_zscore": 1.0}])
    assert detector.score_many(iter(())) == []
