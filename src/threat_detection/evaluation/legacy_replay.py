"""Offline reference for the API's original fixed model and scoring policy."""

from datetime import datetime, timezone

from threat_detection.detection.base import AnomalyDetector
from threat_detection.detection.ensemble import ZScoreIsolationForestEnsemble
from threat_detection.detection.zscore import ZScoreAnomalyDetector
from threat_detection.evaluation.harness import fit_isolation_forest
from threat_detection.features.rolling_stats import RollingStatsFeatureExtractor
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.synthetic import SyntheticEventSource

_BATCH_SIZE = 2048


class _BatchResults(AnomalyDetector):
    """Look up this batch's results even when the ensemble skips cold accounts."""

    def __init__(self, rows: list[dict], results: list[dict]) -> None:
        # Feature dictionaries stay alive in the calling loop for the whole batch.
        self._results = {id(row): result for row, result in zip(rows, results, strict=True)}

    def score(self, features: dict[str, float]) -> dict:
        return self._results[id(features)]


class LegacyReplay:
    """Reuse one fitted model across independent, time-ordered replays."""

    def __init__(self) -> None:
        def clean_history(seed: int) -> SyntheticEventSource:
            return SyntheticEventSource(
                num_accounts=20, num_attack_accounts=0, seed=seed,
                start_time=datetime(2026, 9, 18, tzinfo=timezone.utc),
            )

        self._forest, _ = fit_isolation_forest(
            clean_history(7), calibration_event_source=clean_history(8),
            target_false_positive_rate=0.05,
        )

    def score(self, events: list[NormalizedEvent]) -> dict[str, list[dict]]:
        extractor = RollingStatsFeatureExtractor()
        rules = ZScoreAnomalyDetector()
        results = {"zscore": [], "current": []}
        for start in range(0, len(events), _BATCH_SIZE):
            rows = [
                extractor.extract(event.model_dump(exclude_none=True))
                for event in events[start:start + _BATCH_SIZE]
            ]
            scores = [rules.score(row) for row in rows]
            ensemble = ZScoreIsolationForestEnsemble(
                _BatchResults(rows, scores),
                _BatchResults(rows, self._forest.score_many(rows)),
            )
            results["zscore"].extend(scores)
            results["current"].extend(ensemble.score(row) for row in rows)
        return results
