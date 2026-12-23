"""Inspect variation in existing model inputs. Never fit, score or select a model."""

from datetime import datetime, timezone

from threat_detection.detection.isolation_forest import _FEATURE_NAMES, IsolationForestAnomalyDetector
from threat_detection.features.rolling_stats import RollingStatsFeatureExtractor
from threat_detection.ingestion.simulation.benchmark import PRESETS
from threat_detection.ingestion.simulation import BrokerageEventSource
from threat_detection.ingestion.synthetic import SyntheticEventSource


def coverage(events):
    """Compare the actual clipped, transformed model columns to the first row."""
    names = [*_FEATURE_NAMES[:-1], "variance_available", "log_cancel_delay_variance"]
    extractor = RollingStatsFeatureExtractor()
    first = None
    changed = set()
    count = 0
    for count, event in enumerate(events, 1):
        values = IsolationForestAnomalyDetector._vector(extractor.extract(event))
        row = dict(zip(names, values, strict=True))
        if first is None:
            first = row
        changed.update(name for name in row if row[name] != first[name])
    if first is None:
        raise ValueError("No events for input coverage")
    return count, len(names), sorted(first.keys() - changed)


def main():
    legacy = SyntheticEventSource(
        num_accounts=20, num_attack_accounts=0, seed=7,
        start_time=datetime(2026, 9, 18, tzinfo=timezone.utc),
    )
    old = ({k: v for k, v in row.items() if k not in ("is_attack", "attack_type")}
           for row in legacy.events())
    new = (e.model_dump(exclude_none=True)
           for e in BrokerageEventSource(PRESETS["train"]).observations())
    for name, stream in (("Legacy", old), ("Phase 3", new)):
        count, total, constant = coverage(stream)
        print(f"{name} | {count:,} training events | {total - len(constant)}/{total} varying inputs")
        print("Constant inputs:", ", ".join(constant) or "none")


if __name__ == "__main__":
    main()
