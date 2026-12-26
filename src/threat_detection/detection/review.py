"""Offline candidates for analyst review. All policies see the same ordered history."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime
from math import floor, isfinite

from threat_detection.detection.novelty import NoveltyModels
from threat_detection.features.behaviour import BehaviourHistory, Evidence, IST
from threat_detection.ingestion.schema import NormalizedEvent


@dataclass(frozen=True, slots=True)
class EvidenceTrace:
    correlated: float
    assisted: float
    cutoff: float


@dataclass(frozen=True, slots=True)
class Decision:
    score: float
    pattern: str | None
    explanation: str
    trace: EvidenceTrace | None = None


QUIET = Decision(0.0, None, "")
METHODS = ("personal", "correlated", "forest", "lof", "with_forest", "with_lof")


def _extract(events):
    history = BehaviourHistory()
    return [history.observe(event) for event in events]


def _day(event):
    return event.account_id, datetime.fromisoformat(event.timestamp).astimezone(IST).date()


def cutoff(peaks: list[float], per_thousand: float) -> float:
    """Strictly exceed the first excluded peak. Never split a tie arbitrarily."""
    if not peaks or not 0 < per_thousand < 1000:
        raise ValueError("Need calibration days and a budget between 0 and 1000")
    allowed = floor(len(peaks) * per_thousand / 1000)
    return sorted(peaks, reverse=True)[allowed]


def priority(value: float, limit: float) -> float:
    """Monotone priority with 50 reserved for crossing the review threshold."""
    if not isfinite(value) or value < 0 or not isfinite(limit) or limit < 0:
        raise ValueError("Invalid evidence or threshold")
    if value <= limit:
        return min(49.0, 50 * value / max(limit, 1e-12))
    return 50 + 50 * (value - limit) / (value + max(limit, 1.0))


class ReviewExperiment:
    """Calibrate on independent clean account-days. Replays always start empty."""

    def __init__(self):
        self.models = NoveltyModels()
        self.reference = {}
        self.limits = {}

    def fit(self, training: list[NormalizedEvent], calibration: list[NormalizedEvent],
            per_thousand: float = 5, *, forest_only: bool = False) -> None:
        train_accounts = {event.account_id for event in training}
        calibration_accounts = {event.account_id for event in calibration}
        if not calibration_accounts or train_accounts & calibration_accounts:
            raise ValueError("Use separate nonempty calibration accounts")
        self.limits = {}
        self.fitted_accounts = train_accounts | calibration_accounts
        self.models.fit([item.vector for item in _extract(training) if item], forest_only=forest_only)
        features = _extract(calibration)
        raw = self.models.evidence([item.vector for item in features if item])
        if not raw["forest"]:
            raise ValueError("No scorable calibration events")
        self.reference = {key: sorted(values) for key, values in raw.items()}
        self.methods = tuple(m for m in METHODS if not forest_only or "lof" not in m)
        peaks = {method: defaultdict(float) for method in self.methods}
        for event, strengths in zip(calibration, self._strengths(features, raw), strict=True):
            day = _day(event)
            for method in self.methods:
                peaks[method][day] = max(peaks[method][day], strengths.get(method, 0))
        for method, days in peaks.items():
            self.limits[method] = cutoff(list(days.values()), per_thousand)
        self.calibration = {
            "days": len(next(iter(peaks.values()))),
            "budget_per_1000": per_thousand,
            "review_days": {m: sum(v > self.limits[m] for v in days.values())
                            for m, days in peaks.items()},
            "cutoffs": self.limits.copy(),
        }

    def _strengths(self, features, raw):
        index = 0
        for item in features:
            if item is None:
                yield {}
                continue
            strengths = {"personal": item.personal, "correlated": item.correlated}
            for model, scores in raw.items():
                typical = self.reference[model]
                value = scores[index]
                rank = bisect_left(typical, value) / len(typical) if typical else 0
                strengths[model] = value
                # Rarity reorders existing evidence only. A second observation
                # of the same anomaly must not create an independent alert.
                boost = 0 if item.degraded_service else 0.5 * max(0, (rank - 0.95) / 0.05)
                strengths["with_" + model] = item.correlated * (1 + boost)
            yield strengths
            index += 1

    def score(self, events: list[NormalizedEvent]) -> dict[str, list[Decision]]:
        if not self.limits:
            raise RuntimeError("Fit and calibrate before scoring")
        if any(e.account_id in self.fitted_accounts for e in events):
            raise ValueError("Replay overlaps model fitting or calibration accounts")
        features = _extract(events)
        return self.score_evidence(features)

    def score_evidence(self, features: list[Evidence | None]) -> dict[str, list[Decision]]:
        """Apply the same calibration to a batch or one streaming observation."""
        if not self.limits:
            raise RuntimeError("Fit and calibrate before scoring")
        raw = self.models.evidence([item.vector for item in features if item])
        results = {m: [] for m in self.methods}
        for item, values in zip(features, self._strengths(features, raw), strict=True):
            for method, decisions in results.items():
                if not item:
                    decisions.append(QUIET)
                    continue
                score = priority(values[method], self.limits[method])
                if score < 50:
                    detail = f"{item.detail}. {item.context}" if method in ("correlated", "with_forest") else ""
                    decision = Decision(score, None, detail)
                else:
                    decision = _explain(method, item, score, values)
                if method == "with_forest":
                    trace = EvidenceTrace(item.correlated, values[method], self.limits[method])
                    decision = replace(decision, trace=trace)
                decisions.append(decision)
        return results


def _explain(method: str, item: Evidence, score: float, values: dict) -> Decision:
    if method in ("forest", "lof"):
        model = "Isolation Forest" if method == "forest" else "Local Outlier Factor"
        return Decision(score, None, f"{model} outlier. Observed activity — {item.detail}. {item.context}")
    if method == "personal":
        return Decision(score, None, item.detail)
    note = ""
    if method.startswith("with_") and values[method] > item.correlated:
        name = "Isolation Forest" if method == "with_forest" else "Local Outlier Factor"
        note = f". {name} raised the review priority"
    return Decision(score, item.pattern, f"{item.detail}. {item.context}{note}")
