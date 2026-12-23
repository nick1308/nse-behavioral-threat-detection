"""Offline evaluation of scored events, labelled cases and analyst workload."""

from dataclasses import dataclass
from datetime import datetime
from math import isfinite
from statistics import fmean
from typing import Iterable

from threat_detection.ingestion.simulation.market import IST
from threat_detection.ingestion.simulation.scenarios import PAIRS, Scenario


@dataclass(frozen=True)
class ReviewRow:
    account_id: str
    at: datetime
    scenario: Scenario | None
    score: float
    pattern: str | None
    explanation: str


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def summarize(rows: Iterable[ReviewRow], threshold: float = 50.0) -> dict:
    """Group alerts per account and IST day, crediting only flagged case events.

    A review can contain both benign alerts and a true hit. Its peak score
    determines retrospective rank, with ties broken by earliest time at that
    peak and then account. Delay measures simulated time to the first hit.
    """
    if not isfinite(threshold):
        raise ValueError("Expected a finite threshold")
    events = benign = alerts = false_alerts = explained = incidents = 0
    active = set()
    peaks = {}
    hit_days = set()
    first_seen = {}
    flagged_cases = set()
    correct_patterns = set()
    delays = []
    by_type = {name: {"hits": 0, "total": 0} for pair in PAIRS for name in pair}
    previous = None
    for row in rows:
        if not isfinite(row.score):
            raise ValueError("Expected a finite score")
        if row.at.utcoffset() is None:
            raise ValueError("Review timestamps must include a timezone")
        if previous is not None and row.at < previous:
            raise ValueError("Review rows must be chronological")
        previous = row.at
        events += 1
        day = (row.account_id, row.at.astimezone(IST).date())
        active.add(day)
        case = row.scenario
        incident = case is not None and case.incident
        if not incident:
            benign += 1
        if case and case.case_id not in first_seen:
            first_seen[case.case_id] = row.at
            by_type.setdefault(case.name, {"hits": 0, "total": 0})["total"] += 1
            if incident:
                incidents += 1

        if row.score < threshold:
            continue
        alerts += 1
        if row.explanation.strip():
            explained += 1
        if day not in peaks or row.score > peaks[day][0]:
            peaks[day] = (row.score, row.at)
        if not incident:
            false_alerts += 1
        else:
            hit_days.add(day)
            if row.pattern == case.name:
                correct_patterns.add(case.case_id)
        if case and case.case_id not in flagged_cases:
            flagged_cases.add(case.case_id)
            by_type[case.name]["hits"] += 1
            if incident:
                delays.append((row.at - first_seen[case.case_id]).total_seconds())

    ranked = sorted(peaks, key=lambda day: (-peaks[day][0], peaks[day][1], day[0]))[:10]
    false_days = peaks.keys() - hit_days
    return {
        "events": events,
        "alerts": alerts,
        "false_alerts": false_alerts,
        "event_fpr": _rate(false_alerts, benign),
        "hits": len(delays),
        "incidents": incidents,
        "controls_flagged": len(flagged_cases) - len(delays),
        "controls": len(first_seen) - incidents,
        "by_type": by_type,
        "correct_pattern_hits": len(correct_patterns),
        "active_days": len(active),
        "reviews": len(peaks),
        "false_reviews": len(false_days),
        "review_precision": _rate(len(hit_days), len(peaks)),
        "reviews_per_1000": _rate(1000 * len(peaks), len(active)),
        "false_reviews_per_1000": _rate(1000 * len(false_days), len(active)),
        "false_accounts": len({account for account, _ in false_days}),
        "precision_at_10": _rate(sum(day in hit_days for day in ranked), len(ranked)),
        "mean_delay_seconds": fmean(delays) if delays else None,
        "duplicates_suppressed": alerts - len(peaks),
        "explanation_coverage": _rate(explained, alerts),
    }
