from datetime import datetime, timedelta, timezone

import pytest

from threat_detection.evaluation.review_metrics import ReviewRow, summarize
from threat_detection.ingestion.simulation.market import IST
from threat_detection.ingestion.simulation.scenarios import Scenario


START = datetime(2026, 1, 9, 10, tzinfo=IST)


def row(account, seconds, score, scenario=None, pattern=None, explanation="observed activity"):
    return ReviewRow(account, START + timedelta(seconds=seconds), scenario,
                     score, pattern, explanation)


def test_event_case_and_review_counts_use_different_denominators():
    first = Scenario("first", "api_abuse", True)
    missed = Scenario("missed", "api_abuse", True)
    second = Scenario("second", "account_takeover", True)
    control = Scenario("control", "authorized_algo", False)
    report = summarize(iter([
        row("A", 0, 12, first),
        row("A", 2, 50, first, "account_takeover"),
        row("A", 5, 65, first, "api_abuse"),
        row("A", 6, 72),
        row("B", 7, 60, control),
        row("B", 8, 70, control, explanation="  "),
        row("C", 10, 75),
        row("C", 11, 49, missed, "api_abuse"),
        row("D", 12, 0),
        row("E", 13, 80, second),
    ]))
    assert (report["events"], report["alerts"], report["false_alerts"]) == (10, 7, 4)
    assert report["event_fpr"] == 4 / 5
    assert (report["hits"], report["incidents"], report["correct_pattern_hits"]) == (2, 3, 1)
    assert report["by_type"]["api_abuse"] == {"hits": 1, "total": 2}
    assert report["by_type"]["authorized_algo"] == {"hits": 1, "total": 1}
    assert (report["controls_flagged"], report["controls"]) == (1, 1)
    assert report["active_days"] == 5
    assert report["reviews"] == 4 and report["false_reviews"] == 2
    assert report["false_accounts"] == 2
    assert report["duplicates_suppressed"] == 3
    assert report["review_precision"] == report["precision_at_10"] == 0.5
    assert report["reviews_per_1000"] == 800 and report["false_reviews_per_1000"] == 400
    assert report["mean_delay_seconds"] == 1
    assert report["explanation_coverage"] == 6 / 7


def test_midnight_in_india_splits_review_days_for_same_account():
    start = datetime(2026, 1, 9, 18, 29, tzinfo=timezone.utc)
    report = summarize(ReviewRow("A", start + timedelta(minutes=i), None, 90, None, "")
                       for i in range(3))
    assert report["active_days"] == report["reviews"] == report["false_reviews"] == 2
    assert report["false_accounts"] == 1
    assert report["explanation_coverage"] == 0
    assert report["mean_delay_seconds"] is None


def test_top_ten_use_earliest_peak_then_account_and_ignore_duplicates():
    incident = Scenario("case", "api_abuse", True)
    rows = [row(str(i), 0, 99) for i in range(9)]
    rows += [row("0", 0, 100), row("A", 1, 51), row("B", 2, 60, incident)]
    assert summarize(rows + [row("A", 2, 60)])["precision_at_10"] == 0
    assert summarize(rows + [row("A", 3, 60)])["precision_at_10"] == 0.1


def test_undefined_rates_and_custom_threshold():
    empty = summarize([])
    assert empty["reviews_per_1000"] is None and empty["false_reviews_per_1000"] is None
    report = summarize([row("A", 0, 65, Scenario("case", "api_abuse", True))], threshold=70)
    assert report["incidents"] == 1 and report["hits"] == 0
    for key in ("event_fpr", "review_precision", "precision_at_10",
                "mean_delay_seconds", "explanation_coverage"):
        assert report[key] is None


def test_invalid_times_and_scores_fail_loudly():
    with pytest.raises(ValueError, match="chronological"):
        summarize([row("A", 1, 0), row("B", 0, 0)])
    with pytest.raises(ValueError, match="timezone"):
        summarize([ReviewRow("A", START.replace(tzinfo=None), None, 50, None, "")])
    with pytest.raises(ValueError, match="finite score"):
        summarize([row("A", 0, float("nan"))])
    with pytest.raises(ValueError, match="finite threshold"):
        summarize([], threshold=float("inf"))
