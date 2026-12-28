from datetime import date, timedelta

from threat_detection.evaluation.takeover_pairs import paired_events, peak, run


DAYS = [(date(2026, 5, 1) + timedelta(days=i), {"DEMO": 100.}) for i in range(9)]


def test_same_history_and_device_with_equal_total_but_different_splits():
    prior, left, right = paired_events(DAYS, 28401, "same_gross_split")
    assert left[0] == right[0]
    assert sum(o.quantity for o in left[1:]) == right[1].quantity
    assert peak(prior, left) < peak(prior, right)


def test_counterexamples_cover_ties_and_window_abstention():
    report = run(DAYS)
    assert report["pairs"]["same_observations"] == {"tie": 60}
    assert report["pairs"]["later_activity"] == {"incomplete": 60}
    assert report["pairs"]["multiple_small"] == {"incident_higher": 60}
    assert report["pairs"]["legitimate_larger"] == {"legitimate_higher": 60}
