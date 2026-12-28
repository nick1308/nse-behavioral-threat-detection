import numpy as np
import pytest

from threat_detection.detection.profiles import Signal
from threat_detection.evaluation.profile_study import (
    ASSISTED, Entry, PAIRS, POLICY, PRIMARY, Ranker, Scenario, select, summarize, verdict,
)


def test_peak_ties_wrong_family_and_budget():
    case = Scenario("1", "account_takeover", True)
    queue = {}
    select(queue, "first", Entry(.9, 1, "api_abuse", case, ""))
    select(queue, "first", Entry(.9, 2, "account_takeover", case, ""))
    select(queue, "second", Entry(.8, 3, "account_takeover", case, ""))
    assert summarize(queue, 1)["other"] == 1
    assert summarize(queue, 2)["hits"] == 1
    assert summarize(queue, 2)["reviews"] == 2


def test_control_counts_are_separate_from_hits():
    queue = {c: Entry(1, i, a, Scenario(str(i), c, False), "") for i, (a, c) in enumerate(PAIRS)}
    report = summarize(queue)
    assert all(report[c] == 1 for _, c in PAIRS)
    assert report["hits"] == report["other"] == 0 and report["uncredited"] == 3


def test_allocation_keeps_peaks_and_refuses_to_fill_from_another_family():
    slots = {a: 1 for a, _ in PAIRS}
    queue = {i: Entry(.1, i, a, Scenario(str(i), a, True), "") for i, (a, _) in enumerate(PAIRS)}
    queue[3] = Entry(.9, 3, "api_abuse", None, "")
    assert summarize(queue, 3)["automated_trading"] == 0
    assert summarize(queue, 3, slots=slots)["automated_trading"] == 1
    with pytest.raises(ValueError):
        summarize(queue, 4, slots=slots)
    del queue[2]
    with pytest.raises(ValueError):
        summarize(queue, 3, slots=slots)


def test_forest_ties_and_batch_independence():
    class Stub:
        def score_samples(self, rows):
            return -np.array([row[0] for row in rows])
    ranker = Ranker.__new__(Ranker)
    ranker.models = {"api_abuse": (Stub(), np.ones(20))}
    tied, rare = [Signal("api_abuse", .5, (v,), "") for v in (1, 2)]
    assert ranker.priorities([None, tied, rare]) == [0., .5, .6]
    assert ranker.priorities([rare]) == [.6]


def test_pooled_improvement_cannot_hide_family_regression():
    old = {key: 3 for pair in PAIRS for key in pair}
    old["hits"] = 9
    new = dict(old, hits=12, api_abuse=6)
    runs = [{"scores": {POLICY: old, PRIMARY: new, ASSISTED: old}}] * 5
    assert verdict(runs)["passed"]
    new["authorized_algo"] += 1
    assert not verdict(runs)["passed"]
