from datetime import date

import pytest

from threat_detection.evaluation import followup as f, phase9
from threat_detection.evaluation.march_cases import fixtures
from threat_detection.features.behaviour import BehaviourHistory


def days():
    return [(date(2026, 3, i+1), {"TEST": 100+i}) for i in range(19)]


def test_frozen_scenario_pairs_and_distinct_histories():
    rows = list(fixtures(days()))
    assert len(rows) == 288
    assert len({(index, kind) for index, kind, *_ in rows}) == 288
    for index, kind, size, prior, (left, right) in rows:
        if kind == "automated_trading":
            assert (left == right) == (index % 3 != 0)
        if kind == "api_abuse":
            assert (left == right) == (index % 3 == 0)
        for arm in (left, right):
            stream = prior+arm
            assert len({r.event_id for r in stream}) == len(stream)
            assert stream == sorted(stream, key=lambda r: r.timestamp)
            assert all(r.account_id == left[0].account_id for r in stream)
            assert all("is_attack" not in r.model_dump() for r in stream)


def signals(stream):
    history = BehaviourHistory()
    output = []
    for row in stream:
        item = history.observe(row)
        output.append(f.extra_signal(history.accounts[row.account_id], row, item))
    return output


@pytest.mark.parametrize("change", ["unknown", "failure", "limited", "high_peak"])
def test_api_safeguards(change):
    prior = list(phase9.history([{"TCS": 100}]*15, "TCS"))
    arm = list(phase9.probe("api_abuse", 6, "TCS", 100, False))
    assert signals(prior+arm)[-1]
    if change == "unknown":
        arm = [r.model_copy(update={"client_id": None}) for r in arm]
    elif change == "failure":
        arm[0] = arm[0].model_copy(update={"status_code": 503})
    elif change == "limited":
        prior = prior[:5]
    else:
        prior.extend([prior[-1].model_copy(update={"event_id": f"extra-{i}"}) for i in range(4)])
    assert not any(signals(prior+arm)[-6:])


def test_cancel_precision_and_device():
    arm = list(phase9.probe("automated_trading", 3, "TCS", 100, False))
    assert signals(arm)[-1]
    other = arm[-1].model_copy(update={"device_id": "elsewhere"})
    assert not signals(arm[:-1]+[other])[-1]
    coarse = [r.model_copy(update={"timestamp": r.timestamp.split(".")[0]+"+05:30"}) for r in arm]
    assert not any(signals(coarse))


def test_review_candidate_does_not_change_baseline_or_history():
    model = f.shared_model()
    for index, kind, _, prior, arms in fixtures(days()):
        if index > 0:
            break
        for arm in arms:
            counts = f.compare(prior, arm, model)
            warm, original = phase9.score(model, prior, arm)
            assert counts["baseline_prior"] == warm
            assert counts["baseline"] == sum(r["review"] for r in original)
            assert counts["candidate"] >= counts["baseline"]
