import pytest

from threat_detection.evaluation.takeover_study import (
    POLICY, PRIMARY, PROFILE, REPLACEMENT, TAKEOVER, Entry, aggregate, allocate,
    measure, passed, protected,
)
from threat_detection.ingestion.simulation.scenarios import Scenario


def test_protected_days_cannot_be_replaced_even_by_top_orders():
    current = {"a": Entry(75, 1, "api_abuse", None, "api"),
               "b": Entry(70, 2, "automated_trading", None, "cancels"),
               "c": Entry(68, 3, TAKEOVER, None, "order")}
    orders = {key: Entry(1, index, TAKEOVER, None, "") for index, key in enumerate("abd")}
    selected = allocate(current, orders)
    assert protected(selected) == protected(current)
    assert set(selected) == {"a", "b", "d"}
    with pytest.raises(ValueError):
        allocate(current, {"a": orders["a"]})


def test_paired_changes_and_wrong_family_credit():
    hit = Scenario("incident", TAKEOVER, True)
    replacement = Scenario("phone", REPLACEMENT, False)
    current = {"a": Entry(60, 1, TAKEOVER, hit, ""),
               "b": Entry(55, 2, TAKEOVER, None, "")}
    selected = {"c": Entry(.9, 3, TAKEOVER, replacement, ""),
                "d": Entry(.8, 4, TAKEOVER, Scenario("api", "api_abuse", True), "")}
    assert measure(selected, current) == dict(hits=0, gained=0, lost=1, replacements=1, other=1)


def test_sign_test_ignores_ties_and_stress_can_veto():
    def result(new_hits):
        new = dict(hits=new_hits, gained=new_hits, lost=0, replacements=0, other=1-new_hits)
        old = dict(hits=0, gained=0, lost=0, replacements=0, other=1)
        return dict(events=10, protected_total=2, order_slots=1,
                    scores={POLICY: old, PRIMARY: new, PROFILE: old})
    primary = aggregate({i: result(int(i < 7)) for i in range(10)})
    assert primary["sign_test_p"] == 2 / 128
    assert primary["wins"] == 7 and primary["ties"] == 3
    stress = aggregate({1: result(0)})
    assert passed(primary, stress)
    stress["totals"][POLICY]["hits"] = 1
    assert not passed(primary, stress)
