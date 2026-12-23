import math
from random import Random

import pytest

from threat_detection.detection.novelty import NoveltyModels


def test_rare_rows_rank_higher_and_queries_do_not_change_the_reference():
    rng = Random(7)
    rows = [(rng.gauss(0, 1), rng.gauss(0, 10000)) for _ in range(2200)]
    model = NoveltyModels()
    model.fit(rows)
    ordinary = (0.0, 0.0)
    distant = (20.0, 200000.0)
    queries = [ordinary, distant, ordinary]
    results = model.evidence(queries)
    assert set(results) == {"forest", "lof"}
    single = model.evidence([ordinary])
    for name, values in results.items():
        assert values[0] == values[2] == single[name][0]
        assert values[1] > values[0]
    model.fit(rows)
    assert model.evidence(queries) == results


def test_lof_unit_changes_leave_the_same_neighbourhoods():
    rng = Random(13)
    rows = [(rng.random(), rng.random()) for _ in range(140)]
    queries = [(0.5, 0.5), (1.8, 0.5)]
    model = NoveltyModels()
    model.fit(rows)
    original = model.evidence(queries)["lof"]
    model.fit([(a, b * 10000) for a, b in rows])
    assert model.evidence([(a, b * 10000) for a, b in queries])["lof"] == pytest.approx(original)


def test_duplicate_and_constant_inputs_produce_finite_evidence():
    model = NoveltyModels()
    model.fit([(0.0, 0.0)] * 80)
    result = model.evidence([(0.0, 0.0), (1.0, 0.0)])
    assert all(math.isfinite(value) for scores in result.values() for value in scores)
    assert model.evidence([]) == {"forest": [], "lof": []}


def test_invalid_or_missing_reference_and_mismatched_queries():
    model = NoveltyModels()
    with pytest.raises(RuntimeError, match="fit"):
        model.evidence([(1.0,)])
    for invalid in ([], [(1.0,)], [(0.0,), (math.nan,)], [(0.0,), (math.inf,)]):
        with pytest.raises(ValueError):
            model.fit(invalid)
    model.fit([(1.0,), (2.0,)])
    assert len(model.evidence([(1.5,)])["lof"]) == 1
    for invalid in ([(math.nan,)], [(1.0, 2.0)]):
        with pytest.raises(ValueError):
            model.evidence(invalid)
