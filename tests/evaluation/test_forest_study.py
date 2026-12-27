from contextlib import closing
from datetime import date
from dataclasses import replace

import pytest
from sklearn.neighbors import NearestNeighbors

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.review import _extract, ReviewExperiment
from threat_detection.evaluation import forest_study as study
from threat_detection.evaluation.april_cases import pairs
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS


def samples():
    return pairs([(date(2026, 4, i), {"TCS": 100+i}) for i in range(1, 21)])


def test_april_design():
    ids = set()
    for index, category, prior, arms in samples():
        account = prior[0].account_id
        assert account not in ids
        ids.add(account)
        assert len({r.session_id for r in prior}) == (2, 6, 14)[index % 3]
        for arm in arms:
            stream = prior+arm
            assert {r.account_id for r in stream} == {account}
            assert len({r.event_id for r in stream}) == len(stream)
            assert stream == sorted(stream, key=lambda r: r.timestamp)
            assert all("is_attack" not in r.model_dump() for r in stream)
    assert len(ids) == 360


@pytest.fixture(scope="module")
def models():
    inputs = [list(BrokerageEventSource(replace(PRESETS[k], accounts=12)).observations())
              for k in ("train", "calibration")]
    deployed = ReviewExperiment()
    deployed.fit(*inputs, forest_only=True)
    return deployed, study.fit(*inputs), inputs


def test_ablation_matches_store_and_keeps_cutoff(models):
    deployed, model, inputs = models
    assert model.limits["with_forest"] == deployed.limits["with_forest"]
    for i, _, prior, arms in samples():
        if i >= 3:
            break
        for arm in arms:
            stream = prior+arm
            with closing(RiskStore(":memory:")) as store:
                live = store.submit(stream, deployed)
            features = _extract(stream)
            replay = list(study.score(model, stream, features))
            assert [r["with_forest"] for r in replay] == [r["risk_score"] for r in live]
            assert [r["removed"] for r in replay] == [
                r.get("trace", {}).get("without_forest", 0) for r in live]
            assert all(r["removed"] < 50 or r["with_forest"] >= 50 for r in replay)
            assert all(not any(r.values()) for r, f in zip(replay, features) if f is None)


def test_reject_training_and_calibration_leakage(models):
    _, model, inputs = models
    for batch in inputs:
        with pytest.raises(ValueError, match="overlaps"):
            list(study.score(model, batch[:1], [None]))


def test_neighbour_distance_and_empty_batch(models):
    _, model, _ = models
    assert study.evidence(model, [None]) == {"forest": [], "lof": [], "knn": []}
    items = _extract(next(samples())[2])
    vectors = [f.vector for f in items if f]
    scaler, lof = model.models._models["lof"]
    neighbours = NearestNeighbors(n_neighbors=20, algorithm="kd_tree").fit(lof._fit_X)
    expected = neighbours.kneighbors(scaler.transform(vectors))[0][:, -1]
    assert study.evidence(model, items)["knn"] == pytest.approx(expected)


def test_paired_accounting_counts_swaps_and_delays():
    stats = study.contrasts()
    selected = {m: {1: 3, 2: 5, 3: 9} for m in study.METHODS}
    selected["correlated"] = {1: 4, 2: 1, 4: 2}
    study.compare(stats, selected)
    assert stats["correlated"] == dict(hits=3, earlier=1, later=1, added=1, lost=1)
