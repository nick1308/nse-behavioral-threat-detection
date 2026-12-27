from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone, timedelta
import sqlite3

import pytest

from threat_detection.api.risk_store import RiskStore, Capacity, Conflict
from threat_detection.detection.review import ReviewExperiment, priority
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import PRESETS, BrokerageEventSource
from threat_detection.ingestion.simulation.session_demo import walkthrough


@pytest.fixture(scope="module")
def model():
    fitted = ReviewExperiment()
    fitted.fit(*(list(BrokerageEventSource(replace(PRESETS[k], accounts=12)).observations())
                 for k in ("train", "calibration")), forest_only=True)
    return fitted


def request(i, account="test", second=None):
    at = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=i/4 if second is None else second)
    return NormalizedEvent(event_id=str(i), account_id=account, timestamp=at.isoformat(),
                           event_type="API_REQUEST", session_id="s", client_id="client")


def test_session_evidence_restart_rollback_and_retry(tmp_path, model):
    path = tmp_path / "sessions.db"
    events = [e for e in walkthrough() if e.account_id == "SESSION-02"]
    initial, second, final, logout = events[:-3], *events[-3:]
    store = RiskStore(path)
    assert store.submit(initial, model)[-1]["session_evidence"]["order_count"] == 1
    store.close()
    store = RiskStore(path)
    try:
        with pytest.raises(Conflict, match="Late"):
            store.submit([second, initial[0].model_copy(update={"event_id": "late"})], model)
        store.db.execute("CREATE TRIGGER fail BEFORE INSERT ON risk_accounts BEGIN SELECT RAISE(ABORT,'fail'); END")
        with pytest.raises(sqlite3.IntegrityError):
            store.submit([second], model)
        store.db.execute("DROP TRIGGER fail")
        assert store.summary()["events"] == len(initial)
        mid, repeat = store.submit([second, second], model)
        assert repeat == {**mid, "duplicate": True}
        assert mid["session_evidence"]["submitted_value"] == 2400
        assert not mid["session_evidence"]["sequence_signal"]
        cached, last, end = store.submit([second, final, logout], model)
        assert cached == repeat
        assert last["session_evidence"]["sequence_signal"]
        assert last["session_evidence"]["submitted_value"] == 3600
        assert "session_evidence" not in end
        assert last.pop("duplicate") is False  # transport flag, absent from stored evidence
        assert store.event_page(10, 0, session_filter="sequence")["events"] == [last]
    finally:
        store.close()


def test_session_is_observational_only(model, monkeypatch):
    from threat_detection.features.session import SessionHistory

    def replay():
        store = RiskStore(":memory:")
        try:
            rows = store.submit(list(walkthrough()), model)
            for row in rows:
                row.pop("session_evidence", None)
            return rows, store.cases(), store.summary()
        finally:
            store.close()

    enhanced = replay()
    monkeypatch.setattr(SessionHistory, "observe", lambda *args: None)
    assert replay() == enhanced


def test_transaction_rolls_back_even_after_event_and_case_writes(model):
    store = RiskStore(":memory:", max_events=22)
    assert store.submit([request(i) for i in range(20)], model)[-1]["review"]
    before = store.case(1)
    with pytest.raises(Capacity):
        store.submit([request(i) for i in range(20, 24)], model)
    assert store.case(1) == before
    assert store.summary()["events"] == 20
    assert "21 requests" in store.submit([request(20)], model)[0]["explanation"]
    store.db.execute("CREATE TRIGGER fail BEFORE INSERT ON risk_accounts BEGIN SELECT RAISE(ABORT,'fail'); END")
    with pytest.raises(sqlite3.IntegrityError):
        store.submit([request(21)], model)
    assert store.summary()["events"] == 21
    store.close()


def test_restart_parity_with_frozen_model_and_unchanged_batch_boundaries(tmp_path, model):
    events = list(BrokerageEventSource(PRESETS["development"]).observations())
    expected = model.score(events)["with_forest"]
    path = tmp_path / "test.db"
    store = RiskStore(path)
    results = []
    for start in range(0, len(events), 383):
        store.close()
        store = RiskStore(path)
        results.extend(store.submit(events[start:start+383], model))
    assert [r["baseline_score"] for r in results] == [d.score for d in expected]
    for result, event in zip(results, events, strict=True):
        if event.event_type == "ORDER":
            assert result["symbol"] == event.symbol
        if "trace" in result:
            trace = result["trace"]
            assert trace["correlated"] <= trace["assisted"] <= 1.500001 * trace["correlated"]
            assert priority(trace["assisted"], trace["cutoff"]) == result["baseline_score"]
    assert any(r.get("trace") for r in results)
    assert store.summary()["accounts"] == 50
    assert store.summary()["alerts"] == sum(r["review"] for r in results)
    assert all(r["case_id"] is not None for r in results if r["review"])
    assert store.submit([events[0]], model)[0] == {**results[0], "duplicate": True}
    assert store.summary()["events"] == len(events)
    store.close()


def test_retries_conflicts_and_global_time_watermark(model):
    store = RiskStore(":memory:")
    a, b = store.submit([request(3), request(3)], model)
    assert b == {**a, "duplicate": True}
    with pytest.raises(Conflict, match="reused"):
        store.submit([request(4), request(3, second=100)], model)
    with pytest.raises(Conflict, match="Late"):
        store.submit([request(2, "other")], model)
    with pytest.raises(Conflict, match="reused"):
        store.submit([request(4), request(4, second=10)], model)
    assert store.accounts()[0]["event_count"] == 1
    assert not store.submit([request(3, "other")], model)[0]["duplicate"]
    assert len(store.timeline("test")) == 1
    store.close()


def test_two_workers_process_same_id_once(tmp_path, model):
    path = tmp_path / "test.db"
    stores = [RiskStore(path), RiskStore(path)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda i: stores[i % 2].submit([request(1)], model)[0], range(8)))
    assert sum(r["duplicate"] for r in results) == 7
    assert stores[0].summary()["events"] == 1
    for store in stores:
        store.close()


def test_case_current_priority_audit_and_new_evidence(model):
    store = RiskStore(":memory:")
    scores = store.submit([request(i) for i in range(30)], model)
    case, = store.cases()
    assert case["peak"] == max(r["risk_score"] for r in scores)
    assert case["alerts"] == sum(r["review"] for r in scores)
    assert store.accounts()[0]["priority"] == case["peak"]
    closed = store.update(case["id"], "legitimate", "Reviewed with operator", case["revision"])
    assert store.accounts()[0]["priority"] == 0
    with pytest.raises(Conflict):
        store.update(case["id"], "escalated", "Stale tab", case["revision"])
    assert store.submit([request(29)], model)[0]["duplicate"]
    assert store.case(case["id"]) == closed
    store.submit([request(30)], model)
    reopened = store.case(case["id"])
    assert [a["status"] for a in reopened["actions"]] == ["open", "legitimate", "open"]
    store.submit([request(i+100, second=86400+i/4) for i in range(30)], model)
    assert len(store.cases()) == 2
    assert store.summary()["pending_accounts"] == 1
    store.close()


def test_storage_excludes_unused_telemetry_and_bounds_inputs(model):
    store = RiskStore(":memory:", max_accounts=1)
    store.submit([request(1).model_copy(update={"ip_address":"192.0.2.10"})], model)
    with pytest.raises(Capacity):
        store.submit([request(2, "other")], model)
    assert "192.0.2.10" not in "".join(store.db.iterdump())
    with pytest.raises(ValueError):
        store.submit([request(3, "a"*257)], model)
    assert store.summary()["accounts"] == 1
    store.close()
