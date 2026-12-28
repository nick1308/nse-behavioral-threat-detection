from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import pytest

from threat_detection.api import main, risk_routes
from threat_detection.api.risk_store import RiskStore, Conflict
from threat_detection.detection.order_check import OrderReply
from threat_detection.detection.review import ReviewExperiment
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS
from threat_detection.ingestion.simulation.order_demo import submissions, START


client = TestClient(main.app)
PROVIDER = {"Authorization": "Bearer " + "p"*32}
ANALYST = {"Authorization": "Bearer " + "a"*32}
WRITE = "/v2/provider/order-responses"
READ = "/v2/order-check"
order, sibling = list(submissions())[:2]
params = {"account": order.account_id, "event": order.event_id}


def reply(**changes):
    data = dict(order=order, reference="receipt-1", channel="registered_callback",
                outcome="disputed", observed_at=START + timedelta(seconds=10))
    return OrderReply(**{**data, **changes})


@pytest.fixture(scope="module")
def model():
    fitted = ReviewExperiment()
    fitted.fit(*(list(BrokerageEventSource(replace(PRESETS[k], accounts=10)).observations())
                 for k in ("train", "calibration")), forest_only=True)
    return fitted


@pytest.fixture
def workspace(tmp_path, model, monkeypatch):
    w = risk_routes.Workspace(tmp_path / "risk.db", model_provider=lambda: model)
    monkeypatch.setattr(risk_routes, "_workspace", w)
    monkeypatch.setenv("THREAT_DETECTION_API_KEY", "a"*32)
    monkeypatch.setenv("THREAT_DETECTION_VERIFIER_KEY", "p"*32)
    yield w
    w.store.close()
    w.demo.close()


def test_separate_provider_role_and_disabled_by_default(workspace, monkeypatch):
    payload = reply().model_dump(mode="json")
    assert client.post(WRITE, headers=ANALYST, json=payload).status_code == 401
    assert client.post(WRITE, json=payload).status_code == 401
    assert client.get(READ, params=params, headers=PROVIDER).status_code == 401
    assert client.post(WRITE, headers=PROVIDER, json=payload).status_code == 409
    for key in ("", "short", "a"*32):
        monkeypatch.setenv("THREAT_DETECTION_VERIFIER_KEY", key)
        assert client.post(WRITE, headers=PROVIDER, json=payload).status_code == 503
    monkeypatch.delenv("THREAT_DETECTION_API_KEY")
    monkeypatch.setenv("THREAT_DETECTION_VERIFIER_KEY", "p"*32)
    assert client.post(WRITE, headers=PROVIDER, json=payload).status_code == 503


@pytest.mark.parametrize("change", [
    {"account_id": "another"}, {"session_id": "another"}, {"event_id": "ticket-3"},
    {"quantity": 4}, {"order_type": "sell"}, {"symbol": "other"}, {"order_value": 1500},
    {"timestamp": (START + timedelta(seconds=2)).isoformat()},
])
def test_binding_includes_original_order_details(workspace, model, change):
    workspace.store.submit([order], model)
    changed = order.model_copy(update=change)
    with pytest.raises(Conflict):
        workspace.store.record_reply(reply(order=changed))
    assert workspace.store.summary()["order_responses"] == 0


def test_receipt_clock_restart_idempotency_and_conflicts(tmp_path, model):
    path = tmp_path/"responses.db"
    store = RiskStore(path)
    try:
        original = store.submit([order, sibling], model)
        after = START + timedelta(minutes=5)
        with pytest.raises(ValueError):
            store.record_reply(reply(), clock=START)
        with ThreadPoolExecutor(max_workers=4) as pool:
            writes = list(pool.map(lambda _: store.record_reply(reply(), clock=after), range(8)))
        assert sum(r["duplicate"] for r in writes) == 7
        assert store.order_check(*params.values(), as_of=after-timedelta(seconds=1))["status"] == "unavailable"
        assert store.order_check(*params.values(), as_of=after)["status"] == "disputed"
        with pytest.raises(Conflict):
            store.record_reply(reply(outcome="confirmed"))
    finally:
        store.close()
    store = RiskStore(path)
    try:
        store.record_reply(reply(reference="reply-2", outcome="confirmed"))
        store.record_reply(reply(reference="reply-3", outcome="inconclusive"))
        history = store.order_check(*params.values())
        assert history["status"] == "conflicting" and history["needs_review"]
        assert history["terms"]["quantity"] == 3 and len(history["responses"]) == 3
        assert store.order_check(order.account_id, sibling.event_id)["status"] == "unavailable"
        assert store.summary()["disputed_orders"] == 1
        assert store.submit([order, sibling], model) == [dict(r, duplicate=True) for r in original]
    finally:
        store.close()


def test_label_injection_and_future_data_rejected(workspace):
    payload = reply().model_dump(mode="json")
    for key, value in [("is_attack", True), ("scenario", "incident"), ("attack_type", "x"),
                       ("received_at", START.isoformat()), ("session_evidence", {})]:
        for body in (dict(payload, **{key: value}), dict(payload, order=dict(payload["order"], **{key: value}))):
            assert client.post(WRITE, json=body, headers=PROVIDER).status_code == 422
    for wrong in (dict(payload["order"], event_type="LOGIN"), dict(payload["order"], success=False),
                  dict(payload["order"], symbol=None), dict(payload["order"], order_type=None)):
        assert client.post(WRITE, json=dict(payload, order=wrong), headers=PROVIDER).status_code == 422
    for t in (START, datetime.now(timezone.utc)+timedelta(hours=1)):
        assert client.post(WRITE, json=dict(payload, observed_at=t.isoformat()), headers=PROVIDER).status_code == 422
    assert client.post("/v2/score", json=dict(payload["order"], outcome="disputed"),
                       headers=ANALYST).status_code == 422


def test_low_score_dispute_visible_and_demo_isolation(workspace):
    client.post("/v2/demo/replay?preset=orders", headers=ANALYST).raise_for_status()
    data = reply().model_dump(mode="json")
    assert client.post(WRITE, headers=PROVIDER, json=data).status_code == 409
    assert client.get(READ, params=params, headers=ANALYST).status_code == 404
    original = client.post("/v2/score", headers=ANALYST, json=data["order"]).raise_for_status().json()
    assert not original["review"]
    assert client.post(WRITE, headers=PROVIDER, json=data).json() == {"duplicate": False}
    assert client.post(WRITE, headers=PROVIDER, json=data).json() == {"duplicate": True}
    details = client.get(READ, params=params, headers=ANALYST).json()
    assert details["status"] == "disputed"
    assert "session_id" not in str(details)
    assert client.get(READ, params=dict(params, demo=True), headers=ANALYST).json()["status"] == "unavailable"
    assert client.get("/v2/events?disputed=true", headers=ANALYST).json()["total"] == 1
    assert client.get("/v2/events?disputed=true&alerts=true", headers=ANALYST).json()["total"] == 0
    assert client.get("/v2/overview?demo=true", headers=ANALYST).json()["disputed_orders"] == 2
    assert client.get("/v2/overview", headers=ANALYST).json()["cases"] == 0
    assert client.get(READ, params=dict(params, demo=True, generation="old"), headers=ANALYST).status_code == 409
