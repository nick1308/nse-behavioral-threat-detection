from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from threat_detection.api import main, risk_routes
from threat_detection.detection.review import ReviewExperiment
from threat_detection.detection.risk import Confirmation
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS

client = TestClient(main.app)
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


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
    monkeypatch.delenv("THREAT_DETECTION_API_KEY", raising=False)
    yield w
    w.store.close()
    w.demo.close()


def event(i=0, kind="ORDER", **changes):
    return dict(event_id=str(i), account_id="A", session_id="s", device_id="phone",
                event_type=kind, timestamp=(START + timedelta(seconds=i)).isoformat(timespec="seconds"),
                **changes)


def test_broker_observations_are_descriptive_and_cannot_supply_approvals(workspace):
    login = event(0, "LOGIN", success=True, auth_method="mfa",
                  broker={"access_path": "app", "device_notice_sent": True})
    order = event(1, order_value=1900, client_id="desk",
                  broker={"access_path": "api", "strategy_ref": "desk-1"})
    blocked = dict(order, broker={**order["broker"], "outcome": "confirmed"})
    assert client.post("/v2/score/batch", json=[login, blocked]).status_code == 422
    assert client.get("/v2/summary").json()["events"] == 0
    scored = client.post("/v2/score/batch", json=[order, login]).raise_for_status().json()
    assert scored[0]["broker_observation"] == order["broker"]
    assert scored[0]["confirmation"] is None
    assert scored[1]["broker_observation"]["device_notice_sent"]
    assert client.post("/v2/score", json=order).json()["duplicate"]
    assert client.post("/v2/score", json=dict(order, broker={"access_path": "web"})).status_code == 409
    saved = client.get("/v2/events").json()["events"]
    assert saved[0]["broker_observation"] == order["broker"]
    assert "device_id" not in saved[1] and "client_id" not in saved[0]


def test_isolated_demo_repeatability_and_investigation_flow(workspace):
    assert not client.get("/v2/summary").json()["model_ready"]
    assert client.post("/v2/model/prepare").json()["calibration_days"] > 0
    assert client.get("/v2/summary").json()["model_ready"]
    original = client.post("/v2/score", json=event(order_value=100)).json()
    assert original["review"] is False
    first = client.post("/v2/demo/replay").json()
    assert first["accounts"] == 50 and first["cases"] > 0
    assert client.get("/v2/summary").json()["events"] == 1
    assert client.get("/v2/summary?demo=true").json()["events"] == first["events"]
    assert client.get("/v2/cases").json()["cases"] == []
    rows = client.get("/v2/cases?demo=true&status=open").json()["cases"]
    assert len(rows) == first["cases"]
    assert [r["peak"] for r in rows] == sorted([r["peak"] for r in rows], reverse=True)
    case = rows[0]
    url = f"/v2/cases/{case['id']}?demo=true"
    assert client.get(url).json()["actions"][0]["status"] == "open"
    timeline = client.get(f"/v2/accounts/{case['account']}/events?demo=true&limit=500")
    assert any(row["case_id"] == case["id"] for row in timeline.json()["events"])
    for name in ("is_attack", "attack_type", "scenario", "case_id_hidden", "device_id", "ip_address"):
        assert name not in timeline.text
    action = {"status": "investigating", "revision": case["revision"], "note": "Checking evidence"}
    assert client.patch(url, json=action).json()["actions"][-1]["note"] == action["note"]
    assert client.patch(url, json=action).status_code == 409
    assert client.post("/v2/demo/replay").json() == first
    assert client.get(url).json()["status"] == "open"
    assert client.get("/v2/accounts").json()["accounts"][0]["account"] == "A"
    assert client.get("/v2/cases/999").status_code == 404
    assert client.get("/v2/accounts?limit=501").status_code == 422
    assert client.post("/v2/demo/replay?preset=evaluation").status_code == 422


def test_session_comparison_filters_are_separate_from_reviews(workspace):
    replay = client.post("/v2/demo/replay?preset=session").json()
    assert (replay["events"], replay["accounts"]) == (46, 2)
    url = "/v2/events?demo=true&session_filter="
    both = client.get(url+"volume").json()
    assert both["total"] == 2
    assert {r["account_id"] for r in both["events"]} == {"SESSION-01", "SESSION-02"}
    assert client.get(url+"volume&account=SESSION-01").json()["total"] == 1
    result = client.get(url+"sequence").json()
    assert result["total"] == 1
    row = result["events"][0]
    assert row["account_id"] == "SESSION-02"
    assert row["session_evidence"] == dict(
        version="session-1", elapsed_seconds=180, prior_windows=6, median_value=1000,
        threshold=3000, order_count=3, submitted_value=3600, identity="new_device_password",
        qualifying_orders=3, qualifying_value=3600, volume_signal=True, sequence_signal=True)
    assert "device_id" not in row and "session_id" not in row
    assert client.get(url+"sequence&alerts=true").json()["total"] == int(row["review"])
    assert client.get(url+"unrecognized").status_code == 422
    assert client.get("/v2/events?session_filter=sequence").json()["total"] == 0
    assert client.post("/v2/score", json=event(session_evidence=row["session_evidence"])).status_code == 422


def test_mapped_ingestion_requires_config_and_cannot_supply_own_grants(workspace, monkeypatch):
    assert client.post("/v2/score/source", json={}).status_code == 503
    monkeypatch.setenv("THREAT_DETECTION_API_KEY", "test-key")
    monkeypatch.setenv("THREAT_DETECTION_FIELD_MAP", '{"account_id":"account"}')
    monkeypatch.setattr(main, "_source_api_key", "test-key")
    monkeypatch.setattr(main, "_broker_event_adapter", main._build_source_adapter())
    headers = {"Authorization": "Bearer test-key"}
    for route in ("/v2/summary", "/v2/accounts", "/v2/cases"):
        assert client.get(route).status_code == 401
    assert client.post("/v2/score", json=event()).status_code == 401
    payload = event(order_value=100)
    payload["account"] = payload.pop("account_id")
    response = client.post("/v2/score/source", headers=headers, json=payload)
    assert response.status_code == 200
    assert response.json()["account_id"] == "A"
    assert client.post("/v2/score", headers=headers, json=event(order_value=100)).json()["duplicate"]
    assert client.post("/v2/score", headers=headers, json=event(order_value=101)).status_code == 409
    for field in ("is_attack", "confirmation", "approved", "channel"):
        assert client.post("/v2/score", headers=headers, json=event(**{field: True})).status_code == 422


def test_coarse_cancellations_use_counts_and_respect_server_grant(workspace):
    workspace.confirmations = (Confirmation(account_id="A", session_id="s", device_id="phone",
        valid_from=START, valid_until=START+timedelta(minutes=1), max_cancels_per_minute=4,
        reference="approval-1", kind="automation"),)
    scores = []
    for i in range(5):
        client.post("/v2/score", json=event(2*i, order_value=100))
        response = client.post("/v2/score", json=event(2*i+1, "CANCEL_ORDER", original_order_id=str(2*i)))
        scores.append(response.json())
    assert scores[3]["confirmation"] == "approval-1" and not scores[3]["review"]
    assert scores[4]["review"] and scores[4]["pattern"] == "automated_trading"
    assert "regularity unavailable" in scores[4]["explanation"]
    assert client.post("/v2/score", json=event(-1)).status_code == 409
    assert client.get("/v2/summary").json()["events"] == 10


def test_invalid_configuration_fails_closed(monkeypatch):
    monkeypatch.setattr(risk_routes, "_workspace", None)
    monkeypatch.setenv("THREAT_DETECTION_CONFIRMATIONS", '[{"reference":"incomplete"}]')
    response = client.get("/v2/summary")
    assert response.status_code == 503
    assert "incomplete" not in response.text


def test_invalid_order_does_not_advance_history_and_login_outcome_is_explicit(workspace):
    assert client.post("/v2/score", json=event(2, price=100, quantity=2, order_value=10)).status_code == 422
    outcome = client.post("/v2/score", json=event(1, "LOGIN", success=False)).json()
    assert "Failed login" in outcome["explanation"]
    assert client.get("/v2/summary").json()["events"] == 1


def test_replacement_needs_confirmed_login_and_order_in_same_window(workspace):
    workspace.confirmations = (Confirmation(account_id="A", session_id="s", device_id="new",
        valid_from=START, valid_until=START+timedelta(days=1), max_order_value=2000,
        reference="replacement-test", kind="replacement"),)
    for i in range(3):
        client.post("/v2/score", json=event(2*i, "LOGIN", success=True))
        client.post("/v2/score", json=event(2*i+1, order_value=100))
    login = dict(event(10800, "LOGIN", success=True, auth_method="mfa"), device_id="new")
    client.post("/v2/score", json=login).raise_for_status()
    confirmed = client.post("/v2/score", json=dict(event(10801, order_value=1900), device_id="new")).json()
    assert confirmed["baseline_score"] >= 50 and not confirmed["review"]
    assert confirmed["confirmation"] == "replacement-test"
    assert confirmed["trace"]["without_forest"] < 50
    oversized = client.post("/v2/score", json=dict(event(10802, order_value=4000), device_id="new")).json()
    assert oversized["review"] and oversized["confirmation"] is None


def test_investigation_views_cover_full_workspace_and_reject_replaced_demos(workspace):
    empty = client.get("/v2/overview").json()
    assert empty["days"] == [] and empty["patterns"] == {}
    client.post("/v2/demo/replay").raise_for_status()
    view = client.get("/v2/overview?demo=true").json()
    params = {"demo": True, "generation": view["generation"]}
    assert view["events"] == sum(day["events"] for day in view["days"])
    assert view["alerts"] == sum(view["patterns"].values()) == sum(day["alerts"] for day in view["days"])
    assert view["cases"] == view["pending_cases"] == sum(view["pending_by_day"].values())
    queue = client.get("/v2/cases", params=dict(params, limit=1, status="pending")).json()
    case, = queue["cases"]
    assert queue["total"] == view["cases"] > 1
    account = case["account"]
    assert client.get("/v2/cases", params=dict(params, search=account.lower(),
                      pattern=case["peak_record"]["pattern"])).json()["cases"][0] == case
    assert client.get("/v2/accounts", params=dict(params, search="%")).json()["total"] == 0
    assert client.get("/v2/accounts", params=dict(params, pending=True)).json()["total"] == view["pending_accounts"]
    day = client.get("/v2/events", params=dict(params, account=account, day=case["day"], alerts=True)).json()
    assert day["total"] == case["alerts"]
    assert all(e["case_id"] == case["id"] for e in day["events"])
    entire = client.get("/v2/events", params=dict(params, limit=1, offset=view["events"]-1)).json()
    assert len(entire["events"]) == 1 and entire["total"] == view["events"]
    path = f"/v2/cases/{case['id']}"
    action = {"revision": case["revision"], "status": "resolved", "note": "Checked"}
    with workspace.replay_lock:
        assert client.patch(path, params=params, json=action).status_code == 409
        assert client.post("/v2/demo/replay").status_code == 409
    client.patch(path, params=params, json=action).raise_for_status()
    client.post("/v2/demo/replay?if_empty=true").raise_for_status()
    changed = client.get("/v2/overview?demo=true").json()
    assert changed["pending_cases"] == view["cases"] - 1
    assert changed["revisions"] == view["revisions"] + 1
    assert sum(changed["pending_by_day"].values()) == changed["pending_cases"]
    assert client.get(path, params=params).json()["status"] == "resolved"
    client.post("/v2/demo/replay").raise_for_status()
    assert client.patch(path, params=params, json=action).status_code == 409
    assert client.get("/v2/cases", params=params).status_code == 409
    assert client.get(path+"?demo=true").json()["status"] == "open"
    # Model preparation is process-wide. The two stores remain separate.
    assert client.get("/v2/overview").json() == {**empty, "model_ready": True}


def test_submitted_activity_updates_and_uses_indian_dates(workspace):
    assert client.get("/v2/overview").json()["events"] == 0
    for i in range(20):
        client.post("/v2/score", json=event(66600+i, "API_REQUEST", client_id="C")).raise_for_status()
    overview = client.get("/v2/overview").json()
    assert overview["days"] == [dict(day="2026-01-02", events=20, accounts=1, alerts=overview["alerts"])]
    assert overview["alerts"] > 0
    assert client.get("/v2/events?alerts=true").json()["total"] == overview["alerts"]
    assert client.get("/v2/events?limit=501").status_code == 422
    assert client.get("/v2/cases?pattern=unknown").status_code == 422


def test_batch_reorders_one_window_and_rejects_late_batches_atomically(workspace):
    path = "/v2/score/batch"
    rows = [event(i, "API_REQUEST") for i in (3, 1, 2, 1)]
    results = client.post(path, json=rows).json()
    assert [r["event_id"] for r in results] == ["3", "1", "2", "1"]
    assert "3 requests" in results[0]["explanation"]
    assert [r["duplicate"] for r in results] == [False, False, False, True]
    assert all(r["duplicate"] for r in client.post(path, json=rows).json())
    assert client.post(path, json=[event(4), event(0)]).status_code == 409
    assert client.post(path, json=[event(4), event(4, price=2)]).status_code == 409
    for invalid in ([], [event()] * 513, [event(4), event(5, is_attack=True)]):
        assert client.post(path, json=invalid).status_code == 422
    assert workspace.store.summary()["events"] == 3


def test_batch_requires_configured_key_and_preserves_tie_order(workspace, monkeypatch):
    monkeypatch.setenv("THREAT_DETECTION_API_KEY", "fixture")
    path = "/v2/score/batch"
    rows = [event(1, "API_REQUEST"), dict(event(1, "API_REQUEST"), event_id="second")]
    assert client.post(path, json=rows).status_code == 401
    result = client.post(path, json=rows, headers={"Authorization": "Bearer fixture"}).json()
    assert "2 requests" in result[1]["explanation"]
