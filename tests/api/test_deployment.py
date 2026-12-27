"""Deployment contract and interrupted transaction recovery."""
import os
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from threat_detection.api import deployment, risk_routes
from threat_detection.api.risk_store import RiskStore


@pytest.mark.parametrize("key,path", [("", "db"), ("short", "db"), (" " * 32, "db"),
                                      ("a"*32, ":memory:"), ("a"*32, "")])
def test_bad_configuration_fails_closed(monkeypatch, key, path):
    monkeypatch.setenv("THREAT_DETECTION_API_KEY", key)
    monkeypatch.setenv("THREAT_DETECTION_DB_PATH", path)
    with pytest.raises(RuntimeError):
        deployment.create_app()


def test_packaged_service(tmp_path, monkeypatch):
    key = "x"*32
    monkeypatch.setenv("THREAT_DETECTION_API_KEY", key)
    monkeypatch.setenv("THREAT_DETECTION_DB_PATH", str(tmp_path/"service.db"))
    w = risk_routes.Workspace(tmp_path/"service.db", model_provider=object)
    monkeypatch.setattr(risk_routes, "_workspace", w)
    try:
        with TestClient(deployment.create_app()) as client:
            for path in ("/", "/dashboard.js", "/dashboard.css", "/health", "/ready"):
                assert client.get(path).status_code == 200
            for path in ("/docs", "/openapi.json", "/events"):
                assert client.get(path).status_code == 404
            for path in ("/score", "/demo/replay", "/score/source"):
                assert client.post(path).status_code == 404
            assert client.get("/v2/summary").status_code == 401
            assert client.post("/v2/score/batch", json=[]).status_code == 401
            assert client.get("/v2/summary", headers={"Authorization": "Bearer "+key}).status_code == 200
            w.store.close()
            assert client.get("/ready").status_code == 503
            assert client.get("/health").status_code == 200
    finally:
        w.store.close()
        w.demo.close()


def test_interrupted_write(tmp_path):
    # Crash inside SQLite after the first insert of a new batch, before COMMIT.
    path = tmp_path/"crash.db"
    script = """
import os, sys
from threat_detection.api.risk_store import RiskStore
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.detection.risk import shared_model
store = RiskStore(sys.argv[1])
model = shared_model()
def row(i):
    return NormalizedEvent(account_id="A", event_id=str(i), session_id="s",
                           timestamp=f"2026-01-01T10:00:0{i}+05:30", event_type="API_REQUEST")
store.submit([row(0)], model)
store.db.create_function("interrupt_write", 0, lambda: os._exit(73))
store.db.execute("CREATE TEMP TRIGGER stop AFTER INSERT ON risk_events "
                 "BEGIN SELECT interrupt_write(); END")
store.submit([row(1),row(2)], model)
"""
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2]/"src"))
    child = subprocess.run([sys.executable, "-B", "-c", script, str(path)], env=env, timeout=120)
    assert child.returncode == 73
    store = RiskStore(path)
    try:
        assert store.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert store.summary()["events"] == 1
        assert store.db.execute("SELECT event FROM risk_events").fetchone()[0] == "0"
        assert store.db.execute("SELECT event_count FROM risk_accounts").fetchone()[0] == 1
    finally:
        store.close()
