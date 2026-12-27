import json

import pytest
from fastapi import HTTPException

from threat_detection.api.risk_routes import load_confirmations


@pytest.fixture
def config(tmp_path, monkeypatch):
    path = tmp_path/"approvals.json"
    monkeypatch.setenv("THREAT_DETECTION_CONFIRMATIONS_FILE", str(path))
    monkeypatch.delenv("THREAT_DETECTION_CONFIRMATIONS", raising=False)
    entry = dict(reference="approved", account_id="a", session_id="s", device_id="d",
                 kind="automation", max_cancels_per_minute=6,
                 valid_from="2026-03-01T00:00:00Z", valid_until="2026-03-01T01:00:00Z")
    return path, entry


def test_read_only_configuration_and_adjacent_windows(config):
    path, entry = config
    later = dict(entry, reference="next", valid_from=entry["valid_until"],
                 valid_until="2026-03-01T02:00:00Z")
    path.write_text(json.dumps([later, entry]), encoding="utf-8-sig")
    assert [g.reference for g in load_confirmations()] == ["next", "approved"]


@pytest.mark.parametrize("problem", ["missing", "overlap", "duplicate", "malformed", "blank", "mixed", "large"])
def test_reject_ambiguous_approval_configuration(config, monkeypatch, problem):
    path, entry = config
    if problem != "missing":
        path.write_text(json.dumps([entry]))
    if problem == "overlap":
        path.write_text(json.dumps([entry, dict(entry, reference="second")]))
    if problem == "duplicate":
        path.write_text(json.dumps([entry, dict(entry, account_id="other")]))
    if problem == "malformed":
        path.write_text("[")
    if problem == "blank":
        path.write_text(json.dumps([dict(entry, session_id=" ")]))
    if problem == "mixed":
        monkeypatch.setenv("THREAT_DETECTION_CONFIRMATIONS", "[]")
    if problem == "large":
        path.write_bytes(b" "*1048576+b"[]")
    with pytest.raises(HTTPException) as err:
        load_confirmations()
    assert err.value.status_code == 503
    assert "approved" not in err.value.detail
