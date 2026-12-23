from dataclasses import replace
import json

import pytest

from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation import BrokerageEventSource
from threat_detection.ingestion.simulation.benchmark import PRESETS, audit, export


def test_disjoint_account_splits_and_clean_training():
    assert len({config.seed for config in PRESETS.values()}) == len(PRESETS)
    training = BrokerageEventSource(PRESETS["train"])
    calibration = BrokerageEventSource(PRESETS["calibration"])
    evaluation = BrokerageEventSource(PRESETS["evaluation"])
    all_ids = [p.account_id for source in (training, calibration, evaluation) for p in source.profiles]
    assert len(set(all_ids)) == len(all_ids) == 1250
    assert not training.plan and not calibration.plan
    assert len(evaluation.plan) == 20


def test_cli_audit_and_export(monkeypatch, tmp_path, capsys):
    from threat_detection.ingestion.simulation.__main__ import main

    destination = tmp_path / "simulation"
    monkeypatch.setattr("sys.argv", ["simulation", "--preset", "train", "--seed", "9",
                                     "--accounts", "2", "--export", str(destination)])
    main()
    assert "Checks passed" in capsys.readouterr().out
    manifest = json.loads((destination / "manifest.json").read_text())
    assert manifest["config"]["seed"] == 9 and manifest["summary"]["accounts"] == 2
    assert (destination / "truth.jsonl").read_text() == ""
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 2


def test_export_boundaries_and_reproducible_counts(tmp_path):
    path = tmp_path / "dataset"
    source = BrokerageEventSource(PRESETS["development"])
    report = export(source, path)
    assert report == audit(source)
    manifest = json.loads((path / "manifest.json").read_text())
    assert manifest["summary"]["events"] == report["events"]
    ids = set()
    for line in (path / "events.jsonl").read_text().splitlines():
        event = NormalizedEvent.model_validate_json(line)
        assert event.event_id not in ids
        ids.add(event.event_id)
    assert len(ids) == report["events"]
    cases = [json.loads(line) for line in (path / "truth.jsonl").read_text().splitlines()]
    assert all(row["event_id"] in ids for row in cases)
    assert len({row["case_id"] for row in cases if row["incident"]}) == 6
    assert len({row["case_id"] for row in cases if not row["incident"]}) == 6
    for line in (path / "ledger.jsonl").read_text().splitlines():
        assert json.loads(line)["order_id"] in ids
    with pytest.raises(FileExistsError):
        export(source, path)


@pytest.mark.parametrize("change, error", [
    ({"cash_paise": 0}, "Ledger"),
    ({"filled": 999}, "Invalid fill"),
    ({"price_paise": 0}, "Invalid fill"),
])
def test_audit_rejects_inconsistent_ledger(change, error):
    source = BrokerageEventSource(PRESETS["development"])
    original = source.records

    def corrupted():
        for row in original():
            if row.update:
                yield replace(row, update=replace(row.update, **change))
            else:
                yield row

    source.records = corrupted
    with pytest.raises(ValueError, match=error):
        audit(source)
