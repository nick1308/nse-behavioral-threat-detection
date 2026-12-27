import csv
from datetime import date, timedelta
import json
from pathlib import Path

import pytest

from threat_detection.evaluation.may_sessions import pairs, load_days
from threat_detection.evaluation.session_study import FIXTURES, METHODS, aggregate, fingerprint, trial


def test_generated_pairs_are_deterministic_and_matched():
    # Fabricated prices for the CI generator check. Scoring the real May study requires the archives.
    days = [(date(2026, 5, 1)+timedelta(days=i), {"X": 101+i, "Y": 200+i}) for i in range(19)]
    samples = list(pairs(days))
    assert len(samples) == len({r[0] for r in samples}) == 360
    assert fingerprint(samples) == fingerprint(pairs(days))
    for _, _, depth, prior, (incident, control) in samples:
        assert len({e.session_id for e in prior}) == depth
        assert prior[-1].timestamp < incident[0].timestamp == control[0].timestamp
        assert all(e.account_id == incident[0].account_id for e in prior+incident+control)
        orders = [[(e.timestamp, e.quantity, e.price) for e in arm if e.event_type == "ORDER"]
                  for arm in (incident, control)]
        assert orders[0] == orders[1]
        assert all(set(e.model_dump()).isdisjoint({"is_attack", "attack_type", "scenario", "group"})
                   for e in prior+incident+control)
    assert any(arms[0] == arms[1] for *_, arms in samples)
    samples[-1][4][1].pop()
    assert fingerprint(samples) != fingerprint(pairs(days))


def test_wrong_archive_fails_before_scoring(tmp_path):
    first = Path("docs/may9.sha256").read_text().splitlines()[0].split()[1]
    (tmp_path/first).write_bytes(b"different bytes")
    with pytest.raises(ValueError, match="Unexpected May archive"):
        load_days(tmp_path)


def test_prior_flags_and_delay_zero_are_distinct_from_misses():
    def row(second, active=False, volume=False, sequence=False):
        return dict(timestamp=f"2026-05-04T10:00:{second:02d}+05:30", review=active,
                    session_evidence=dict(volume_signal=volume, sequence_signal=sequence))

    incident = trial([row(1, active=True), row(2, volume=True), row(3, sequence=True, volume=True),
                      row(11, active=True)], 1)
    control = trial([row(1, active=True), row(2), row(3, volume=True)], 1)
    result = aggregate([dict(incident=incident, control=control, identical=False)])
    assert result["active"]["prior_alerts"] == 1
    assert result["active"]["incident"]["median_delay_seconds"] == 9
    assert result["volume"]["incident"]["median_delay_seconds"] == 0
    assert result["volume"]["control"]["gained"] == 1
    assert result["sequence"]["control"]["flagged"] == 0
    assert result["sequence"]["incident"]["median_saved_seconds"] == 8


def test_published_counts_follow_from_all_pairs():
    report = json.loads(Path("docs/session-results.json").read_text())
    assert report["fixtures"] == FIXTURES
    with Path("docs/session-pairs.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [int(row["seed"]) for row in rows] == list(range(95001, 95361))
    assert report["overall"]["pairs"] == len(rows)
    for method in METHODS:
        for arm in ("incident", "control"):
            prefix = f"{arm}_{method}_"
            stats = report["overall"][method][arm]
            assert sum(row[prefix+"delay"] != "" for row in rows) == stats["flagged"]
            assert sum(int(row[prefix+"alerts"]) for row in rows) == stats["alerts"]
            assert not any(row[f"{arm}_active_delay"] and not row[prefix+"delay"] for row in rows)
            for row in rows:
                if row["identical"] == "True":
                    assert row[prefix+"delay"] == row[f"incident_{method}_delay"]
