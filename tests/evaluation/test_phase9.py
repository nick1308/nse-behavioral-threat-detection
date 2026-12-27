from contextlib import closing
from datetime import datetime, timedelta
from hashlib import sha256

import pytest

from threat_detection.api.risk_store import RiskStore
from threat_detection.evaluation import phase9 as p
from threat_detection.evaluation.recovery import reorder, snapshot


def test_dates_and_market_contract():
    assert len(p.DATES) == 20 and len(p.SYMBOLS) == 8
    day = p.DATES[0]
    row = dict(TckrSymb="TCS", SctySrs="EQ", TradDt=day.isoformat(), Src="NSE",
               ClsPric="107", OpnPric="101", LwPric="100", HghPric="110")
    assert p.read_day([row], day, ["TCS"], price_field="OpnPric") == {"TCS": 101}
    for rows in ([], [row, row], [dict(row, Src="X")], [dict(row, ClsPric="nan")],
                 [dict(row, SctySrs="BE")], [dict(row, OpnPric="111")], [dict(row, TradDt="yesterday")]):
        with pytest.raises(ValueError):
            p.read_day(rows, day, ["TCS"], price_field="OpnPric")


def test_archive_mismatch_fails_before_scoring(tmp_path, monkeypatch):
    manifest = tmp_path/"hashes"
    names = [line.split()[1] for line in p.MANIFEST.read_text().splitlines()]
    manifest.write_text("".join(f"{sha256(b'fixture').hexdigest()}  {name}\n" for name in names))
    monkeypatch.setattr(p, "MANIFEST", manifest)
    for name in names:
        (tmp_path/name).write_bytes(b"fixture")
    assert len(p.archives(tmp_path)) == 25
    (tmp_path/names[-1]).write_bytes(b"changed")
    with pytest.raises(ValueError, match="Archive changed"):
        p.archives(tmp_path)


def test_market_links_and_partial_deletions():
    def row(t, kind, oid="7"):
        return [str(t), str(kind), oid, "", "", ""]
    pairs = p.matched([row(1, 1), row(1.1, 2), row(1.2, 3, "8"), row(1.3, 3)])
    assert pairs == [(1, 1.3, "7")]
    a, b = p.timing_events(pairs)
    assert a.event_id == b.original_order_id
    assert datetime.fromisoformat(b.timestamp)-datetime.fromisoformat(a.timestamp) == timedelta(seconds=.3)
    for rows in ([row(2, 1), row(1, 3)], [row(1, 1), row(2, 1)]):
        with pytest.raises(ValueError):
            p.matched(rows)


@pytest.mark.parametrize("kind", p.SIZES)
def test_matched_observations_and_label_separation(kind):
    prior = list(p.history([{"TCS": 100}]*15, "TCS"))
    for n in p.SIZES[kind]:
        left, right = [list(p.probe(kind, n, "TCS", 110, benign)) for benign in (False, True)]
        assert (left == right) == (kind == "automated_trading")
        for arm in (left, right):
            rows = prior+arm
            assert len({r.event_id for r in rows}) == len(rows)
            assert [r.timestamp for r in rows] == sorted(r.timestamp for r in rows)
            assert all(not {"is_attack", "attack_type", "benign"} & r.model_dump().keys() for r in rows)
            assert all(r.account_id == "fixture" for r in rows)
        assert [r.timestamp for r in left] == [r.timestamp for r in right]


def test_case_delay_and_missing_hit():
    rows = [dict(review=False, timestamp="2026-02-03T10:00:00+00:00")]
    assert p.measure(rows)["seconds"] is None
    rows.extend(dict(review=True, case_id=1, pattern="api_abuse", timestamp=f"2026-02-03T10:00:0{i}+00:00")
                for i in [3, 5])
    assert p.measure(rows) == dict(hit=True, alerts=2, cases=1, seconds=3, patterns=["api_abuse"])


def test_late_data_boundaries_and_capacity():
    rows = list(p.probe("api_abuse", 6, "TCS", 100, False))
    late = []
    result = list(reorder([(3, rows[3]), (0, rows[0]), (1, rows[1]), (4, rows[4])],
                          timedelta(seconds=1), 4, late))
    assert result == [rows[1], rows[3], rows[4]] and late == [(0, rows[0])]
    with pytest.raises(BufferError):
        list(reorder(enumerate(rows), timedelta(seconds=5), 2, []))


def test_backup_never_overwrites_existing_history(tmp_path):
    target = tmp_path/"copy.db"
    with closing(RiskStore(":memory:")) as db:
        snapshot(db, target)
        with pytest.raises(FileExistsError):
            snapshot(db, target)
    with closing(RiskStore(target)) as copy:
        assert copy.summary()["events"] == 0
