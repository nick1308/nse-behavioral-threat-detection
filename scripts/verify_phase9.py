"""Cross-check locally generated Phase 9 JSON against the published summaries."""
import argparse
import csv
import json
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1]/"docs"


def verify(report):
    if (report["policy"], report["model"], report["history_price"], report["equity_days"]) != (
            "review-5.1", "synthetic-forest-107-208-v1", "open", 160):
        raise ValueError("Wrong policy or data version")
    cases = []
    timings = []
    for r in report["scenarios"]:
        for arm in ("incident", "lookalike", "confirmed"):
            if arm not in r:
                continue
            item = r[arm]
            if item["hit"] != bool(item["alerts"]):
                raise ValueError("Hit disagrees with alert count")
            cases.append([r["symbol"], r["category"], r["size"], arm, item["prior_alerts"],
                          item["alerts"], item["cases"], item["seconds"], "|".join(item["patterns"])])
    for name, sample in report["timing"].items():
        for row in sample["trials"]:
            timings.append([name, row["seed"], row["original"]["alerts"], row["original"]["probes"],
                            row["clustered"]["alerts"], row["clustered"]["probes"]])
    for name, rows, count in (("cases", cases, 256), ("timing", timings, 100)):
        with (DOCS/f"phase9-{name}.csv").open(newline="") as stream:
            expected = list(csv.reader(stream))[1:]
        actual = [["" if v is None else str(v) for v in row] for row in rows]
        if len(actual) != count or actual != expected:
            raise ValueError(f"Mismatch in {name}")
        print("PASS", count, name, "rows")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    verify(json.loads(parser.parse_args().report.read_text(encoding="utf-8-sig")))
