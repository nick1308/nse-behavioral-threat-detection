"""Reproduce the May session trial or verify an existing replay against the published tables."""
import argparse
import csv
from io import StringIO
import json
from pathlib import Path

from threat_detection.evaluation.session_study import FIXTURES, GROUPS, METHODS, SEEDS, aggregate, run


def documents(report):
    rows = report["trials"]
    if report["fixtures"] != FIXTURES or [t["seed"] for t in rows] != list(range(95001, 95361)):
        raise ValueError("Wrong challenge or seed order")
    if set(map(int, report["populations"])) != set(SEEDS):
        raise ValueError("Missing population")
    for trial in rows:
        if trial["identical"] and trial["incident"] != trial["control"]:
            raise ValueError("Identical inputs scored differently")
        for method in METHODS:
            if trial["incident"][method]["prior"] != trial["control"][method]["prior"]:
                raise ValueError("Pair histories scored differently")
    if report["overall"] != aggregate(rows):
        raise ValueError("Incorrect overall results")
    for field, key, choices in (("groups", "group", GROUPS), ("depths", "depth", (2, 6, 12))):
        expected = {str(c): aggregate([t for t in rows if t[key] == c]) for c in choices}
        if report[field] != expected:
            raise ValueError(f"Incorrect {field}")
    table = StringIO()
    writer = csv.writer(table, lineterminator="\n")
    fields = ("seed", "group", "depth", "identical")
    measures = [(arm, method, prop) for arm in ("incident", "control")
                for method in METHODS for prop in ("delay", "alerts", "prior")]
    writer.writerow([*fields, *("_".join(m) for m in measures)])
    for trial in rows:
        writer.writerow([*(trial[key] for key in fields),
                         *(trial[a][m][p] for a, m, p in measures)])
    summary = {k: v for k, v in report.items() if k != "trials"}
    return {"session-pairs.csv": table.getvalue(),
            "session-results.json": json.dumps(summary, indent=2, allow_nan=False, sort_keys=True)+"\n"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, help="Use a saved run instead of scoring archives again")
    parser.add_argument("--write", action="store_true", help="Publish derived tables instead of checking them")
    args = parser.parse_args()
    report = (json.loads(args.report.read_bytes()) if args.report else
              json.loads(json.dumps(run(Path(".local-data/session9")), allow_nan=False)))
    for name, content in documents(report).items():
        path = Path("docs")/name
        if args.write:
            path.write_text(content, encoding="utf-8", newline="\n")
        if path.read_text(encoding="utf-8") != content:
            raise ValueError(f"Mismatch with {name}")
        print("PASS", name)
    for method in METHODS:
        result = report["overall"][method]
        print(method, "incident hits", result["incident"]["flagged"],
              "controls flagged", result["control"]["flagged"])


if __name__ == "__main__":
    main()
