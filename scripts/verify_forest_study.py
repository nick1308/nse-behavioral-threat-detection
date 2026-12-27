"""Reproduce study totals and independently cross-check the live policy through SQLite."""
from dataclasses import replace
import json
from pathlib import Path

from threat_detection.detection.risk import shared_model
from threat_detection.evaluation import phase5
from threat_detection.evaluation.forest_study import SEEDS, METHODS
from threat_detection.ingestion.simulation.benchmark import PRESETS


def verify(report):
    model = shared_model()
    if set(report["populations"]) != {str(seed) for seed in SEEDS}:
        raise ValueError("Missing population")
    fields = ("events", "active_days", "hits", "controls_flagged", "reviews", "false_reviews",
              "precision_at_10", "alerts", "mean_delay_seconds", "by_type")
    for seed, results in report["populations"].items():
        live = phase5.replay(replace(PRESETS["evaluation"], seed=int(seed)), model)["candidate"]
        for field in fields:
            if live[field] != results["with_forest"][field]:
                raise ValueError(f"Store mismatch on {seed} for {field}")
        print("PASS", seed, live["events"], "events", live["reviews"], "reviews", flush=True)
    print("Policy, April hits, April controls flagged, simulator hits, simulator false investigations")
    for method in METHODS:
        totals = [sum(group[method]["hits"] for key, group in report["april"].items()
                      if key.endswith("/"+arm)) for arm in ("incident", "control")]
        totals.extend(sum(group[method][field] for group in report["populations"].values())
                      for field in ("hits", "false_reviews"))
        print(method, *totals, sep=", ")


if __name__ == "__main__":
    verify(json.loads((Path(__file__).resolve().parents[1]/"docs/forest-results.json").read_text()))
