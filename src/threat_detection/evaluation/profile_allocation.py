"""Separate capacity experiment, declared after the primary comparison."""
from dataclasses import replace
import json
from pathlib import Path

from threat_detection.detection.risk import POLICY, shared_model
from threat_detection.evaluation.phase9 import sampled_lifetimes
from threat_detection.evaluation.profile_study import PRIMARY, Ranker, replay
from threat_detection.ingestion.simulation.benchmark import PRESETS

SLOTS = {"account_takeover": 22, "api_abuse": 22, "automated_trading": 21}


def run(folder):
    ranker, active = Ranker(), shared_model()

    def measure(seed, lifetimes=(), **changes):
        config = replace(PRESETS["broker"], seed=seed, **changes)
        return replay(config, ranker, active, lifetimes, slots=SLOTS)

    times = tuple(max(1, round(t)) for t in sampled_lifetimes(folder) if t <= 60000)
    if not times:
        raise ValueError("Missing timing data")
    runs = {seed: measure(seed) for seed in range(28211, 28216)}
    totals = {}
    for model in (PRIMARY, POLICY):
        for name in (model, model + "_allocated"):
            totals[name] = {k: sum(r["scores"][name][k] for r in runs.values())
                            for k in runs[28211]["scores"][name]}
    return dict(slots=SLOTS, totals=totals, runs=runs,
                rounded=measure(28221, omit_devices=True, second_precision=True),
                original=measure(28222), resampled=measure(28222, times))


if __name__ == "__main__":
    print(json.dumps(run(Path(".local-data/phase9")), indent=2, allow_nan=False))
