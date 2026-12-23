"""Run a simulation from the repository with PYTHONPATH=src."""

import argparse
from dataclasses import replace
import json
from pathlib import Path

from .benchmark import PRESETS, audit, export
from .source import BrokerageEventSource


def main():
    parser = argparse.ArgumentParser(description="Generate and reconcile synthetic brokerage activity")
    parser.add_argument("--preset", choices=PRESETS, default="demo")
    parser.add_argument("--seed", type=int, help="Override seed for a sensitivity run")
    parser.add_argument("--accounts", type=int, help="Reference population, excluding extra cohorts")
    parser.add_argument("--export", type=Path, help="Write separate JSONL streams to a NEW directory")
    args = parser.parse_args()
    overrides = {k: v for k, v in vars(args).items() if k in ("accounts", "seed") and v is not None}
    try:
        config = replace(PRESETS[args.preset], **overrides)
        source = BrokerageEventSource(config)
        report = export(source, args.export) if args.export else audit(source)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(f"Offline simulation | {args.preset} | seed {config.seed} | {config.start} through {config.end}")
    print(f"{report['accounts']:,} accounts | {report['trading_days']} market days | "
          f"{report['events']:,} observable events")
    for field in ("event_types", "order_updates", "cases"):
        print(field.replace("_", " ").title(), json.dumps(report[field], sort_keys=True))
    print("Checks passed: chronology, order closure, balances, participation and scenario coverage.")
    if args.export:
        print(f"Exported to {args.export}")


if __name__ == "__main__":
    main()
