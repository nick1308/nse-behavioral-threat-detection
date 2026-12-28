"""Offline labelled fixtures, independent of detector code, thresholds and scores."""

from dataclasses import dataclass
from datetime import date
from random import Random

from .population import Profile, SimulationConfig

PAIRS = (
    ("account_takeover", "replacement_device"),
    ("api_abuse", "service_recovery"),
    ("automated_trading", "authorized_algo"),
)


@dataclass(frozen=True)
class Scenario:
    case_id: str
    name: str
    incident: bool


def schedule(config: SimulationConfig, profiles: tuple[Profile, ...]) -> dict[tuple[str, date], Scenario]:
    """One case per selected account on an existing active day in the final month."""
    rng = Random(f"allocation/{config.seed}")
    plan = {}
    candidates = [p for p in profiles if p.cohort == "reference"]
    rng.shuffle(candidates)
    # Allocate permission-sensitive fixtures first so other cases cannot exhaust them.
    specs = [(i % len(PAIRS), True) for i in range(config.incidents)]
    specs += [(i % len(PAIRS), False) for i in range(config.controls)]
    specs.sort(key=lambda item: item[0], reverse=True)
    for index, incident in specs:
        name = PAIRS[index][0 if incident else 1]
        for p in candidates:
            if not config.broker_context and name == "authorized_algo" and p.channel != "algo":
                continue
            if not config.broker_context and name == "automated_trading" and p.channel == "algo":
                continue
            break
        else:
            raise ValueError(f"No eligible account for {name}. Increase population or reduce cases.")
        candidates.remove(p)
        last_month = max(p.active_days).month
        day = rng.choice(sorted(d for d in p.active_days if d.month == last_month))
        case = Scenario(f"case-{rng.getrandbits(96):024x}", name, incident)
        plan[p.account_id, day] = case
    return plan
