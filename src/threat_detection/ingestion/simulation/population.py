"""A stratified monthly participation benchmark with independent random streams."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from random import Random

from .market import END, OPENING_PAISE, START, trading_days

# NSE Market Pulse December 2025, Fig. 350. Units of 0.1 lakh. Index 0 = one day.
FREQUENCIES = (516, 219, 119, 78, 54, 40, 31, 25, 20, 17, 14, 12, 11, 10, 9, 8, 8, 8, 15)


@dataclass(frozen=True)
class SimulationConfig:
    accounts: int = 500
    seed: int = 42
    start: date = START
    end: date = END
    volatile_days: frozenset[date] = frozenset()
    # Extra accounts for limited-history testing, outside the monthly reference.
    newcomers: int = 0
    returning: int = 0
    incidents: int = 0
    controls: int = 0
    second_precision: bool = False
    omit_devices: bool = False
    broker_context: bool = False

    def __post_init__(self):
        if self.accounts < 1 or self.newcomers < 0 or self.returning < 0:
            raise ValueError("Provide at least one reference account and nonnegative extras")
        if min(self.incidents, self.controls) < 0 or self.incidents + self.controls > self.accounts:
            raise ValueError("Cases must fit within the reference population")
        days = trading_days(self.start, self.end)
        if not days or not self.volatile_days.issubset(days):
            raise ValueError("Select valid trading days")
        if self.returning and len({d.month for d in days}) < 3:
            raise ValueError("Returning accounts require three months")


@dataclass(frozen=True)
class Profile:
    account_id: str
    cohort: str
    style: str
    channel: str
    symbols: tuple[str, ...]
    preferred_minute: int
    budget_paise: int
    active_days: frozenset[date]


def participation(count: int) -> list[int]:
    """Midpoint samples of the empirical CDF avoid losing rare groups to rounding."""
    result = []
    cumulative = 0
    for days, weight in enumerate(FREQUENCIES, 1):
        cumulative += weight
        target = (2 * count * cumulative + sum(FREQUENCIES)) // (2 * sum(FREQUENCIES))
        result.extend([days] * (target - len(result)))
    return result


def population(config: SimulationConfig) -> list[Profile]:
    months = defaultdict(list)
    for day in trading_days(config.start, config.end):
        months[day.month].append(day)
    reference = participation(config.accounts)
    schedules = [(n, "reference") for n in reference]
    schedules += [(1, "new") for _ in range(config.newcomers)]
    schedules += [(2, "returning") for _ in range(config.returning)]
    Random(f"profiles/{config.seed}").shuffle(schedules)
    profiles = []
    for index, (frequency, cohort) in enumerate(schedules):
        account_id = f"SIM-{config.seed}-{index:06d}"
        rng = Random(f"profile/{account_id}")
        active = set()
        for i, dates in enumerate(months.values()):
            if cohort == "new" and i != len(months) - 1:
                continue
            if cohort == "returning" and i == 1:
                continue
            # Keep the one-day and every-day endpoints on different month lengths.
            days = 1 + round((frequency - 1) * (len(dates) - 1) / 18)
            active.update(rng.sample(dates, days))
        if frequency <= 2:
            style = rng.choice(("occasional", "long_term"))
        else:
            style = "intraday" if frequency >= 10 else "active"
        # Permission is independent of incident assignment. Weights are design choices.
        channel = rng.choices(("manual", "api", "algo"), weights=(75, 15, 10))[0]
        profiles.append(Profile(
            account_id, cohort, style, channel,
            tuple(rng.sample(tuple(OPENING_PAISE), rng.randint(1, 4))),
            rng.randrange(0, 320), rng.choice((500000, 1000000, 2500000, 5000000)),
            frozenset(active),
        ))
    return profiles
