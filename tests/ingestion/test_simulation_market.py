from collections import Counter
from datetime import date, datetime, timedelta, timezone

import pytest

from threat_detection.ingestion.simulation.market import (
    END, IST, START, market_days, trading_days,
)
from threat_detection.ingestion.simulation.population import SimulationConfig, population


def test_benchmark_calendar_and_special_election_closure():
    days = trading_days(START, END)
    assert Counter(day.month for day in days) == {11: 19, 12: 22, 1: 19}
    assert all(day.weekday() < 5 for day in days)
    for day in ("2025-11-05", "2025-12-25", "2026-01-15", "2026-01-26"):
        assert date.fromisoformat(day) not in days
    with pytest.raises(ValueError):
        trading_days(START, END + timedelta(days=1))


def test_monthly_reference_and_optional_cohorts():
    config = SimulationConfig(newcomers=4, returning=3)
    customers = population(config)
    assert customers == population(config)
    assert customers != population(SimulationConfig(seed=43, newcomers=4, returning=3))
    assert len({p.account_id for p in customers}) == 507
    assert {p.channel for p in customers} == {"manual", "api", "algo"}
    november_counts = Counter()
    for profile in customers:
        active = Counter(day.month for day in profile.active_days)
        if profile.cohort == "reference":
            assert set(active) == {11, 12, 1}
            november_counts[active[11]] += 1
        elif profile.cohort == "new":
            assert set(active) == {1}
        else:
            assert set(active) == {11, 1}
    assert november_counts[1] == 213
    assert november_counts[19] == 6
    assert sum(november_counts.values()) == 500
    assert set(november_counts) == set(range(1, 20))


def test_reference_prices_are_shared_within_a_minute_and_replayable():
    days = trading_days(START, END)[:2]
    normal = list(market_days(days, 1, frozenset()))
    assert normal == list(market_days(days, 1, frozenset()))
    volatile = list(market_days(days, 1, frozenset([days[1]])))
    assert volatile[0] == normal[0] and volatile[1] != normal[1]
    at = datetime(2025, 11, 3, 9, 15, tzinfo=IST)
    assert normal[0].quote("TCS", at) == normal[0].quote(
        "TCS", (at + timedelta(seconds=59)).astimezone(timezone.utc)
    )
    for invalid in (at.replace(tzinfo=None), at - timedelta(seconds=1),
                    at.replace(hour=15, minute=30), at + timedelta(days=1)):
        with pytest.raises(ValueError):
            normal[0].quote("TCS", invalid)


@pytest.mark.parametrize("kwargs", [
    {"accounts": 0}, {"newcomers": -1}, {"start": END, "end": START},
    {"volatile_days": frozenset([date(2026, 1, 15)])},
    {"returning": 1, "end": date(2025, 11, 30)}, {"end": START},
])
def test_invalid_config_rejected(kwargs):
    with pytest.raises(ValueError):
        SimulationConfig(**kwargs)
