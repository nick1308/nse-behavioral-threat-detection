"""A bounded historical trading calendar and shared synthetic prices in paise."""

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from random import Random

IST = timezone(timedelta(hours=5, minutes=30), "IST")
START = date(2025, 11, 1)
END = date(2026, 1, 29)  # 90 calendar days inclusive
# NSE CMTR/65587, CMTR/71775 and the additional closure in CMTR/72260.
HOLIDAYS = {date(2025, 11, 5), date(2025, 12, 25), date(2026, 1, 15), date(2026, 1, 26)}
OPEN = time(9, 15)
CLOSE = time(15, 30)
MINUTES = 375
# Illustrative starting values, never exchange quotes.
OPENING_PAISE = {
    "TCS": 345000, "INFY": 160000, "SBIN": 80000, "HDFCBANK": 97000,
    "RELIANCE": 143000, "ITC": 41000, "ICICIBANK": 130000, "LT": 355000,
}


def trading_days(start: date, end: date) -> tuple[date, ...]:
    """Reject unknown dates instead of assuming every weekday is a trading day."""
    if not START <= start <= end <= END:
        raise ValueError(f"Supported regular-session calendar is {START} through {END}")
    dates = (start + timedelta(days=i) for i in range((end - start).days + 1))
    return tuple(day for day in dates if day.weekday() < 5 and day not in HOLIDAYS)


@dataclass(frozen=True)
class MarketDay:
    day: date
    prices: dict[str, tuple[int, ...]]
    volatile: bool

    def quote(self, symbol: str, at: datetime) -> int:
        if at.utcoffset() is None:
            raise ValueError("Timezone required")
        local = at.astimezone(IST)
        if local.date() != self.day or not OPEN <= local.time() < CLOSE:
            raise ValueError("Outside regular session")
        index = (local.hour - OPEN.hour) * 60 + local.minute - OPEN.minute
        return self.prices[symbol][index]


def market_days(days: tuple[date, ...], seed: int, volatile_days: frozenset[date]):
    """One common path per instrument. Only the current day's prices are needed."""
    last = OPENING_PAISE.copy()
    for day in days:
        rng = Random(f"market/{seed}/{day}")
        volatile = day in volatile_days
        scale = 3 if volatile else 1
        common = [rng.randint(-4, 4) * scale for _ in range(MINUTES)]
        prices = {}
        for symbol, previous in last.items():
            path = []
            for market_move in common:
                change_bps = market_move + rng.randint(-6, 6) * scale
                previous = max(1, (previous * (10000 + change_bps) + 5000) // 10000)
                path.append(previous)
            prices[symbol] = tuple(path)
            last[symbol] = previous
        yield MarketDay(day, prices, volatile)
