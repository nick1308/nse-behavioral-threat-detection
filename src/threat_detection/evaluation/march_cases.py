"""Frozen follow-up observations. No imports from scoring or simulation logic."""
from datetime import datetime, timedelta, timezone
from random import Random

from threat_detection.ingestion.schema import NormalizedEvent

IST = timezone(timedelta(hours=5, minutes=30))
KINDS = ("account_takeover", "api_abuse", "automated_trading")


def fixtures(days):
    """Yield paired arms, with truth and external record availability kept separate."""
    for index in range(96):
        for k, kind in enumerate(KINDS):
            rng = Random(24001 + index*3 + k)
            symbol = rng.choice(sorted(days[0][1]))
            qty = rng.randint(4, 25)
            call_peak = rng.choice([1, 2, 4, 8])
            day = days[15+index % 4][0]
            start = datetime(day.year, day.month, day.day, rng.choice([10, 11, 13, 15]),
                             rng.randrange(10), tzinfo=IST)

            def row(at, uid, event_type, device="known", **fields):
                return NormalizedEvent(timestamp=at.isoformat(timespec="microseconds"),
                                       event_id=str(uid), account_id=f"sample-{index}",
                                       session_id=str(at.date()), device_id=device,
                                       event_type=event_type, **fields)

            prior = []
            for d, prices in days[:15]:
                at = datetime(d.year, d.month, d.day, rng.choice([10, 11]), 15, tzinfo=IST)
                prior.append(row(at, f"{d}-login", "LOGIN", success=True, auth_method="mfa"))
                prior.append(row(at+timedelta(seconds=10), f"{d}-order", "ORDER",
                                 price=prices[symbol], quantity=qty+rng.randint(-2, 2), symbol=symbol))
                for i in range(rng.randint(1, call_peak)):
                    prior.append(row(at+timedelta(seconds=20+i), f"{d}-{i}", "API_REQUEST",
                                     endpoint="/quotes", status_code=200, client_id="app"))
            price = days[15+index % 4][1][symbol]
            arms = [[], []]
            if k == 0:
                n = round(qty*rng.choice([1.2, 1.8, 2.5, 4, 7]))
                seconds = rng.randint(5, 240)
                for arm, method in zip(arms, ["mfa" if index % 5 == 0 else "password", "mfa"]):
                    arm.append(row(start, "login", "LOGIN", "other", auth_method=method, success=True))
                    arm.append(row(start+timedelta(seconds=seconds), "order", "ORDER", "other",
                                   symbol=symbol, quantity=n, price=price))
            elif k == 1:
                n = rng.randint(3, 22)
                gap = rng.uniform(.15, 2.5)
                for i in range(n):
                    at = start+timedelta(seconds=i*gap)
                    for j, arm in enumerate(arms):
                        # Every third pair is an ordinary successful refresh with identical observations.
                        code = 503 if j and index % 3 and i % 2 == 0 else 200
                        arm.append(row(at, i, "API_REQUEST", client_id="app",
                                       endpoint="/quotes", status_code=code))
            else:
                n = rng.randint(2, 10)
                gap = rng.uniform(1.5, 7)
                lifetime = rng.uniform(.1, 1.1)
                for i in range(n):
                    at = start+timedelta(seconds=gap*i)
                    delay = lifetime+rng.uniform(-.06, .06)
                    for j, arm in enumerate(arms):
                        # One third of controls are manual changes, the rest authorised algorithms.
                        dt = rng.uniform(1, 9) if j and index % 3 == 0 else delay
                        arm.append(row(at, i, "ORDER", symbol=symbol, quantity=qty, price=price))
                        arm.append(row(at+timedelta(seconds=dt), f"c{i}", "CANCEL_ORDER",
                                       original_order_id=str(i)))
            for arm in arms:
                arm.sort(key=lambda e: e.timestamp)
            yield index, kind, n, prior, arms
