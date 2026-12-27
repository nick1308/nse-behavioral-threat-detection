"""Unscored April challenge. Keep labels outside NormalizedEvent."""
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import TextIOWrapper
from pathlib import Path
from random import Random
from zipfile import ZipFile

from threat_detection.ingestion.schema import NormalizedEvent

IST = timezone(timedelta(hours=5, minutes=30))
KINDS = ("account_takeover", "api_abuse", "automated_trading")


def load_days(folder):
    from threat_detection.evaluation.phase9 import read_day
    manifest = Path(__file__).resolve().parents[3]/"docs"/"april9.sha256"
    days = []
    for line in manifest.read_text().splitlines():
        digest, name = line.split()
        path = folder/name
        day = datetime.strptime(name.split("_")[-3], "%Y%m%d").date()
        if sha256(path.read_bytes()).hexdigest() != digest or (day.year, day.month) != (2026, 4):
            raise ValueError("Unexpected April input")
        with ZipFile(path) as archive, archive.open(path.stem) as stream:
            prices = read_day(csv.DictReader(TextIOWrapper(stream, encoding="utf-8-sig")),
                              day, price_field="OpnPric")
        days.append((day, prices))
    if len(days) != 20 or [d for d, _ in days] != sorted({d for d, _ in days}):
        raise ValueError("Expected 20 distinct dates")
    return days


def pairs(days):
    for i in range(120):
        for k, category in enumerate(KINDS):
            rng = Random(420001+3*i+k)
            symbol = rng.choice(sorted(days[0][1]))
            qty = rng.randint(5, 40)
            hour = rng.choice([10, 12, 14])
            day, prices = days[14+i % 6]
            start = datetime(day.year, day.month, day.day, rng.choice([hour, 11, 13, 15]), 1, tzinfo=IST)

            def row(at, uid, kind, device="usual", **values):
                return NormalizedEvent(account_id=f"apr-{k}-{i}", session_id=str(at.date()),
                                       event_id=str(uid), timestamp=at.isoformat(timespec="milliseconds"),
                                       event_type=kind, device_id=device, **values)

            prior = []
            for d, quotes in days[14-(2, 6, 14)[i % 3]:14]:
                t = datetime(d.year, d.month, d.day, hour, 5, tzinfo=IST)
                prior.append(row(t, f"{d}-login", "LOGIN", auth_method="mfa", success=True))
                prior.append(row(t+timedelta(seconds=5), f"{d}-buy", "ORDER", symbol=symbol,
                                 quantity=qty+rng.randint(-3, 3), price=quotes[symbol]))
                for j in range(rng.randint(2, 7)):
                    prior.append(row(t+timedelta(seconds=20+j*4), f"{d}-{j}", "API_REQUEST",
                                     status_code=200, endpoint="/quotes", client_id="mobile"))
            arms = [[], []]
            if k == 0:
                # Split a purchase across distinct order tickets.
                tickets = rng.randint(2, 4)
                shares = max(1, round(qty*rng.uniform(1, 9)/tickets))
                gap = rng.randint(15, 105)
                for j, arm in enumerate(arms):
                    device = rng.choice(["usual", "other", "other", None])
                    method = "mfa" if j or i % 4 == 0 else "password"
                    arm.append(row(start, "login", "LOGIN", device, success=True, auth_method=method))
                    for n in range(tickets):
                        arm.append(row(start+timedelta(seconds=(n+1)*gap), n, "ORDER", device,
                                       quantity=shares, symbol=symbol, price=prices[symbol]))
            elif k == 1:
                # Two waves with variable spacing and mixed server recovery.
                count = rng.randint(3, 14)
                pause = rng.uniform(5, 75)
                for wave in range(2):
                    for n in range(count):
                        t = start+timedelta(seconds=wave*pause+n*rng.uniform(.25, 1.4))
                        for j, arm in enumerate(arms):
                            status = 503 if j and i % 4 and not wave and n % 3 != 2 else 200
                            arm.append(row(t, f"{wave}-{n}", "API_REQUEST", status_code=status,
                                           endpoint="/quotes" if n % 2 else "/book", client_id="mobile"))
            else:
                # Variable lifetime, uneven scheduling and some open orders.
                count = rng.randint(3, 13)
                t = start
                for n in range(count):
                    t += timedelta(seconds=rng.uniform(1, 13))
                    delay = rng.uniform(.08, 2)
                    for j, arm in enumerate(arms):
                        arm.append(row(t, n, "ORDER", symbol=symbol, quantity=qty, price=prices[symbol]))
                        if n % 5 != 4:
                            dt = rng.uniform(2, 38) if j and i % 2 else delay
                            arm.append(row(t+timedelta(seconds=dt), f"c{n}", "CANCEL_ORDER",
                                           original_order_id=str(n)))
            for arm in arms:
                arm.sort(key=lambda e: e.timestamp)
            yield i, category, prior, arms
