"""Frozen, independently generated paired observations for the May session study."""
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import TextIOWrapper
from pathlib import Path
from random import Random
from zipfile import ZipFile

from threat_detection.ingestion.schema import NormalizedEvent

IST = timezone(timedelta(hours=5, minutes=30))
GROUPS = ("device", "account_change", "delayed", "familiar")


def load_days(folder):
    from threat_detection.evaluation.phase9 import read_day

    manifest = Path(__file__).resolve().parents[3]/"docs"/"may9.sha256"
    days = []
    for line in manifest.read_text().splitlines():
        digest, name = line.split()
        path = folder/name
        day = datetime.strptime(name.split("_")[-3], "%Y%m%d").date()
        if sha256(path.read_bytes()).hexdigest() != digest or (day.year, day.month) != (2026, 5):
            raise ValueError("Unexpected May archive")
        with ZipFile(path) as archive, archive.open(path.stem) as stream:
            prices = read_day(csv.DictReader(TextIOWrapper(stream, encoding="utf-8-sig")),
                              day, price_field="OpnPric")
        days.append((day, prices))
    if len(days) != 19 or [d for d, _ in days] != sorted({d for d, _ in days}):
        raise ValueError("Missing or unordered May archives")
    return days


def pairs(days):
    """Emit metadata separately. Each matched pair starts from exactly the same history."""
    for i in range(90):
        for k, group in enumerate(GROUPS):
            seed = 95001 + i*4+k
            rng = Random(seed)
            symbol = rng.choice(sorted(days[0][1]))
            units = rng.randint(8, 45)
            hour = rng.choice([10, 11, 12, 13])
            depth = (2, 6, 12)[i % 3]

            def event(at, uid, kind, device="usual", **kwargs):
                return NormalizedEvent(
                    account_id=f"may-{seed}", session_id=at.date().isoformat(), event_id=str(uid),
                    timestamp=at.isoformat(timespec="milliseconds"), event_type=kind,
                    device_id=device, **kwargs)

            prior = []
            for day, prices in days[12-depth:12]:
                t = datetime(day.year, day.month, day.day, hour, rng.randint(0, 30), tzinfo=IST)
                prior.append(event(t, f"{day}-login", "LOGIN", success=True,
                                   auth_method=rng.choice(["mfa", "password"])))
                tickets = rng.randint(1, 3)
                for n in range(tickets):
                    prior.append(event(t+timedelta(seconds=30+n*80), f"{day}-order-{n}", "ORDER",
                                       price=prices[symbol], symbol=symbol, order_type="buy",
                                       quantity=max(1, round(units*rng.uniform(.65, 1.45)/tickets))))
                prior.append(event(t+timedelta(minutes=7), f"{day}-end", "LOGOUT"))

            day, prices = days[12+i % 7]
            target_hour = rng.choice([hour, hour, 14])
            t = datetime(day.year, day.month, day.day, target_hour, 10, tzinfo=IST)
            count = rng.randint(2, 7)
            total = rng.uniform(1.2, 8.5)*units
            weights = [rng.uniform(.6, 1.4) for _ in range(count)]
            amounts = [max(1, round(total*w/sum(weights))) for w in weights]
            first = rng.randint(280, 760) if group == "delayed" else rng.randint(30, 95)
            spacing = rng.randint(12, 115)
            method = rng.choice(["password", "password", "mfa"])
            arms = []
            for control in (False, True):
                # Include counterexamples in which intent cannot be inferred at all.
                twin = i % 5 == 0
                ordinary = control and not twin
                device = "usual" if group in ("account_change", "familiar") else "other"
                if i % 13 == 0:
                    device = None
                auth = "mfa" if ordinary else method
                rows = [event(t, "login", "LOGIN", device, success=True, auth_method=auth)]
                if group == "account_change" and (not ordinary or i % 4 == 0):
                    rows.append(event(t+timedelta(seconds=10), "change", "PASSWORD_CHANGE", device,
                                      success=True, initiated_by="user"))
                rows.append(event(t+timedelta(seconds=18), "view", "VIEW_STOCK", device, symbol=symbol))
                for n, quantity in enumerate(amounts):
                    at = t+timedelta(seconds=first+spacing*n)
                    rows.append(event(at, f"order-{n}", "ORDER", device, price=prices[symbol],
                                      symbol=symbol, quantity=quantity, order_type="buy"))
                rows.append(event(at+timedelta(seconds=20), "end", "LOGOUT", device))
                arms.append(rows)
            yield seed, group, depth, prior, arms
