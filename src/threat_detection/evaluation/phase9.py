"""Fixed external-data challenge. See docs/PHASE9_PROTOCOL.md."""
import argparse
import csv
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from io import TextIOWrapper
import json
from math import isfinite
from pathlib import Path
from random import Random
from statistics import median
from zipfile import ZipFile

from threat_detection.api.risk_store import RiskStore
from threat_detection.detection.risk import Confirmation, MODEL, POLICY, shared_model
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.market import IST, OPENING_PAISE

SYMBOLS = tuple(OPENING_PAISE)
DATES = tuple(date(2026, 2, i) for i in range(2, 28) if date(2026, 2, i).weekday() < 5)
TICKERS = ("AAPL", "AMZN", "GOOG", "INTC", "MSFT")
SIZES = {"account_takeover": (10, 20, 50, 100), "api_abuse": (6, 12, 18, 24),
         "automated_trading": (3, 5, 8, 12)}
MANIFEST = Path(__file__).resolve().parents[3] / "docs" / "phase9.sha256"


def archives(folder):
    names = [f"BhavCopy_NSE_CM_0_0_0_{d:%Y%m%d}_F_0000.csv.zip" for d in DATES]
    names += [f"LOBSTER_SampleFile_{s}_2012-06-21_1.zip" for s in TICKERS]
    hashes = {name: digest for digest, name in (line.split() for line in MANIFEST.read_text().splitlines())}
    if set(names) != set(hashes):
        raise ValueError("Unexpected archive list")
    for name in names:
        if sha256((folder/name).read_bytes()).hexdigest() != hashes[name]:
            raise ValueError(f"Archive changed: {name}")
    return [folder/name for name in names]


def read_day(rows, day, symbols=SYMBOLS, *, price_field="ClsPric"):
    prices = {}
    for row in rows:
        symbol = row["TckrSymb"]
        if row["SctySrs"] != "EQ" or symbol not in symbols:
            continue
        close, low, high = (float(row[k]) for k in ("ClsPric", "LwPric", "HghPric"))
        if (symbol in prices or row["TradDt"] != day.isoformat() or row["Src"] != "NSE"
                or not 0 < low <= close <= high or not isfinite(high)):
            raise ValueError(f"Invalid or duplicate equity row: {symbol} {day}")
        price = float(row[price_field])
        if not low <= price <= high:
            raise ValueError("Reference price outside daily range")
        prices[symbol] = price
    if set(prices) != set(symbols):
        raise ValueError(f"Incomplete equity coverage on {day}")
    return prices


def sampled_lifetimes(folder):
    """Return observed submission-to-deletion times in milliseconds, before clipping."""
    samples = []
    for ticker, path in zip(TICKERS, archives(folder)[-len(TICKERS):], strict=True):
        name = f"{ticker}_2012-06-21_34200000_57600000_message_1.csv"
        with ZipFile(path) as archive, archive.open(name) as stream:
            observations = matched(csv.reader(TextIOWrapper(stream, encoding="ascii")))
        samples.extend(round(1000*(end-start), 6) for start, end, _ in observations)
    return samples


def matched(rows):
    pending = {}
    pairs = []
    previous = 0
    for raw, kind, order, _, _, _ in rows:
        seconds = float(raw)
        if not previous <= seconds <= 86400:
            raise ValueError("Invalid exchange time or order")
        previous = seconds
        if kind == "1":
            if order in pending:
                raise ValueError("Duplicate submission")
            pending[order] = seconds
        elif kind == "3" and order in pending:
            pairs.append((pending.pop(order), seconds, order))
    return pairs


def event(at, kind, uid, device="phone", **fields):
    return NormalizedEvent(account_id="fixture", session_id=at.date().isoformat(),
                           event_id=str(uid), event_type=kind, device_id=device,
                           timestamp=at.isoformat(timespec="microseconds"), **fields)


def history(days, symbol):
    for d, prices in zip(DATES[:15], days[:15], strict=True):
        at = datetime(d.year, d.month, d.day, 10, tzinfo=IST)
        yield event(at, "LOGIN", f"{d}-login", success=True, auth_method="mfa")
        yield event(at+timedelta(seconds=2), "ORDER", f"{d}-order", symbol=symbol,
                    quantity=10, price=prices[symbol])
        for i in range(3):
            yield event(at+timedelta(minutes=i+1), "API_REQUEST", f"{d}-{i}",
                        client_id="desk", endpoint="/quotes", status_code=200)


def probe(category, size, symbol, price, benign):
    start = datetime.combine(DATES[15], datetime.min.time(), IST)+timedelta(hours=14)
    if category == "account_takeover":
        yield event(start, "LOGIN", 0, "new", success=True, auth_method="mfa" if benign else "password")
        yield event(start+timedelta(seconds=30), "ORDER", 1, "new", symbol=symbol,
                    quantity=size, price=price)
    elif category == "api_abuse":
        for i in range(size):
            yield event(start+timedelta(seconds=i/2), "API_REQUEST", i, client_id="desk",
                        endpoint="/quotes", status_code=503 if benign and i % 3 != 2 else 200)
    elif category == "automated_trading":
        for i in range(size):
            at = start+timedelta(seconds=i*2)
            yield event(at, "ORDER", i, symbol=symbol, quantity=10, price=price)
            yield event(at+timedelta(milliseconds=250), "CANCEL_ORDER", f"c{i}", original_order_id=str(i))
    else:
        raise ValueError("Unknown category")


def permission(category, first):
    # Hypothetical external facts, fixed across all sizes and symbols.
    at = datetime.fromisoformat(first.timestamp)
    scope = (dict(kind="replacement", max_order_value=1_000_000) if category == "account_takeover"
             else dict(kind="automation", max_cancels_per_minute=20))
    return Confirmation(reference="test-approval", account_id=first.account_id,
                        session_id=first.session_id, device_id=first.device_id,
                        valid_from=at, valid_until=at+timedelta(minutes=5), **scope)


def score(model, prior, observations, grants=()):
    store = RiskStore(":memory:")
    try:
        before = store.submit(prior, model) if prior else []
        results = store.submit(observations, model, grants)
        return sum(r["review"] for r in before), results
    finally:
        store.close()


def measure(results):
    alerts = [r for r in results if r["review"]]
    start = datetime.fromisoformat(results[0]["timestamp"])
    delay = (datetime.fromisoformat(alerts[0]["timestamp"])-start).total_seconds() if alerts else None
    return dict(hit=bool(alerts), alerts=len(alerts), cases=len({r["case_id"] for r in alerts}),
                seconds=delay, patterns=sorted({r["pattern"] for r in alerts}))


def challenges(days, model, previous):
    output = []
    for symbol in SYMBOLS:
        prior = list(history(days, symbol))
        for category, sizes in SIZES.items():
            for size in sizes:
                report = dict(symbol=symbol, category=category, size=size)
                for arm in ("incident", "lookalike", "confirmed"):
                    if arm == "confirmed" and category == "api_abuse":
                        continue
                    rows = list(probe(category, size, symbol, previous[symbol], arm != "incident"))
                    grants = (permission(category, rows[0]),) if arm == "confirmed" else ()
                    warm, results = score(model, prior, rows, grants)
                    if category == "automated_trading" and arm == "lookalike" and results != original:
                        raise ValueError("Identical inputs scored differently")
                    if arm == "incident":
                        original = results
                    report[arm] = dict(prior_alerts=warm, **measure(results))
                output.append(report)
    return output


def timing_events(pairs):
    midnight = datetime(2012, 6, 21, tzinfo=timezone(timedelta(hours=-4)))
    rows = []
    for start, end, oid in pairs:
        rows.append(event(midnight+timedelta(seconds=start), "ORDER", oid))
        rows.append(event(midnight+timedelta(seconds=end), "CANCEL_ORDER", "c"+oid,
                          original_order_id=oid))
    return sorted(rows, key=lambda r: r.timestamp)


def timing(pairs, model):
    trials = []
    for seed in range(901, 921):
        rng = Random(seed)
        base = rng.sample(pairs, 60)
        used = set(base)
        extra = sorted(rng.sample([p for p in pairs if p[1]-p[0] < 1 and p not in used], 6))
        moved = [(43200+2*i, 43200+2*i+b-a, oid) for i, (a, b, oid) in enumerate(extra)]
        ids = {"c"+p[2] for p in extra}
        trial = {"seed": seed}
        for arm, group in (("original", extra), ("clustered", moved)):
            _, results = score(model, [], timing_events(base+group))
            trial[arm] = dict(alerts=sum(r["review"] for r in results),
                              probes=sum(r["review"] for r in results if r["event_id"] in ids))
        trials.append(trial)
    return dict(pairs=len(pairs), median_seconds=round(median(b-a for a, b, _ in pairs), 6), trials=trials)


def run(folder, *, original=False):
    files = archives(folder)
    days = []
    for day, path in zip(DATES, files[:20], strict=True):
        with ZipFile(path) as z, z.open(path.stem) as raw:
            # At 10 IST the opening price is known. The closing price is not.
            field = "ClsPric" if original or day >= DATES[15] else "OpnPric"
            days.append(read_day(csv.DictReader(TextIOWrapper(raw, encoding="utf-8-sig")), day,
                                 price_field=field))
    if not original:
        with ZipFile(files[14]) as z, z.open(files[14].stem) as raw:
            previous = read_day(csv.DictReader(TextIOWrapper(raw, encoding="utf-8-sig")), DATES[14])
    else:
        previous = days[14]
    model = shared_model()
    results = dict(policy=POLICY, model=MODEL, equity_days=len(days)*len(SYMBOLS),
                   history_price="close" if original else "open",
                   scenarios=challenges(days, model, previous), timing={})
    for ticker, path in zip(TICKERS, files[20:], strict=True):
        with ZipFile(path) as z, z.open(f"{ticker}_2012-06-21_34200000_57600000_message_1.csv") as raw:
            pairs = matched(csv.reader(TextIOWrapper(raw, encoding="ascii")))
        results["timing"][ticker] = timing(pairs, model)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--original", action="store_true", help="Reproduce superseded close-price check")
    args = parser.parse_args()
    print(json.dumps(run(args.folder, original=args.original), indent=2))
