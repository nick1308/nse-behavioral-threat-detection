"""Counterexamples using archived NSE opening prices. No training or cutoff selection."""
from collections import Counter
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from threat_detection.detection.takeover import TakeoverHistory
from threat_detection.evaluation.may_sessions import IST, load_days
from threat_detection.ingestion.schema import NormalizedEvent


# The first arm represents the scripted incident. Values are multipliers of
# habitual order quantity. The paired histories and login context are identical.
PAIRS = {
    "same_observations": ((2, 1), (2, 1), 60),
    "multiple_small": ((1, 1, 1), (1,), 60),
    "legitimate_larger": ((1, 1), (4,), 60),
    "same_gross_split": ((1, 1, 1), (3,), 60),
    "later_activity": ((3,), (1,), 720),
}


def paired_events(days, seed, name):
    rng = Random(seed)
    symbol = rng.choice(sorted(days[0][1]))
    units = rng.randint(3, 40)
    account = f"paired-{seed}"
    prior = []

    def event(day, second, kind, device, **values):
        at = datetime.combine(day, datetime.min.time(), IST) + timedelta(hours=10, seconds=second)
        return NormalizedEvent(account_id=account, session_id=str(day), event_id=f"{day}-{second}",
                               device_id=device, event_type=kind, timestamp=at.isoformat(), **values)

    def order(day, prices, second, device, quantity):
        return event(day, second, "ORDER", device, quantity=quantity, symbol=symbol,
                     order_type="buy", price=prices[symbol])

    for day, prices in days[:6]:
        prior.extend([event(day, 0, "LOGIN", "known", success=True, auth_method="mfa"),
                      order(day, prices, 30, "known", max(1, round(units * rng.uniform(.8, 1.2)))),
                      event(day, 180, "LOGOUT", "known")])
    day, prices = rng.choice(days[6:])
    left, right, delay = PAIRS[name]

    def session(sizes):
        return [event(day, 0, "LOGIN", "replacement", success=True, auth_method="mfa"),
                *(order(day, prices, delay+45*i, "replacement", units*n) for i, n in enumerate(sizes))]

    return prior, session(left), session(right)


def peak(history, arm):
    detector = TakeoverHistory()
    for observation in history:
        detector.observe(observation)
    return max((e.priority for row in arm if (e := detector.observe(row))), default=None)


def run(days):
    digest = sha256()
    results = {}
    for name in PAIRS:
        counts = Counter()
        for seed in range(28401, 28461):
            history, incident, legitimate = paired_events(days, seed, name)
            for event in (*history, *incident, *legitimate):
                digest.update((event.model_dump_json(exclude_none=True) + "\n").encode())
            a, b = peak(history, incident), peak(history, legitimate)
            if a is None or b is None:
                counts["incomplete"] += 1
            elif a == b:
                counts["tie"] += 1
            elif a > b:
                counts["incident_higher"] += 1
            else:
                counts["legitimate_higher"] += 1
        results[name] = dict(counts)
    return dict(sha256=digest.hexdigest(), pairs=results)


if __name__ == "__main__":
    print(json.dumps(run(load_days(Path(".local-data/session9"))), indent=2))
