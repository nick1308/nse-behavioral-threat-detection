"""Small synthetic walkthrough, separate from the May evaluation and live data."""
from datetime import datetime, timedelta

from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.market import IST


def walkthrough():
    """Both accounts submit the same orders. Only the final login context differs."""
    for i, day in enumerate((4, 5, 6, 7, 8, 11, 12)):
        start = datetime(2026, 5, day, 10, tzinfo=IST)
        values = [(950, 1050, 900, 1100, 975, 1025)[i]] if i < 6 else [1200]*3
        for step in range(len(values)+2):
            for account in ("SESSION-01", "SESSION-02"):
                new = i == 6 and account == "SESSION-02"
                if step == 0:
                    kind, fields = "LOGIN", dict(success=True, auth_method="password" if new else "mfa")
                elif step <= len(values):
                    kind, fields = "ORDER", dict(symbol="ITC", order_type="buy", order_value=values[step-1])
                else:
                    kind, fields = "LOGOUT", {}
                yield NormalizedEvent(account_id=account, session_id=f"day-{i}",
                                      event_id=f"{account}-{i}-{step}", device_id="new" if new else "phone",
                                      timestamp=(start+timedelta(minutes=step)).isoformat(),
                                      event_type=kind, **fields)
