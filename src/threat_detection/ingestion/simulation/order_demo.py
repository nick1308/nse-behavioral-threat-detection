"""Fixed customer-response walkthrough independent of the labelled broker generator."""
from datetime import datetime, timedelta

from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.market import IST

START = datetime(2026, 5, 12, 10, tzinfo=IST)


def submissions():
    for i in range(1, 6):
        yield NormalizedEvent(account_id="ORDER-DEMO", session_id="morning", event_id=f"ticket-{i}",
                              timestamp=(START + timedelta(seconds=i)).isoformat(),
                              event_type="ORDER", symbol="ITC", order_type="buy",
                              quantity=3, price=400, order_value=1200)


def statements():
    # One account, one session and identical terms. No incident or ownership labels.
    for i, answer, delay in [(2, "confirmed", 30), (3, "inconclusive", 40), (4, "disputed", 300),
                             (5, "confirmed", 60), (5, "disputed", 360)]:
        yield f"ticket-{i}", answer, START + timedelta(seconds=delay)
