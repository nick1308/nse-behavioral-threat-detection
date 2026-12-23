import pytest

from threat_detection.evaluation.input_coverage import coverage
from threat_detection.ingestion.simulation import BrokerageEventSource, SimulationConfig


def test_coverage_counts_only_observed_variation():
    events = BrokerageEventSource(SimulationConfig(accounts=8)).observations()
    first = next(events).model_dump(exclude_none=True)
    count, size, constant = coverage([first])
    assert count == 1 and len(constant) == size
    count, size, constant = coverage(e.model_dump(exclude_none=True) for e in events)
    assert count > 1 and 0 < len(constant) < size
    assert "is_regular_market_hours" in constant
    assert "event_type_is_order" not in constant
    with pytest.raises(ValueError, match="No events"):
        coverage([])
