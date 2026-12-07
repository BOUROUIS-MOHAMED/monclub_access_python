"""The contract end date sent by the backend is inclusive: the PC stays allowed for the whole last paid day."""
from __future__ import annotations

from datetime import datetime

from app.ui.app import _contract_end_exclusive


def test_date_only_ends_at_midnight_after_the_last_paid_day():
    assert _contract_end_exclusive("2026-12-20") == datetime(2026, 12, 21, 0, 0)


def test_last_paid_day_is_still_allowed():
    end = _contract_end_exclusive("2026-12-20")
    assert not (datetime(2026, 12, 20, 0, 0) >= end)
    assert not (datetime(2026, 12, 20, 23, 59, 59) >= end)


def test_day_after_is_expired():
    end = _contract_end_exclusive("2026-12-20")
    assert datetime(2026, 12, 21, 0, 0) >= end


def test_a_value_with_a_time_is_used_as_sent():
    assert _contract_end_exclusive("2026-12-20T18:30:00") == datetime(2026, 12, 20, 18, 30)
    assert _contract_end_exclusive("2026-12-20T18:30:00Z") == datetime(2026, 12, 20, 18, 30)


def test_empty_or_bad_values_mean_no_date():
    assert _contract_end_exclusive(None) is None
    assert _contract_end_exclusive("") is None
    assert _contract_end_exclusive("not a date") is None
