"""Datetime text in every form cindertrace reads, on every supported Python (3.10 is the strictest)."""
import datetime as dt

import pytest

from cindertrace import F
from cindertrace.results import parse_datetime

UTC = dt.timezone.utc


@pytest.mark.parametrize("text, expected", [
    ("2026-06-01T10:00:00.1234567Z", dt.datetime(2026, 6, 1, 10, 0, 0, 123456, tzinfo=UTC)),       # Kusto
    ("2026-05-26T06:37:35.463000+00:00", dt.datetime(2026, 5, 26, 6, 37, 35, 463000, tzinfo=UTC)),  # isoformat()
    ("2026-06-01T10:00:00.5-05:00", dt.datetime(2026, 6, 1, 10, 0, 0, 500000,
                                                tzinfo=dt.timezone(dt.timedelta(hours=-5)))),
    ("2026-06-01T10:00:00Z", dt.datetime(2026, 6, 1, 10, tzinfo=UTC)),
    ("2026-06-01T10:00:00", dt.datetime(2026, 6, 1, 10, tzinfo=UTC)),                               # naive means UTC
    ("2026-06-01", dt.datetime(2026, 6, 1, tzinfo=UTC)),
])
def test_parse_datetime(text, expected):
    assert parse_datetime(text) == expected


def test_datetime_literal_accepts_kusto_text():
    assert F.datetime("2026-06-01T10:00:00.1234567Z").render() == "datetime(2026-06-01T10:00:00.123456Z)"


def test_datetime_literal_rejects_non_dates():
    with pytest.raises(Exception, match="ISO 8601"):
        F.datetime('2026-06-01") | take 1 //')
