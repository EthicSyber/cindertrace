"""Comparing a real engine's answer with the lab's, with a readable report on mismatch."""
import datetime as dt
import json
import math
import re

# Graph writes dates inside dynamic values as 2026-06-01T10:00:00Z, Kusto as ...10:00:00.0000000Z.
_DATE_TEXT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z")


def normalize(value, unordered_lists=False):
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return value.astimezone(dt.timezone.utc).isoformat(timespec="microseconds")
    if isinstance(value, dt.timedelta):
        return round(value.total_seconds(), 6)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        return round(value, 6) if not value.is_integer() else int(value)
    if isinstance(value, list):
        items = [normalize(v, unordered_lists) for v in value]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, default=str)) if unordered_lists else items
    if isinstance(value, dict):
        return {k: normalize(v, unordered_lists) for k, v in value.items()}
    if isinstance(value, str) and _DATE_TEXT.fullmatch(value):
        from cindertrace.results import parse_datetime
        return normalize(parse_datetime(value))
    if isinstance(value, str) and value[:1] in "[{":
        try:
            return normalize(json.loads(value), unordered_lists)
        except json.JSONDecodeError:
            return value
    return value


def rows_of(result, unordered_lists):
    rows = [{c: normalize(r.get(c), unordered_lists) for c in result.columns} for r in result.rows]
    return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True, default=str))


def assert_same(name, expected, got, unordered_lists=False):
    problems = []
    if list(expected.columns) != list(got.columns):
        problems.append(f"columns differ\n  real: {list(expected.columns)}\n  lab:  {list(got.columns)}")
    real_rows, lab_rows = rows_of(expected, unordered_lists), rows_of(got, unordered_lists)
    if real_rows != lab_rows:
        problems.append("rows differ\n  real: " + json.dumps(real_rows, default=str)
                        + "\n  lab:  " + json.dumps(lab_rows, default=str))
    if problems:
        raise AssertionError(f"[{name}] lab and real engine disagree:\n" + "\n".join(problems)
                             + f"\n  query: {expected.query}")
