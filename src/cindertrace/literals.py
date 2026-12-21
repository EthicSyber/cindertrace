"""Rendering Python values as safe KQL literals.

Every value that ends up in a query goes through :func:`to_literal`, so user input
(an IOC list from a ticket, a username from a form) can't break out of its string
and change the query.
"""
from __future__ import annotations

import datetime as _dt
import decimal as _decimal
import json
import math
import re
import uuid as _uuid
from typing import Any

from .errors import QueryBuildError
from .kqltypes import KqlType

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Words that can't be used as bare identifiers.
KEYWORDS = frozenset(
    {
        "and", "or", "not", "let", "where", "project", "extend", "summarize", "by",
        "on", "join", "kind", "with", "in", "has", "contains", "between", "true",
        "false", "null", "datatable", "union", "as", "to", "from", "step", "range",
        "sort", "order", "asc", "desc", "nulls", "first", "last", "top", "take",
        "limit", "count", "distinct", "print", "render", "typeof", "materialize",
        "dynamic", "bool", "datetime", "decimal", "guid", "int", "long", "real",
        "string", "timespan", "set", "alias", "declare", "pattern", "restrict",
    }
)

# Timespan suffixes accepted by ``ago("7d")`` and friends.
_TIMESPAN_RE = re.compile(
    r"^\s*(\d+(?:\.\d+)?)\s*(d|h|m|s|ms|microsecond|microseconds|tick|ticks|"
    r"day|days|hr|hrs|hour|hours|min|minute|minutes|sec|second|seconds|"
    r"milli|millis|millisecond|milliseconds)\s*$",
    re.IGNORECASE,
)
_UNIT_SECONDS = {
    "d": 86400, "day": 86400, "days": 86400,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
    "m": 60, "min": 60, "minute": 60, "minutes": 60,
    "s": 1, "sec": 1, "second": 1, "seconds": 1,
    "ms": 1e-3, "milli": 1e-3, "millis": 1e-3, "millisecond": 1e-3, "milliseconds": 1e-3,
    "microsecond": 1e-6, "microseconds": 1e-6,
    "tick": 1e-7, "ticks": 1e-7,
}


def ident(name: str) -> str:
    """Render an identifier, bracket-quoting it when it isn't a plain name."""
    name = str(name)
    if _IDENT_RE.match(name) and name.lower() not in KEYWORDS:
        return name
    return "['" + name.replace("\\", "\\\\").replace("'", "\\'") + "']"


def is_plain_ident(name: str) -> bool:
    """True if the name can be written bare in KQL (no brackets needed)."""
    return bool(_IDENT_RE.match(name))


def quote_string(value: str) -> str:
    """Double-quoted KQL string with every special character escaped."""
    out = ['"']
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def parse_timespan(value: str | _dt.timedelta | int | float) -> _dt.timedelta:
    """Turn "7d", "30 min", "1.5h" (or a timedelta / seconds) into a timedelta."""
    if isinstance(value, _dt.timedelta):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _dt.timedelta(seconds=value)
    m = _TIMESPAN_RE.match(str(value))
    if not m:
        raise QueryBuildError(
            f"Not a timespan: {value!r}. Use forms like '7d', '24h', '30m', '15s', '500ms'."
        )
    amount, unit = float(m.group(1)), m.group(2).lower()
    return _dt.timedelta(seconds=amount * _UNIT_SECONDS[unit])


def timespan_literal(td: _dt.timedelta) -> str:
    """Shortest exact KQL timespan literal: 7d, 2h, 30m, 15s, 250ms, else time(...)."""
    ticks = round(td.total_seconds() * 10_000_000)
    for unit, size in (("d", 864_000_000_000), ("h", 36_000_000_000),
                       ("m", 600_000_000), ("s", 10_000_000), ("ms", 10_000)):
        if ticks % size == 0:
            return f"{ticks // size}{unit}"
    if ticks % 10 == 0:
        return f"{ticks // 10}microsecond"
    return f"{ticks}tick"


def datetime_literal(value: _dt.datetime | _dt.date) -> str:
    """``datetime(2026-06-01T10:00:00Z)`` text for a datetime or date."""
    if isinstance(value, _dt.datetime):
        if value.tzinfo is not None:
            value = value.astimezone(_dt.timezone.utc).replace(tzinfo=None)
        if value.microsecond:
            return f"datetime({value.strftime('%Y-%m-%dT%H:%M:%S.%f')}Z)"
        if value.hour or value.minute or value.second:
            return f"datetime({value.strftime('%Y-%m-%dT%H:%M:%S')}Z)"
        return f"datetime({value.strftime('%Y-%m-%d')})"
    return f"datetime({value.isoformat()})"


def _json_default(value: Any) -> Any:
    if isinstance(value, (_dt.datetime, _dt.date)):
        return value.isoformat()
    if isinstance(value, _dt.timedelta):
        return value.total_seconds()
    if isinstance(value, (_uuid.UUID, _decimal.Decimal)):
        return str(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    raise QueryBuildError(f"Can't put {type(value).__name__} inside dynamic()")


def dynamic_literal(value: Any) -> str:
    """``dynamic(...)`` text for a list, dict, scalar or None."""
    return f"dynamic({json.dumps(value, default=_json_default, ensure_ascii=False)})"


def null_literal(kql_type: KqlType | str | None = None) -> str:
    """Typed null text such as ``long(null)``."""
    t = KqlType.parse(kql_type) if kql_type else KqlType.dynamic
    if t is KqlType.string:
        return '""'  # strings can't be null in KQL; empty is the null value
    if t is KqlType.dynamic:
        return "dynamic(null)"
    return f"{t.value}(null)"


def to_literal(value: Any, kql_type: KqlType | str | None = None) -> str:
    """Render any supported Python value as a KQL literal."""
    if value is None:
        return null_literal(kql_type)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "real(nan)"
        if math.isinf(value):
            return "real(+inf)" if value > 0 else "real(-inf)"
        return repr(value)
    if isinstance(value, _decimal.Decimal):
        return f"decimal({value})"
    if isinstance(value, str):
        return quote_string(value)
    if isinstance(value, (_dt.datetime, _dt.date)):
        return datetime_literal(value)
    if isinstance(value, _dt.timedelta):
        return timespan_literal(value)
    if isinstance(value, _uuid.UUID):
        return f"guid({value})"
    if isinstance(value, (list, tuple, dict, set, frozenset)):
        return dynamic_literal(list(value) if isinstance(value, (set, frozenset)) else value)
    raise QueryBuildError(f"Can't render {type(value).__name__} as a KQL literal: {value!r}")
