"""What every engine shares: turning a query into checked, read-only KQL text."""
from __future__ import annotations

import datetime as _dt
import re
from typing import Any

from ..errors import ControlCommandRefusedError, EngineError, QueryValidationError
from ..query import Query, as_query
from ..results import ResultSet


class Engine:
    """Base class. Subclasses implement ``_run(kql_text, timespan)``."""

    name = "engine"

    def __init__(self, *, validate: bool = True, registry: Any = None):
        self.validate_queries = validate
        self.registry = registry

    def prepare(self, query: Any) -> str:
        """Validate (errors stop the run, warnings don't) and render. Plain strings pass through."""
        if isinstance(query, str):
            text = query
        else:
            q: Query = as_query(query)
            if self.validate_queries:
                from ..validate import validate

                report = validate(q, self.registry, lint=False)
                if report.errors:
                    raise QueryValidationError(
                        "Query failed validation, not sent:\n" + "\n".join(map(str, report.errors)),
                        issues=report.errors, query=q.render(pretty=True))
            text = q.render(pretty=True)
        ensure_read_only(text)
        return text

    def execute(self, query: Any, *, timespan: Any = None, **kwargs: Any) -> ResultSet:
        """Validate, render and run a query; return a ResultSet. Refuses control commands."""
        text = self.prepare(query)
        try:
            result = self._run(text, timespan, **kwargs)
        except EngineError as e:
            if e.query is None:
                e.query = text  # so a rejected query can point at the line the engine named
            raise
        result.query = text
        return result

    def _run(self, text: str, timespan: Any, **kwargs: Any) -> ResultSet:  # pragma: no cover - abstract
        raise NotImplementedError

    def __repr__(self) -> str:
        return f"<{type(self).__name__}>"


_STATEMENT_SPLIT = re.compile(r";\s*")


def ensure_read_only(text: str) -> None:
    """Refuse control commands (``.drop``, ``.set``...). Queries can't change data; commands can."""
    stripped = _strip_strings_and_comments(text)
    for statement in _STATEMENT_SPLIT.split(stripped):
        if statement.strip().startswith("."):
            raise ControlCommandRefusedError(
                "Control commands (starting with '.') aren't allowed; cindertrace only runs queries.",
                command=statement.strip().split(None, 1)[0], query=text)


def _strip_strings_and_comments(text: str) -> str:
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"'(?:\\.|[^'\\])*'", "''", text)
    return re.sub(r"//[^\n]*", "", text)


def iso8601_timespan(value: Any) -> str | None:
    """timedelta -> 'P7D'; (start, end) datetimes -> 'start/end'; strings pass through."""
    if value is None:
        return None
    if isinstance(value, str):
        from ..literals import parse_timespan

        if re.fullmatch(r"[\dTPYMWDHS:./Z+\-]+", value):
            return value
        value = parse_timespan(value)  # allow "7d"
    if isinstance(value, _dt.timedelta):
        total = int(value.total_seconds())
        days, rem = divmod(total, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, seconds = divmod(rem, 60)
        out = "P" + (f"{days}D" if days else "")
        time = (f"{hours}H" if hours else "") + (f"{minutes}M" if minutes else "") + (f"{seconds}S" if seconds else "")
        return out + ("T" + time if time else "") if (days or time) else "PT0S"
    if isinstance(value, tuple) and len(value) == 2:
        start, end = value
        return f"{_iso(start)}/{_iso(end)}"
    raise EngineError(f"Unsupported timespan: {value!r}")


def _iso(value: _dt.datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
