"""Query results: one shape whichever engine produced them.

    rs = query.run(engine)
    rs.show()                                   # boxed table in the terminal
    rs.check("SHA256", against=ioc_hashes)      # which IOCs showed up, which didn't
    rs.compare(yesterday, key="DeviceName")     # what's new / gone / changed
    rs.to_csv("hits.csv"); rs.to_json("hits.json")
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Iterable, Mapping, Sequence, TextIO

from .console.terminal import Terminal, format_cell
from .hearth import Hearth
from .kqltypes import KqlType

if TYPE_CHECKING:
    from .hunts import Pivot
    from .query import Query


class ResultSet(Hearth):
    """What every engine returns: a Hearth plus where it came from.

    All the Hearth methods work (``groupby``, ``merge``, ``rs["Col"] > 3``...), and on top:
    ``check()`` against IOC lists, ``compare()`` against a baseline, ``assert_matches()`` for tests.
    """

    def __init__(self, columns: Mapping[str, Any] | Sequence[Any], rows: Iterable[Mapping[str, Any]],
                 *, query: str | None = None, source: str = "", visualization: Any = None,
                 stats: dict[str, Any] | None = None):
        super().__init__(columns, rows)
        self.query = query
        self.source = source
        self.visualization = visualization
        self.stats = stats or {}

    @classmethod
    def _make(cls, template: Hearth, columns: Mapping[str, Any], rows: Iterable[Mapping[str, Any]]) -> "ResultSet":
        return cls(columns, rows, query=getattr(template, "query", None), source=getattr(template, "source", ""))

    def _footer_extra(self) -> str:
        return f" · {self.source}" if self.source else ""

    def _json_extra(self) -> dict[str, Any]:
        return {"query": self.query, "source": self.source}

    @classmethod
    def _from_payload(cls, types: dict[str, Any], rows: list[dict[str, Any]], data: dict[str, Any]) -> "ResultSet":
        return cls(types, rows, query=data.get("query"), source=data.get("source", ""))

    def group_count(self, column: str) -> dict[Any, int]:
        """value -> number of rows, for one column."""
        counts: dict[Any, int] = {}
        for v in self.column(column):
            key = json.dumps(v, sort_keys=True, default=str) if isinstance(v, (list, dict)) else v
            counts[key] = counts.get(key, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

    # -- checking ------------------------------------------------------------
    def check(self, column: str, against: Iterable[Any], *, case_sensitive: bool = False) -> "IocCheck":
        """Which of ``against`` (IOCs, expected hosts, ...) appear in ``column``."""
        self.column(column)

        def norm(v: Any) -> Any:
            return v.lower() if isinstance(v, str) and not case_sensitive else v

        wanted = {norm(v): v for v in against}
        seen: dict[Any, list[dict[str, Any]]] = {}
        for row in self.rows:
            values = row[column] if isinstance(row.get(column), list) else [row.get(column)]
            for v in values:
                key = norm(v)
                if key in wanted:
                    seen.setdefault(key, []).append(row)
        hits = {wanted[k]: rows for k, rows in seen.items()}
        misses = [orig for k, orig in wanted.items() if k not in seen]
        return IocCheck(column, hits, misses)

    def pivots(self) -> "list[Pivot]":
        """The hunts this result can lead to: each takes a kind of value (users, IPs, hashes...) found here."""
        from .hunts import pivots

        return pivots(self)

    def pivot(self, hunt: str, *, column: str | None = None, **params: Any) -> "Query":
        """The next hunt, filled in with values from this result: ``rs.pivot("inbox_rules").run(engine)``.

        Narrow the rows first to follow only some of them: ``rs[rs["RuleName"] == "."].pivot(...)``.
        ``column=`` names the column to take values from instead of finding it; other keywords go to the hunt.
        """
        from .hunts import pivot

        return pivot(self, hunt, column=column, **params)

    def compare(self, other: "Hearth", key: str | Sequence[str] | None = None,
                ignore: Sequence[str] = ()) -> "ResultDiff":
        """Diff against another result (a baseline, yesterday's run, the lab expectation).

        With ``key``, rows are matched by those columns and changed values are reported;
        without it, whole rows are compared as a multiset.
        """
        keys = [key] if isinstance(key, str) else list(key or [])
        cols = [c for c in self.columns if c not in ignore]

        def row_key(r: Mapping[str, Any], fields: Sequence[str]) -> str:
            return json.dumps([r.get(c) for c in fields], default=str, sort_keys=True)

        if not keys:
            mine: dict[str, list[dict]] = {}
            for r in self.rows:
                mine.setdefault(row_key(r, cols), []).append(r)
            removed = []
            for r in other.rows:
                bucket = mine.get(row_key(r, cols))
                if bucket:
                    bucket.pop()
                else:
                    removed.append(r)
            added = [r for bucket in mine.values() for r in bucket]
            return ResultDiff(added, removed, [], keys)
        old = {row_key(r, keys): r for r in other.rows}
        new = {row_key(r, keys): r for r in self.rows}
        added = [r for k, r in new.items() if k not in old]
        removed = [r for k, r in old.items() if k not in new]
        changed = []
        for k in new.keys() & old.keys():
            diffs = {c: (old[k].get(c), new[k].get(c)) for c in cols
                     if c not in keys and old[k].get(c) != new[k].get(c)}
            if diffs:
                changed.append(({c: new[k].get(c) for c in keys}, diffs))
        return ResultDiff(added, removed, changed, keys)

    def assert_matches(self, expected: Iterable[Mapping[str, Any]], *, ordered: bool = False) -> None:
        """For tests of your hunts: fail with a readable diff if rows differ."""
        expected_rows = list(expected)
        cols = sorted({k for r in expected_rows for k in r})
        got = [{c: r.get(c) for c in cols} for r in self.rows]
        exp = [{c: r.get(c) for c in cols} for r in expected_rows]
        if not ordered:
            key = lambda r: json.dumps(r, sort_keys=True, default=str)  # noqa: E731
            got, exp = sorted(got, key=key), sorted(exp, key=key)
        if got != exp:
            raise AssertionError(
                "Result mismatch\nexpected:\n" + json.dumps(exp, indent=1, default=str)
                + "\ngot:\n" + json.dumps(got, indent=1, default=str)
            )


def _plain(value: Any) -> Any:
    if isinstance(value, (list, dict)):
        return json.dumps(value, default=str)
    if isinstance(value, _dt.datetime):
        return value.isoformat()
    return value


def _json_default(value: Any) -> Any:
    if isinstance(value, (_dt.datetime, _dt.date)):
        return value.isoformat()
    if isinstance(value, _dt.timedelta):
        return value.total_seconds()
    return str(value)


def coerce_value(value: Any, kql_type: KqlType | None) -> Any:
    """Turn API/JSON values into Python ones (ISO strings -> datetime, etc.)."""
    if value is None or kql_type is None:
        return value
    try:
        if kql_type is KqlType.datetime and isinstance(value, str):
            return parse_datetime(value)
        if kql_type is KqlType.timespan and isinstance(value, (int, float)):
            return _dt.timedelta(seconds=value)
        if kql_type is KqlType.timespan and isinstance(value, str):
            return parse_dotnet_timespan(value)
        if kql_type in (KqlType.int, KqlType.long) and isinstance(value, str) and value.lstrip("-").isdigit():
            return int(value)
        if kql_type is KqlType.real and isinstance(value, str):
            return float(value)
        if kql_type is KqlType.bool and isinstance(value, (int, str)) and not isinstance(value, bool):
            return str(value).lower() in ("1", "true")
        if kql_type is KqlType.dynamic and isinstance(value, str) and value[:1] in "[{":
            return json.loads(value)
    except (ValueError, json.JSONDecodeError):
        return value
    return value


_FRACTION = re.compile(r"\.(\d+)")


def parse_datetime(text: str) -> _dt.datetime:
    """Parse the datetime text Kusto returns (7 fractional digits, trailing Z) to a UTC datetime."""
    s = text.strip()
    if s[-1:] in ("Z", "z"):
        s = s[:-1] + "+00:00"
    # .NET gives 7 fractional digits; Python 3.10 takes exactly 3 or 6. Only the digits
    # straight after the "." are the fraction: an offset like +00:00 must stay as it is.
    match = _FRACTION.search(s)
    if match:
        s = f"{s[:match.start()]}.{match.group(1)[:6].ljust(6, '0')}{s[match.end():]}"
    value = _dt.datetime.fromisoformat(s)
    if value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    return value


def parse_dotnet_timespan(text: str) -> _dt.timedelta:
    """'1.02:03:04.5' -> timedelta."""
    sign = -1 if text.startswith("-") else 1
    t = text.lstrip("-")
    days = 0
    if "." in t.split(":")[0]:
        d, _, t = t.partition(".")
        days = int(d)
    h, m, s = t.split(":")
    return sign * _dt.timedelta(days=days, hours=int(h), minutes=int(m), seconds=float(s))


@dataclass
class IocCheck:
    column: str
    hits: dict[Any, list[dict[str, Any]]]
    misses: list[Any]

    @property
    def found(self) -> list[Any]:
        """Indicators that appeared in the results."""
        return list(self.hits)

    def __bool__(self) -> bool:
        return bool(self.hits)

    def summary(self) -> str:
        """How many indicators were found, then each hit (with its row count) and each miss."""
        lines = [f"{len(self.hits)} of {len(self.hits) + len(self.misses)} value(s) found in {self.column}"]
        for value, rows in self.hits.items():
            lines.append(f"  HIT   {value}  ({len(rows)} row(s))")
        for value in self.misses:
            lines.append(f"  miss  {value}")
        return "\n".join(lines)

    def show(self, file: TextIO | None = None) -> None:
        """Print summary()."""
        stream = file or sys.stdout
        Terminal.write(self.summary().splitlines()[0], bold=True, file=stream)
        for value, rows in self.hits.items():
            Terminal.write(f"  HIT   {value}  ({len(rows)} row(s))", color="Red", file=stream)
        for value in self.misses:
            Terminal.write(f"  miss  {value}", dim=True, file=stream)

    __str__ = summary


@dataclass
class ResultDiff:
    added: list[dict[str, Any]]
    removed: list[dict[str, Any]]
    changed: list[tuple[dict[str, Any], dict[str, tuple[Any, Any]]]] = field(default_factory=list)
    keys: list[str] = field(default_factory=list)

    @property
    def same(self) -> bool:
        """True when nothing was added, removed or changed."""
        return not (self.added or self.removed or self.changed)

    def __bool__(self) -> bool:  # truthy when something differs
        return not self.same

    def summary(self) -> str:
        """Counts of added, removed and changed rows, then up to 20 examples of each."""
        if self.same:
            return "No differences."
        out = [f"+{len(self.added)} added, -{len(self.removed)} removed, ~{len(self.changed)} changed"]
        for r in self.added[:20]:
            out.append("  + " + _brief(r, self.keys))
        for r in self.removed[:20]:
            out.append("  - " + _brief(r, self.keys))
        for k, diffs in self.changed[:20]:
            detail = ", ".join(f"{c}: {format_cell(a)} -> {format_cell(b)}" for c, (a, b) in diffs.items())
            out.append(f"  ~ {_brief(k, list(k))}: {detail}")
        return "\n".join(out)

    def show(self, file: TextIO | None = None) -> None:
        """Print summary()."""
        stream = file or sys.stdout
        lines = self.summary().splitlines()
        Terminal.write(lines[0], bold=True, file=stream)
        colors = {"+": "Green", "-": "Red", "~": "Yellow"}
        for line in lines[1:]:
            Terminal.write(line, color=colors.get(line.strip()[:1]), file=stream)

    __str__ = summary


def _brief(row: Mapping[str, Any], keys: Sequence[str]) -> str:
    fields = keys or list(row)[:4]
    return ", ".join(f"{k}={format_cell(row.get(k))}" for k in fields)
