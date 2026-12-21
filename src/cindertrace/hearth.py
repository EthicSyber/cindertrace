"""Hearth: cindertrace's small, dependency-free table for working with hunt results.

Where the embers collect: every ResultSet is a Hearth, and lab views can be built from one.

It covers the moves that come up in hunting: select, filter, assign, group and
aggregate, merge, pivot, value counts, describe, dedupe, fill. It also takes cindertrace
operators directly, so the DSL works on in-memory data too::

    h = rs.to_hearth()                                   # every ResultSet already is one
    h[h["Failures"] > 10]                                # filter with a comparison
    h.groupby("DeviceName").agg(total=("Failures", "sum"), users=("AccountName", "nunique"))
    h | where(col("Failures") > 10) | summarize(F.count(), by=col("DeviceName"))

Rows are dicts and values are plain Python, the same as everywhere else in cindertrace.
"""
from __future__ import annotations

import csv
import datetime as _dt
import html
import io
import json
import math
import pathlib
import statistics
import sys
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence, TextIO

from .console.terminal import format_cell, render_table
from .errors import QueryValidationError, QueryBuildError
from .kqltypes import KqlType, infer_type


# ---------------------------------------------------------------------------
# Column view: h["Col"] -> Series, so h[h["Col"] > 3] works
# ---------------------------------------------------------------------------
class Series:
    """One column. Comparisons give a boolean mask you can index a Hearth with."""

    def __init__(self, name: str, values: list[Any]):
        self.name = name
        self.values = values

    def __len__(self) -> int:
        return len(self.values)

    def __iter__(self) -> Iterator[Any]:
        return iter(self.values)

    def __getitem__(self, i: int) -> Any:
        return self.values[i]

    def __repr__(self) -> str:
        preview = ", ".join(format_cell(v) for v in self.values[:8])
        more = ", …" if len(self.values) > 8 else ""
        return f"<Series {self.name}: [{preview}{more}] ({len(self.values)})>"

    def tolist(self) -> list[Any]:
        """The values as a plain list."""
        return list(self.values)

    # masks
    def _cmp(self, other: Any, fn: Callable[[Any, Any], bool]) -> "Mask":
        out = []
        for v in self.values:
            try:
                out.append(v is not None and other is not None and fn(v, other))
            except TypeError:
                out.append(False)
        return Mask(out)

    def __eq__(self, other: Any) -> "Mask":  # type: ignore[override]
        return Mask([v == other for v in self.values])

    def __ne__(self, other: Any) -> "Mask":  # type: ignore[override]
        return Mask([v != other for v in self.values])

    def __gt__(self, other: Any) -> "Mask":
        return self._cmp(other, lambda a, b: a > b)

    def __ge__(self, other: Any) -> "Mask":
        return self._cmp(other, lambda a, b: a >= b)

    def __lt__(self, other: Any) -> "Mask":
        return self._cmp(other, lambda a, b: a < b)

    def __le__(self, other: Any) -> "Mask":
        return self._cmp(other, lambda a, b: a <= b)

    __hash__ = None  # type: ignore[assignment]

    def isin(self, values: Iterable[Any]) -> "Mask":
        """Mask: value is one of the given values."""
        wanted = list(values)
        return Mask([v in wanted for v in self.values])

    def isnull(self) -> "Mask":
        """Mask: value is None."""
        return Mask([v is None for v in self.values])

    def notnull(self) -> "Mask":
        """Mask: value is not None."""
        return Mask([v is not None for v in self.values])

    def contains(self, sub: str, case: bool = False) -> "Mask":
        """Mask: text contains sub (case-insensitive unless case=True)."""
        if case:
            return Mask([v is not None and sub in str(v) for v in self.values])
        low = sub.lower()
        return Mask([v is not None and low in str(v).lower() for v in self.values])

    def startswith(self, prefix: str, case: bool = False) -> "Mask":
        """Mask: text starts with prefix (case-insensitive unless case=True)."""
        if case:
            return Mask([v is not None and str(v).startswith(prefix) for v in self.values])
        return Mask([v is not None and str(v).lower().startswith(prefix.lower()) for v in self.values])

    def apply(self, fn: Callable[[Any], Any]) -> "Series":
        """A new Series with fn applied to every value."""
        return Series(self.name, [fn(v) for v in self.values])

    # summaries
    def _nums(self) -> list[float]:
        return [v for v in self.values if isinstance(v, (int, float)) and not isinstance(v, bool)
                and not (isinstance(v, float) and math.isnan(v))]

    def count(self) -> int:
        """Number of non-null values."""
        return sum(1 for v in self.values if v is not None)

    def sum(self) -> Any:
        """Sum of the non-null values."""
        nums = self._nums()
        return sum(nums) if nums else 0

    def mean(self) -> Any:
        """Average of the non-null values, or None."""
        nums = self._nums()
        return sum(nums) / len(nums) if nums else None

    def min(self) -> Any:
        """Smallest non-null value, or None."""
        vals = [v for v in self.values if v is not None]
        return min(vals) if vals else None

    def max(self) -> Any:
        """Largest non-null value, or None."""
        vals = [v for v in self.values if v is not None]
        return max(vals) if vals else None

    def nunique(self) -> int:
        """Number of distinct non-null values."""
        return len({_key(v) for v in self.values if v is not None})

    def unique(self) -> list[Any]:
        """Distinct values in first-seen order."""
        seen, out = set(), []
        for v in self.values:
            k = _key(v)
            if k not in seen:
                seen.add(k)
                out.append(v)
        return out

    def value_counts(self) -> dict[Any, int]:
        """value -> how many times it appears, most frequent first."""
        counts: dict[str, list[Any]] = {}
        for v in self.values:
            entry = counts.setdefault(_key(v), [v, 0])
            entry[1] += 1
        return {v: n for v, n in sorted(counts.values(), key=lambda e: -e[1])}


class Mask(list):
    """A list of booleans from a Series comparison. Combine with & | ~."""

    def __and__(self, other: "Mask") -> "Mask":
        return Mask([a and b for a, b in zip(self, other)])

    def __or__(self, other: "Mask") -> "Mask":
        return Mask([a or b for a, b in zip(self, other)])

    def __invert__(self) -> "Mask":
        return Mask([not a for a in self])


def _key(v: Any) -> str:
    return json.dumps(v, sort_keys=True, default=str)


# ---------------------------------------------------------------------------
# Aggregation helpers shared by groupby / pivot_table
# ---------------------------------------------------------------------------
def _agg(values: list[Any], how: str | Callable[[list[Any]], Any]) -> Any:
    if callable(how):
        return how(values)
    present = [v for v in values if v is not None]
    nums = [v for v in present if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if how == "count":
        return len(present)
    if how == "size":
        return len(values)
    if how == "sum":
        return sum(nums) if nums else 0
    if how in ("mean", "avg"):
        return sum(nums) / len(nums) if nums else None
    if how == "median":
        return statistics.median(nums) if nums else None
    if how == "min":
        return min(present) if present else None
    if how == "max":
        return max(present) if present else None
    if how in ("std", "stdev"):
        return statistics.stdev(nums) if len(nums) > 1 else 0.0
    if how == "nunique":
        return len({_key(v) for v in present})
    if how == "first":
        return present[0] if present else None
    if how == "last":
        return present[-1] if present else None
    if how == "list":
        return present
    if how == "set":
        return Series("", present).unique()
    raise QueryBuildError(f"Unknown aggregation {how!r}: use count, size, sum, mean, median, min, max, "
                        "std, nunique, first, last, list, set or a function")


class GroupBy:
    """Rows of a Hearth split by key columns. Get one with ``h.groupby('A', 'B')``."""

    def __init__(self, frame: "Hearth", keys: list[str]):
        for k in keys:
            frame._need(k)
        self.frame = frame
        self.keys = keys
        self.groups: dict[str, tuple[list[Any], list[dict[str, Any]]]] = {}
        for row in frame.rows:
            vals = [row.get(k) for k in keys]
            self.groups.setdefault(_key(vals), (vals, []))[1].append(row)

    def __iter__(self) -> Iterator[tuple[Any, "Hearth"]]:
        for vals, rows in self.groups.values():
            yield (vals[0] if len(vals) == 1 else tuple(vals)), self.frame._new(rows)

    def __len__(self) -> int:
        return len(self.groups)

    def agg(self, **named: tuple[str, str | Callable[[list[Any]], Any]]) -> "Hearth":
        """``agg(total=("Failures", "sum"), users=("AccountName", "nunique"))``."""
        if not named:
            raise QueryBuildError("agg needs name=(column, how) pairs")
        for _, (column, _how) in named.items():
            self.frame._need(column)
        rows = []
        for vals, grows in self.groups.values():
            row = dict(zip(self.keys, vals))
            for name, (column, how) in named.items():
                row[name] = _agg([r.get(column) for r in grows], how)
            rows.append(row)
        cols: dict[str, Any] = {k: self.frame.types.get(k) for k in self.keys}
        cols.update({n: None for n in named})
        return Hearth(cols, rows)

    def size(self, name: str = "count") -> "Hearth":
        """A Hearth with one row per group: the keys plus a row count column."""
        rows = [{**dict(zip(self.keys, vals)), name: len(grows)} for vals, grows in self.groups.values()]
        return Hearth({**{k: self.frame.types.get(k) for k in self.keys}, name: KqlType.long}, rows)

    count = size

    def apply(self, fn: Callable[["Hearth"], Any]) -> dict[Any, Any]:
        """group key -> fn(group as a Hearth)."""
        return {key: fn(group) for key, group in self}


# ---------------------------------------------------------------------------
# Hearth
# ---------------------------------------------------------------------------
class Hearth:
    """cindertrace's table class: typed columns plus rows as dicts.

    Every query result is one (ResultSet extends it). Index with a column name for a Series, with a
    Mask for rows, or with a list of names for columns. Pipe cindertrace operators straight into it
    (``h | where(...)``) to run them with Kusto's rules in the lab engine.
    """

    def __init__(self, columns: Mapping[str, Any] | Sequence[Any] = (), rows: Iterable[Mapping[str, Any]] = ()):
        if isinstance(columns, Mapping):
            items = list(columns.items())
        else:
            items = [c if isinstance(c, tuple) else (c, None) for c in columns]
        self.types: dict[str, KqlType | None] = {
            str(n): (KqlType.parse(t) if t is not None else None) for n, t in items
        }
        rows = list(rows)
        if not self.types and rows:
            for r in rows:  # columns from the rows when not given
                for k in r:
                    self.types.setdefault(str(k), None)
        names = list(self.types)
        self.rows: list[dict[str, Any]] = [{n: r.get(n) for n in names} for r in rows]
        for name, t in self.types.items():
            if t is None:
                sample = next((r[name] for r in self.rows if r[name] is not None), None)
                self.types[name] = infer_type(sample) if sample is not None else None

    # -- construction ---------------------------------------------------------
    @classmethod
    def from_records(cls, records: Iterable[Mapping[str, Any]], columns: Mapping[str, Any] | None = None) -> "Hearth":
        """Build from a list of dicts; column types are inferred unless given."""
        return cls(columns or (), records)

    @classmethod
    def from_csv(cls, path: str | pathlib.Path, mapping: Any = None, *, delimiter: str = ",") -> "Hearth":
        """Read a CSV. With a CsvMapping, headers are renamed and values typed on the way in."""
        with open(path, newline="", encoding="utf-8-sig") as fh:
            records = list(csv.DictReader(fh, delimiter=delimiter))
        if mapping is not None:
            columns, rows = mapping.apply(records)
            return cls(columns, rows)
        return cls((), [{k: (v if v != "" else None) for k, v in r.items()} for r in records])

    def _new(self, rows: Iterable[Mapping[str, Any]], columns: Mapping[str, Any] | None = None) -> "Hearth":
        """Same kind of object (ResultSet stays ResultSet), new rows."""
        return self._derive(rows, columns)

    def _derive(self, rows: Iterable[Mapping[str, Any]], columns: Mapping[str, Any] | None = None) -> "Hearth":
        return type(self)._make(self, columns if columns is not None else self.types, rows)

    @classmethod
    def _make(cls, template: "Hearth", columns: Mapping[str, Any], rows: Iterable[Mapping[str, Any]]) -> "Hearth":
        return cls(columns, rows)

    # -- basics ---------------------------------------------------------------
    @property
    def columns(self) -> list[str]:
        """Column names, in order."""
        return list(self.types)

    @property
    def shape(self) -> tuple[int, int]:
        """(rows, columns)."""
        return len(self.rows), len(self.types)

    @property
    def empty(self) -> bool:
        """True when there are no rows."""
        return not self.rows

    def __len__(self) -> int:
        return len(self.rows)

    def __bool__(self) -> bool:
        return bool(self.rows)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self.rows)

    def _need(self, name: str) -> None:
        if name not in self.types:
            import difflib

            close = difflib.get_close_matches(name, self.columns, n=3)
            hint = f" Did you mean {', '.join(close)}?" if close else ""
            raise QueryValidationError(f"No column {name!r}.{hint} Columns: {', '.join(self.columns)}")

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            return self.series(key)
        if isinstance(key, list) and key and all(isinstance(k, str) for k in key):
            return self.select(*key)
        if isinstance(key, list):  # boolean mask
            if len(key) != len(self.rows):
                raise QueryBuildError(f"Mask has {len(key)} values for {len(self.rows)} rows")
            return self._new(r for r, keep in zip(self.rows, key) if keep)
        if isinstance(key, slice):
            return self._new(self.rows[key])
        return self.rows[key]

    def series(self, name: str) -> Series:
        """One column as a Series (the same as ``h[name]``)."""
        self._need(name)
        return Series(name, [r[name] for r in self.rows])

    def column(self, name: str) -> list[Any]:
        """One column's values as a plain list."""
        self._need(name)
        return [r[name] for r in self.rows]

    def first(self) -> dict[str, Any] | None:
        """The first row as a dict, or None."""
        return self.rows[0] if self.rows else None

    def scalar(self) -> Any:
        """The single value of a 1-row, 1-column frame (e.g. after ``| count``)."""
        if len(self.rows) != 1 or len(self.types) != 1:
            raise ValueError(f"scalar() needs 1 row x 1 column, got {len(self.rows)} x {len(self.types)}")
        return next(iter(self.rows[0].values()))

    def head(self, n: int = 5) -> "Hearth":
        """The first n rows."""
        return self._new(self.rows[:n])

    def tail(self, n: int = 5) -> "Hearth":
        """The last n rows."""
        return self._new(self.rows[-n:] if n else [])

    # -- shaping --------------------------------------------------------------
    def select(self, *columns: str) -> "Hearth":
        """Only these columns, in this order."""
        for c in columns:
            self._need(c)
        return self._new(self.rows, {c: self.types[c] for c in columns})

    def drop(self, *columns: str) -> "Hearth":
        """All columns except these."""
        for c in columns:
            self._need(c)
        return self._new(self.rows, {c: t for c, t in self.types.items() if c not in columns})

    def rename(self, mapping: Mapping[str, str] | None = None, **new_to_old: str) -> "Hearth":
        """``rename({"old": "new"})`` or ``rename(New="old")``."""
        old_to_new = dict(mapping or {})
        old_to_new.update({old: new for new, old in new_to_old.items()})
        for old in old_to_new:
            self._need(old)
        cols = {old_to_new.get(c, c): t for c, t in self.types.items()}
        rows = [{old_to_new.get(c, c): v for c, v in r.items()} for r in self.rows]
        return self._new(rows, cols)

    def filter(self, predicate: Any) -> "Hearth":
        """Keep rows by a function of the row, a boolean mask, or a cindertrace expression."""
        if isinstance(predicate, list):
            return self[predicate]
        if callable(predicate) and not hasattr(predicate, "render"):
            return self._new(r for r in self.rows if predicate(r))
        from .operators import where

        return self.pipe(where(predicate))

    def assign(self, **columns: Any) -> "Hearth":
        """New or replaced columns from a function of the row, a list, a Series, an expression or a constant."""
        from .expr import Node

        rows = [dict(r) for r in self.rows]
        types = dict(self.types)
        for name, value in columns.items():
            if isinstance(value, Node):
                computed = self.pipe(_extend_one(name, value))
                vals = computed.column(name)
            elif isinstance(value, Series):
                vals = value.values
            elif isinstance(value, list):
                if len(value) != len(rows):
                    raise QueryBuildError(f"{name}: {len(value)} values for {len(rows)} rows")
                vals = value
            elif callable(value):
                vals = [value(r) for r in rows]
            else:
                vals = [value] * len(rows)
            for r, v in zip(rows, vals):
                r[name] = v
            types[name] = None
        return self._new(rows, types)

    def sort_by(self, column: str | Sequence[str], descending: bool | Sequence[bool] = False) -> "Hearth":
        """Sorted by one or more columns (descending per column if given a list). Nulls go last."""
        cols = [column] if isinstance(column, str) else list(column)
        descs = [descending] * len(cols) if isinstance(descending, bool) else list(descending)
        rows = list(self.rows)
        for c, desc in reversed(list(zip(cols, descs))):
            self._need(c)
            present = [r for r in rows if r[c] is not None]
            missing = [r for r in rows if r[c] is None]
            try:
                present.sort(key=lambda r: r[c], reverse=desc)
            except TypeError:
                present.sort(key=lambda r: str(r[c]), reverse=desc)
            rows = present + missing
        return self._new(rows)

    def sort_values(self, by: str | Sequence[str], ascending: bool | Sequence[bool] = True) -> "Hearth":
        """Sorted by columns, ``ascending=True`` by default (or a list, one per column)."""
        asc = [ascending] if isinstance(ascending, bool) else list(ascending)
        return self.sort_by(by, [not a for a in asc] if len(asc) > 1 else not asc[0])

    def drop_duplicates(self, subset: Sequence[str] | None = None) -> "Hearth":
        """Without repeated rows (compared on subset columns, or all)."""
        cols = list(subset) if subset else self.columns
        seen, out = set(), []
        for r in self.rows:
            k = _key([r.get(c) for c in cols])
            if k not in seen:
                seen.add(k)
                out.append(r)
        return self._new(out)

    def dropna(self, subset: Sequence[str] | None = None) -> "Hearth":
        """Without rows that have a null (in subset columns, or any column)."""
        cols = list(subset) if subset else self.columns
        return self._new(r for r in self.rows if all(r.get(c) is not None for c in cols))

    def fillna(self, value: Any) -> "Hearth":
        """Nulls replaced by value."""
        fills = value if isinstance(value, Mapping) else {c: value for c in self.columns}
        return self._new({c: (fills[c] if v is None and c in fills else v) for c, v in r.items()} for r in self.rows)

    def apply(self, fn: Callable[[dict[str, Any]], Any]) -> list[Any]:
        """fn(row dict) for every row, as a list."""
        return [fn(r) for r in self.rows]

    # -- analysis -------------------------------------------------------------
    def groupby(self, *keys: str) -> GroupBy:
        """Group rows by key columns; follow with .size(), .agg(...), or iterate."""
        return GroupBy(self, list(keys))

    def value_counts(self, column: str) -> "Hearth":
        """A Hearth of each value in a column and how often it appears, most frequent first."""
        self._need(column)
        counts = self.series(column).value_counts()
        return Hearth({column: self.types.get(column), "count": KqlType.long},
                         [{column: v, "count": n} for v, n in counts.items()])

    def unique(self, column: str) -> list[Any]:
        """Distinct values of a column."""
        return self.series(column).unique()

    def nunique(self, column: str) -> int:
        """Number of distinct values in a column."""
        return self.series(column).nunique()

    def describe(self) -> "Hearth":
        """count / mean / std / min / 25% / 50% / 75% / max for every numeric column."""
        stats = ["count", "mean", "std", "min", "25%", "50%", "75%", "max"]
        numeric = [c for c, t in self.types.items() if t is not None and t.is_numeric]
        rows = []
        for stat in stats:
            row: dict[str, Any] = {"stat": stat}
            for c in numeric:
                nums = sorted(self.series(c)._nums())
                row[c] = _describe(nums, stat)
            rows.append(row)
        return Hearth({"stat": KqlType.string, **{c: KqlType.real for c in numeric}}, rows)

    def pivot_table(self, index: str | Sequence[str], columns: str, values: str | None = None,
                    aggfunc: str | Callable[[list[Any]], Any] = "count", fill_value: Any = None) -> "Hearth":
        """Cross-table: one row per index value, one column per value of ``columns``, cells from aggfunc.

        aggfunc is 'count', 'size', 'sum', 'mean', 'median', 'min', 'max', 'std', 'nunique', 'first', 'last',
        or a function that takes a list of values.
        """
        idx = [index] if isinstance(index, str) else list(index)
        for c in [*idx, columns, *( [values] if values else [])]:
            self._need(c)
        col_values = [str(v) for v in self.series(columns).unique()]
        groups: dict[str, tuple[list[Any], dict[str, list[Any]]]] = {}
        for r in self.rows:
            vals = [r.get(i) for i in idx]
            entry = groups.setdefault(_key(vals), (vals, {}))
            entry[1].setdefault(str(r.get(columns)), []).append(r.get(values) if values else 1)
        rows = []
        for vals, cells in groups.values():
            row = dict(zip(idx, vals))
            for cv in col_values:
                row[cv] = _agg(cells[cv], aggfunc) if cv in cells else fill_value
            rows.append(row)
        return Hearth({**{i: self.types.get(i) for i in idx}, **{cv: None for cv in col_values}}, rows)

    def merge(self, other: "Hearth", on: str | Sequence[str] | None = None, *, left_on: Any = None,
              right_on: Any = None, how: str = "inner", suffixes: tuple[str, str] = ("", "_right")) -> "Hearth":
        """Join two Hearths: how = inner | left | right | outer."""
        if how not in ("inner", "left", "right", "outer"):
            raise QueryBuildError("how must be inner, left, right or outer")
        lk = [on] if isinstance(on, str) else list(on or left_on or [])
        rk = [on] if isinstance(on, str) else list(on or right_on or [])
        if isinstance(left_on, str):
            lk = [left_on]
        if isinstance(right_on, str):
            rk = [right_on]
        if not lk or len(lk) != len(rk):
            raise QueryBuildError("merge needs on=... or matching left_on/right_on")
        for c in lk:
            self._need(c)
        for c in rk:
            other._need(c)
        same_keys = lk == rk
        right_cols = [c for c in other.columns if not (same_keys and c in rk)]
        out_names: dict[str, str] = {}
        cols: dict[str, Any] = {}
        for c in self.columns:
            name = c + suffixes[0] if c in right_cols and suffixes[0] else c
            cols[name] = self.types[c]
        left_rename = {c: (c + suffixes[0] if c in right_cols and suffixes[0] else c) for c in self.columns}
        for c in right_cols:
            name = c + suffixes[1] if c in self.types else c
            out_names[c] = name
            cols[name] = other.types[c]
        index: dict[str, list[dict[str, Any]]] = {}
        for r in other.rows:
            index.setdefault(_key([r.get(c) for c in rk]), []).append(r)
        rows, matched = [], set()
        for lrow in self.rows:
            key = _key([lrow.get(c) for c in lk])
            hits = index.get(key, []) if all(lrow.get(c) is not None for c in lk) else []
            base = {left_rename[c]: v for c, v in lrow.items()}
            for rrow in hits:
                matched.add(id(rrow))
                rows.append({**base, **{out_names[c]: rrow.get(c) for c in right_cols}})
            if not hits and how in ("left", "outer"):
                rows.append({**base, **{out_names[c]: None for c in right_cols}})
        if how in ("right", "outer"):
            for rrow in other.rows:
                if id(rrow) not in matched:
                    row = {left_rename[c]: None for c in self.columns}
                    if same_keys:
                        for c in lk:
                            row[left_rename[c]] = rrow.get(c)
                    row.update({out_names[c]: rrow.get(c) for c in right_cols})
                    rows.append(row)
        return Hearth(cols, rows)

    @staticmethod
    def concat(frames: Sequence["Hearth"]) -> "Hearth":
        """Stack several Hearths into one (columns are merged by name)."""
        cols: dict[str, Any] = {}
        for f in frames:
            for c, t in f.types.items():
                cols.setdefault(c, t)
        return Hearth(cols, (r for f in frames for r in f.rows))

    # -- cindertrace operators on in-memory data ----------------------------------
    def pipe(self, *operators: Any, store: Any = None) -> "Hearth":
        """Run cindertrace operators on this frame. ``store`` lets joins reach other lab tables."""
        from .engine.local import LabEngine
        from .lab.store import LabStore
        from .query import Query, TableSource

        if store is None:
            from .schema.registry import SchemaRegistry

            scratch = LabStore(registry=SchemaRegistry())
        else:
            scratch = store.overlay()
        scratch.add_table("__frame__", self.types, self.rows)
        query = Query(TableSource("__frame__"))
        for op in operators:
            query = query | op
        result = LabEngine(scratch).execute(query)
        return Hearth(result.types, result.rows)

    def __or__(self, operator: Any) -> "Hearth":
        return self.pipe(operator)

    def to_view(self, store: Any, name: str) -> None:
        """Register this Hearth as a view in a LabStore, so queries can use it by name."""
        store.create_view(name, self)

    # -- output ---------------------------------------------------------------
    def to_dicts(self) -> list[dict[str, Any]]:
        """Rows as a list of dicts (copies)."""
        return [dict(r) for r in self.rows]

    to_records = to_dicts

    def to_hearth(self) -> "Hearth":
        """A plain Hearth copy (drops ResultSet's query/source details)."""
        return Hearth(self.types, self.rows)

    def to_csv(self, path: str | pathlib.Path | None = None, mapping: Any = None) -> str:
        """CSV text (also written to ``path`` if given). ``mapping`` (a CsvExport) controls output."""
        if mapping is not None:
            header, records = mapping.export(self)
        else:
            header = self.columns
            records = [[_plain(r[c]) for c in self.columns] for r in self.rows]
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(header)
        writer.writerows(records)
        text = buf.getvalue()
        if path is not None:
            pathlib.Path(path).write_text(text, encoding="utf-8")
        return text

    def to_json(self, path: str | pathlib.Path | None = None) -> str:
        """JSON with column types, so from_json gets the same types back. Writes to path if given."""
        payload = {"columns": [[c, t.value if t else None] for c, t in self.types.items()], "rows": self.rows}
        payload.update(self._json_extra())
        text = json.dumps(payload, default=_json_default, indent=1)
        if path is not None:
            pathlib.Path(path).write_text(text, encoding="utf-8")
        return text

    def _json_extra(self) -> dict[str, Any]:
        return {}

    @classmethod
    def from_json(cls, path_or_text: str | pathlib.Path) -> "Hearth":
        """Read what to_json wrote, from a path or a JSON string."""
        from .results import coerce_value

        p = pathlib.Path(str(path_or_text))
        text = p.read_text(encoding="utf-8") if len(str(path_or_text)) < 4096 and p.exists() else str(path_or_text)
        data = json.loads(text)
        types = {c: t for c, t in data["columns"]}
        rows = [{c: coerce_value(r.get(c), KqlType.parse(t) if t else None) for c, t in types.items()}
                for r in data["rows"]]
        return cls._from_payload(types, rows, data)

    @classmethod
    def _from_payload(cls, types: dict[str, Any], rows: list[dict[str, Any]], data: dict[str, Any]) -> "Hearth":
        return cls(types, rows)

    def table(self, max_rows: int = 25, max_width: int = 40, color: bool = False, title: str | None = None,
              total_width: int | None = None) -> str:
        """The box-drawn table as a string (what show() prints)."""
        shown = self.rows[:max_rows]
        more = len(self.rows) - len(shown)
        footer = f"{len(self.rows)} row(s)" + (f", showing first {len(shown)}" if more > 0 else "")
        footer += self._footer_extra()
        return render_table(self.columns, ([r[c] for c in self.columns] for r in shown), max_width=max_width,
                            title=title, footer=footer, color=color, total_width=total_width)

    def _footer_extra(self) -> str:
        return ""

    def show(self, max_rows: int = 25, max_width: int = 40, title: str | None = None, file: TextIO | None = None,
             *, vertical: bool = False, skip_empty: bool = False) -> None:
        """Print as a table, or with vertical=True one `Column: value` block per row (for wide results).

        skip_empty=True leaves out empty and null values in the vertical view.
        """
        from .console.terminal import _color_enabled

        stream = file or sys.stdout
        if vertical:
            stream.write(self.vertical(max_rows, title=title, skip_empty=skip_empty, color=_color_enabled(stream)))
            return
        stream.write(self.table(max_rows, max_width, color=_color_enabled(stream), title=title) + "\n")

    def vertical(self, max_rows: int = 25, *, title: str | None = None, skip_empty: bool = False,
                 color: bool = False) -> str:
        """Each row as aligned `Column: value` lines, values in full."""
        dim, bold, reset = ("\033[2m", "\033[1m", "\033[0m") if color else ("", "", "")
        width = max((len(c) for c in self.columns), default=0)
        out = [f"{bold}{title}{reset}"] if title else []
        for n, row in enumerate(self.rows[:max_rows], 1):
            out.append(f"{dim}── row {n} of {len(self.rows)} {'─' * 30}{reset}")
            for c in self.columns:
                value = row.get(c)
                if skip_empty and (value is None or value == "" or value == [] or value == {}):
                    continue
                out.append(f"{bold}{c.rjust(width)}{reset} : {format_cell(value)}")
        if len(self.rows) > max_rows:
            out.append(f"{dim}… {len(self.rows) - max_rows} more row(s){reset}")
        if not self.rows:
            out.append("(no rows)")
        return "\n".join(out) + "\n"

    def __repr__(self) -> str:
        return (f"<{type(self).__name__} {len(self.rows)} rows x {len(self.types)} cols: "
                f"{', '.join(self.columns[:6])}" + ("…>" if len(self.types) > 6 else ">"))

    def __str__(self) -> str:
        return self.table(color=False)

    def _repr_html_(self) -> str:  # Jupyter
        head = "".join(f"<th>{html.escape(c)}</th>" for c in self.columns)
        body = "".join(
            "<tr>" + "".join(f"<td>{html.escape(format_cell(r[c]))}</td>" for c in self.columns) + "</tr>"
            for r in self.rows[:200]
        )
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table><p>{len(self.rows)} row(s)</p>"


def _extend_one(name: str, expr: Any) -> Any:
    from .expr import Alias
    from .operators import Extend

    return Extend([Alias(name, expr)])


def _describe(nums: list[float], stat: str) -> Any:
    if stat == "count":
        return float(len(nums))
    if not nums:
        return None
    if stat == "mean":
        return sum(nums) / len(nums)
    if stat == "std":
        return statistics.stdev(nums) if len(nums) > 1 else 0.0
    if stat == "min":
        return float(nums[0])
    if stat == "max":
        return float(nums[-1])
    q = {"25%": 0.25, "50%": 0.5, "75%": 0.75}[stat]
    pos = (len(nums) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return nums[lo] + (nums[hi] - nums[lo]) * (pos - lo)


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

