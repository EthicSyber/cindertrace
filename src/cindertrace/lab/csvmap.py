"""Mapping CSV files onto tables: header renames, types, date formats, defaults, transforms.

    mapping = CsvMapping.for_table(DeviceLogonEvents, columns={
        "Computer": "DeviceName",                                   # rename
        "When": Col("Timestamp", format="%m/%d/%Y %I:%M:%S %p"),    # parse a date format
        "User": Col("AccountName", transform=lambda v: v.split("\\\\")[-1]),
    }, defaults={"ActionType": "LogonSuccess"})
    store.load_csv("DeviceLogonEvents", "export.csv", mapping=mapping)
    print(mapping.report("export.csv"))   # what matched, what didn't

Headers that aren't mapped explicitly are matched automatically when they only differ in
case, spaces or punctuation ("Device Name", "device_name" -> DeviceName).
"""
from __future__ import annotations

import csv
import datetime as _dt
import json
import pathlib
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Sequence

from ..errors import QueryBuildError
from ..kqltypes import KqlType

NULLS = ("", "null", "NULL", "None", "N/A", "n/a", "-")

COMMON_DATETIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %I:%M %p",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M",
    "%m/%d/%Y",
    "%b %d, %Y %I:%M:%S %p",
    "%b %d, %Y %I:%M:%S.%f %p",
    "%d %b %Y %H:%M:%S",
)


@dataclass
class Col:
    """How one CSV column becomes one table column."""

    target: str
    type: KqlType | str | None = None
    format: str | None = None             # strptime format, or "unix" / "unix_ms" for epoch numbers
    transform: Callable[[str], Any] | None = None   # runs on the raw text before typing
    default: Any = None                   # used when the cell is empty


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class CsvMapping:
    """How CSV columns become table columns: renames, types, date formats, defaults.

    ``CsvMapping({'Time': Col('Timestamp', fmt='%d/%m/%Y %H:%M')}, types={...})``. With auto=True,
    headers that match a table column ignoring case and punctuation map themselves. ``report()``
    shows what maps where.
    """

    def __init__(self, columns: Mapping[str, str | Col] | None = None, *,
                 types: Mapping[str, Any] | None = None, defaults: Mapping[str, Any] | None = None,
                 datetime_format: str | None = None, keep_unmapped: bool = False, auto: bool = True,
                 null_values: Sequence[str] = NULLS, errors: str = "raise", timezone: _dt.tzinfo = _dt.timezone.utc):
        if errors not in ("raise", "null"):
            raise QueryBuildError("errors must be 'raise' or 'null'")
        self.columns: dict[str, Col] = {}
        for header, spec in (columns or {}).items():
            self.columns[header] = spec if isinstance(spec, Col) else Col(str(spec))
        self.types = {k: KqlType.parse(v) for k, v in (types or {}).items()}
        self.defaults = dict(defaults or {})
        self.datetime_format = datetime_format
        self.keep_unmapped = keep_unmapped
        self.auto = auto
        self.null_values = set(null_values)
        self.errors = errors
        self.timezone = timezone

    @classmethod
    def for_table(cls, table: Any, columns: Mapping[str, str | Col] | None = None, **kwargs: Any) -> "CsvMapping":
        """Types (and auto-matched names) come from a Table class or a {column: type} dict."""
        schema = table.schema() if hasattr(table, "schema") else dict(table)
        types = {**{k: v for k, v in schema.items() if v is not None}, **kwargs.pop("types", {})}
        return cls(columns, types=types, **kwargs)

    # -- resolving headers ------------------------------------------------------
    def resolve(self, headers: Sequence[str]) -> dict[str, Col]:
        """header -> Col for every header that maps somewhere."""
        out: dict[str, Col] = {}
        known = {_norm(t): t for t in self.types}
        for h in headers:
            if h in self.columns:
                out[h] = self.columns[h]
            elif self.auto and _norm(h) in known:
                out[h] = Col(known[_norm(h)])
            elif self.keep_unmapped:
                out[h] = Col(h)
        return out

    def report(self, path_or_headers: str | pathlib.Path | Sequence[str]) -> str:
        """Which headers matched which columns, which were ignored, which columns stay empty."""
        headers = _headers(path_or_headers)
        resolved = self.resolve(headers)
        lines = ["CSV header -> column"]
        for h in headers:
            lines.append(f"  {h!r:32} -> {resolved[h].target}" if h in resolved else f"  {h!r:32} (ignored)")
        targets = {c.target for c in resolved.values()}
        missing = [t for t in self.types if t not in targets and t not in self.defaults]
        if missing:
            shown = ", ".join(missing[:8]) + (f", … ({len(missing) - 8} more)" if len(missing) > 8 else "")
            lines.append(f"{len(missing)} column(s) have no CSV source and stay empty: {shown}")
        return "\n".join(lines)

    # -- converting -------------------------------------------------------------
    def apply(self, records: Iterable[Mapping[str, Any]]) -> tuple[dict[str, KqlType | None], list[dict[str, Any]]]:
        """Map raw CSV records to (column types, typed rows)."""
        records = list(records)
        headers = list(records[0].keys()) if records else []
        resolved = self.resolve(headers)
        columns: dict[str, KqlType | None] = {}
        for t, kt in self.types.items():
            columns[t] = kt
        for col in resolved.values():
            columns.setdefault(col.target, KqlType.parse(col.type) if col.type else self.types.get(col.target))
        for t in self.defaults:
            columns.setdefault(t, self.types.get(t))
        rows = []
        for n, rec in enumerate(records, start=2):  # line 1 is the header
            row: dict[str, Any] = {}
            for header, col in resolved.items():
                kt = KqlType.parse(col.type) if col.type else columns.get(col.target)
                try:
                    row[col.target] = self.convert(rec.get(header), col, kt)
                except (ValueError, TypeError) as e:
                    if self.errors == "null":
                        row[col.target] = None
                    else:
                        raise QueryBuildError(f"Line {n}, column {header!r}: {e}") from None
            for target, value in self.defaults.items():
                if row.get(target) is None:
                    row[target] = value
            rows.append(row)
        return columns, rows

    def convert(self, raw: Any, col: Col, kql_type: KqlType | None) -> Any:
        """Convert one raw value for a column (used by apply)."""
        if raw is None or (isinstance(raw, str) and raw.strip() in self.null_values):
            return col.default
        value: Any = raw.strip() if isinstance(raw, str) else raw
        if col.transform is not None:
            value = col.transform(value)
            if not isinstance(value, str):
                return value
        if kql_type is None or kql_type is KqlType.string or kql_type is KqlType.guid:
            return value
        if kql_type in (KqlType.long, KqlType.int):
            return int(float(str(value).replace(",", "")))
        if kql_type in (KqlType.real, KqlType.decimal):
            return float(str(value).replace(",", ""))
        if kql_type is KqlType.bool:
            low = str(value).lower()
            if low in ("true", "1", "yes", "y"):
                return True
            if low in ("false", "0", "no", "n"):
                return False
            raise ValueError(f"not a boolean: {value!r}")
        if kql_type is KqlType.datetime:
            return self.parse_datetime(str(value), col.format or self.datetime_format)
        if kql_type is KqlType.timespan:
            from ..engine.lab_functions import _totimespan

            td = _totimespan(value)
            if td is None:
                raise ValueError(f"not a timespan: {value!r}")
            return td
        if kql_type is KqlType.dynamic:
            text = str(value)
            return json.loads(text) if text[:1] in "[{" else text
        return value

    def parse_datetime(self, text: str, fmt: str | None) -> _dt.datetime:
        """Parse date text with a strptime format, ISO 8601, or 'unix'/'unix_ms'."""
        if fmt in ("unix", "unix_ms"):
            seconds = float(text) / (1000 if fmt == "unix_ms" else 1)
            return _dt.datetime.fromtimestamp(seconds, _dt.timezone.utc)
        candidates = [fmt] if fmt else []
        for f in candidates:
            return self._localize(_dt.datetime.strptime(text, f))
        from ..results import parse_datetime

        try:
            value = parse_datetime(text)
            if "Z" in text or "+" in text[10:] or re.search(r"-\d\d:\d\d$", text):
                return value
            return self._localize(value.replace(tzinfo=None))
        except ValueError:
            pass
        for f in COMMON_DATETIME_FORMATS:
            try:
                return self._localize(_dt.datetime.strptime(text, f))
            except ValueError:
                continue
        raise ValueError(f"unrecognised date {text!r}; set Col(..., format=...) or datetime_format=")

    def _localize(self, value: _dt.datetime) -> _dt.datetime:
        if value.tzinfo is None:
            value = value.replace(tzinfo=self.timezone)
        return value.astimezone(_dt.timezone.utc)


class CsvExport:
    """Control CSV output: which columns, in what order, under which headers, date format."""

    def __init__(self, columns: Sequence[str] | Mapping[str, str] | None = None, *,
                 datetime_format: str = "%Y-%m-%dT%H:%M:%SZ", null: str = ""):
        self.columns = columns
        self.datetime_format = datetime_format
        self.null = null

    def export(self, frame: Any) -> tuple[list[str], list[list[Any]]]:
        """(header, rows) ready for csv.writer."""
        if self.columns is None:
            pairs = [(c, c) for c in frame.columns]
        elif isinstance(self.columns, Mapping):
            pairs = list(self.columns.items())
        else:
            pairs = [(c, c) for c in self.columns]
        for source, _ in pairs:
            frame._need(source)
        header = [h for _, h in pairs]
        records = [[self._cell(r.get(src)) for src, _ in pairs] for r in frame.rows]
        return header, records

    def _cell(self, value: Any) -> Any:
        if value is None:
            return self.null
        if isinstance(value, _dt.datetime):
            return value.astimezone(_dt.timezone.utc).strftime(self.datetime_format)
        if isinstance(value, (list, dict)):
            return json.dumps(value, default=str)
        if isinstance(value, bool):
            return "true" if value else "false"
        return value


def _headers(source: str | pathlib.Path | Sequence[str]) -> list[str]:
    if isinstance(source, (str, pathlib.Path)) and pathlib.Path(source).exists():
        with open(source, newline="", encoding="utf-8-sig") as fh:
            return next(csv.reader(fh), [])
    return list(source)  # type: ignore[arg-type]


def read_csv_records(path: str | pathlib.Path, delimiter: str = ",") -> list[dict[str, Any]]:
    """Read a CSV file into a list of dicts (all values as text)."""
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh, delimiter=delimiter))
