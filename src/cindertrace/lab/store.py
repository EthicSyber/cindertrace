"""LabStore: the tables the LabEngine reads.

Fill it with fake data, snapshots from your tenant, CSV/JSON files (with column mapping),
rows you write by hand, or views defined by a query or a Hearth. ``SqliteStore`` keeps
the same API but keeps the tables in a SQLite file.

Subclasses only override the storage methods (``_has``, ``_names``, ``_get``, ``_create``,
``_append``, ``_remove``); everything else (views, mapping, snapshots, overlays) is shared.
"""
from __future__ import annotations

import datetime as _dt
import json
import pathlib
from typing import Any, Iterable, Mapping

from ..errors import QueryValidationError
from ..kqltypes import KqlType, infer_type
from ..results import ResultSet, coerce_value

Columns = dict[str, KqlType | None]
Rows = list[dict[str, Any]]


class LabStore:
    """In-memory tables, views and external data for the lab engine.

    Fill it with fake data (``LabStore.fake()``), your own rows (``add_table``), CSVs (``load_csv``),
    or results from a real engine (``snapshot``). Pin ``now`` so ago() is reproducible.
    ``save``/``load`` keep it on disk as JSON.
    """

    source_name = "lab"

    def __init__(self, registry: Any = None, now: _dt.datetime | None = None):
        if registry is None:
            from ..schema import defender_registry

            registry = defender_registry()
        self.registry = registry
        self.now = now
        self._tables: dict[str, tuple[Columns, Rows]] = {}
        self._external: dict[str, Any] = {}
        self._views: dict[str, Any] = {}
        self._evaluating: set[str] = set()

    # =====================================================================
    # Storage primitives (overridden by SqliteStore)
    # =====================================================================
    def _has(self, name: str) -> bool:
        return name in self._tables

    def _names(self) -> list[str]:
        return list(self._tables)

    def _get(self, name: str) -> tuple[Columns, Rows]:
        return self._tables[name]

    def _create(self, name: str, columns: Columns) -> None:
        self._tables[name] = (dict(columns), [])

    def _append(self, name: str, rows: Rows) -> None:
        self._tables[name][1].extend(rows)

    def _set_types(self, name: str, columns: Columns) -> None:
        cols, _ = self._tables[name]
        cols.update(columns)

    def _remove(self, name: str) -> None:
        self._tables.pop(name, None)

    def _row_count(self, name: str) -> int:
        return len(self._get(name)[1])

    # =====================================================================
    # Reading (used by the engine)
    # =====================================================================
    def read(self, name: str) -> tuple[Columns, Rows]:
        """(column types, rows) of a table or view."""
        if name in self._views:
            return self._view(name)
        if self._has(name):
            return self._get(name)
        table = self.registry.get(name) if self.registry is not None else None
        if table is not None:
            return dict(table.schema()), []  # known table, no rows loaded yet
        known = sorted(set(self._names()) | set(self._views) | set(self.registry.names() if self.registry else []))
        import difflib

        close = difflib.get_close_matches(name, known, n=3)
        hint = f" Did you mean {', '.join(close)}?" if close else ""
        raise QueryValidationError(f"Lab has no table {name!r}.{hint}")

    def __contains__(self, name: str) -> bool:
        return self._has(name) or name in self._views

    def names(self) -> list[str]:
        """Stored tables (views are listed by ``views()``)."""
        return sorted(self._names())

    def rows(self, name: str) -> Rows:
        """The rows of a table or view."""
        return self.read(name)[1]

    def hearth(self, name: str) -> Any:
        """A table or view as a Hearth."""
        from ..hearth import Hearth

        cols, rows = self.read(name)
        return Hearth(cols, rows)

    def schema(self) -> Any:
        """A SchemaRegistry with the registry's tables plus everything stored here and every view,
        for ``validate(query, store.schema())``."""
        from ..schema.registry import SchemaRegistry
        from ..validate import validate

        reg = SchemaRegistry(list(self.registry) if self.registry is not None else [])
        for name in self._names():
            reg.define(name, list(self._get(name)[0].items()))
        for name, source in self._views.items():
            shape = None
            if hasattr(source, "types"):
                shape = source.types
            elif not callable(source) or getattr(source, "__kql_tabular__", False):
                shape = validate(source, reg, lint=False).columns
            if shape:
                reg.define(name, [(c, t or KqlType.dynamic) for c, t in shape.items()])
        return reg

    # =====================================================================
    # Writing
    # =====================================================================
    def add_table(self, name: str, columns: Mapping[str, Any] | None = None,
                  rows: Iterable[Mapping[str, Any]] = ()) -> None:
        """Create or replace a table. Columns default to the registry's schema."""
        if columns is None:
            table = self.registry.get(name) if self.registry is not None else None
            if table is None:
                raise QueryValidationError(f"No schema for {name!r}; pass columns={{...}}")
            cols = dict(table.schema())
        else:
            cols = {k: (KqlType.parse(v) if v is not None else None) for k, v in columns.items()}
        self._views.pop(name, None)
        if self._has(name):
            self._remove(name)
        self._create(name, cols)
        self.insert(name, rows)

    def insert(self, name: str, rows: Iterable[Mapping[str, Any]]) -> int:
        """Append rows (missing columns become null, values coerced to the column type)."""
        if not self._has(name):
            self.add_table(name)
        cols = self._get_columns(name)
        prepared = []
        for row in rows:
            unknown = set(row) - set(cols)
            if unknown:
                raise QueryValidationError(f"{name} has no column(s) {sorted(unknown)}")
            prepared.append({c: _coerce(row.get(c), t) for c, t in cols.items()})
        untyped = {c for c, t in cols.items() if t is None}
        if untyped and prepared:
            found = {}
            for c in untyped:
                sample = next((r[c] for r in prepared if r[c] is not None), None)
                if sample is not None:
                    found[c] = infer_type(sample)
            if found:
                self._set_types(name, found)
        self._append(name, prepared)
        return len(prepared)

    def _get_columns(self, name: str) -> Columns:
        return self._get(name)[0]

    def drop(self, name: str) -> None:
        """Remove a table."""
        self._views.pop(name, None)
        if self._has(name):
            self._remove(name)

    def clear(self) -> None:
        """Remove every table and view."""
        for name in list(self._names()):
            self._remove(name)
        self._views.clear()

    # =====================================================================
    # Views
    # =====================================================================
    def create_view(self, name: str, source: Any) -> None:
        """A named table computed from something else:

        * a query (``L | where(...)``): re-run each time the view is read, so it follows the data
        * a Hearth / ResultSet: a fixed table
        * a function ``store -> query or Hearth``: called each time it is read
        """
        if not name.isidentifier():
            raise QueryValidationError(f"Invalid view name {name!r}")
        ok = getattr(source, "__kql_tabular__", False) or hasattr(source, "rows") or callable(source)
        if not ok:
            raise QueryValidationError("A view is a query, a Hearth, or a function returning one")
        self._views[name] = source

    def drop_view(self, name: str) -> None:
        """Remove a view."""
        self._views.pop(name, None)

    def views(self) -> list[str]:
        """Names of the views."""
        return sorted(self._views)

    def materialize(self, name: str, as_name: str | None = None) -> None:
        """Store a view's current rows as a real table (under ``as_name`` or replacing the view)."""
        cols, rows = self._view(name)
        target = as_name or name
        if target == name:
            self._views.pop(name)
        self.add_table(target, cols, rows)

    def _view(self, name: str) -> tuple[Columns, Rows]:
        if name in self._evaluating:
            raise QueryValidationError(f"View {name!r} refers to itself")
        source = self._views[name]
        self._evaluating.add(name)
        try:
            if callable(source) and not getattr(source, "__kql_tabular__", False) and not hasattr(source, "rows"):
                source = source(self)
            if hasattr(source, "rows") and hasattr(source, "types"):
                return dict(source.types), list(source.rows)
            from ..engine.local import LabEngine

            result = LabEngine(self).execute(source)
            return dict(result.types), result.rows
        finally:
            self._evaluating.discard(name)

    # =====================================================================
    # externaldata
    # =====================================================================
    def register_external(self, uri: str, source: Any) -> None:
        """What ``externaldata`` should return for ``uri`` in the lab: rows (dicts or lists)
        or a local file path (CSV, TSV, JSON array or JSON lines)."""
        self._external[uri] = source

    def external_rows(self, uri: str, columns: list[str], props: Mapping[str, Any]) -> Rows:
        """Rows for an externaldata URI (registered with register_external, or a local file)."""
        source = self._external.get(uri)
        if source is None:
            local = uri[len("file://"):] if uri.startswith("file://") else uri
            if "://" in local or not pathlib.Path(local).exists():
                from ..errors import LabUnsupportedError

                raise LabUnsupportedError(
                    f"The lab is offline and has no data for {uri!r}. "
                    "Use store.register_external(uri, rows_or_local_path).")
            source = local
        if isinstance(source, (str, pathlib.Path)):
            return _read_external(pathlib.Path(source), columns, props)
        rows = []
        for r in source:
            rows.append(dict(r) if isinstance(r, Mapping) else dict(zip(columns, r)))
        return rows

    # =====================================================================
    # Bringing data in
    # =====================================================================
    def load_result(self, name: str, result: Any, replace: bool = True) -> None:
        """Store a ResultSet as a table (replacing it, or appending when replace=False)."""
        if replace or not self._has(name):
            self.add_table(name, result.types, result.rows)
        else:
            self.insert(name, result.rows)

    def snapshot(self, engine: Any, query: Any, name: str | None = None, **kwargs: Any) -> ResultSet:
        """Run a query on a real engine and keep the rows here, e.g. a day of DeviceLogonEvents."""
        from ..query import as_query

        q = as_query(query)
        result = engine.execute(q, **kwargs)
        target = name or getattr(q.source, "name", None)
        if not target:
            raise QueryValidationError("snapshot needs name= when the query doesn't start from a table")
        self.load_result(target, result)
        return result

    def load_csv(self, name: str, path: str | pathlib.Path, columns: Mapping[str, Any] | None = None,
                 mapping: Any = None, *, delimiter: str = ",", replace: bool = False) -> int:
        """Load a CSV into a table.

        ``mapping``: a CsvMapping (renames, types, date formats, defaults), or ``"auto"`` to match
        headers to the table's columns ignoring case/spaces/punctuation and type the values.
        Without a mapping, headers must already equal column names.
        """
        from .csvmap import CsvMapping, read_csv_records

        records = read_csv_records(path, delimiter)
        if mapping == "auto":
            known = self.registry.get(name) if self.registry is not None else None
            if known is None and self._has(name):
                mapping = CsvMapping.for_table(self._get_columns(name))
            elif known is not None:
                mapping = CsvMapping.for_table(known)
            else:
                mapping = CsvMapping(keep_unmapped=True)
        if mapping is not None:
            cols, rows = mapping.apply(records)
            if replace or not self._has(name):
                base = columns or (self._registry_schema(name) or cols)
                self.add_table(name, {**cols, **base} if columns is None else base)
            return self.insert(name, rows)
        rows = [{k: (v if v != "" else None) for k, v in r.items()} for r in records]
        if replace or not self._has(name):
            cols2 = columns
            if cols2 is None and self._registry_schema(name) is None:
                cols2 = {k: None for k in (rows[0] if rows else {})}
            self.add_table(name, cols2)
        return self.insert(name, rows)

    def _registry_schema(self, name: str) -> Columns | None:
        table = self.registry.get(name) if self.registry is not None else None
        return dict(table.schema()) if table is not None else None

    # =====================================================================
    # Overlay: a scratch layer over this store (used by Hearth.pipe)
    # =====================================================================
    def overlay(self) -> "LabStore":
        """A store that reads through to this one but keeps its own writes."""
        return _OverlayStore(self)

    # =====================================================================
    # Persistence
    # =====================================================================
    def save(self, directory: str | pathlib.Path) -> pathlib.Path:
        """Write every table (and the pinned now) to a folder as JSON. Returns the folder."""
        d = pathlib.Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        for name in self._names():
            cols, rows = self._get(name)
            ResultSet(cols, rows, source="lab").to_json(d / f"{name}.json")
        manifest = {"now": self.now.isoformat() if self.now else None, "tables": self.names()}
        (d / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
        return d

    @classmethod
    def load(cls, directory: str | pathlib.Path, registry: Any = None) -> "LabStore":
        """Read a folder written by save()."""
        d = pathlib.Path(directory)
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        from ..results import parse_datetime

        store = cls(registry, parse_datetime(manifest["now"]) if manifest.get("now") else None)
        for name in manifest["tables"]:
            rs = ResultSet.from_json(d / f"{name}.json")
            store.add_table(name, rs.types, rs.rows)
        return store

    def copy_into(self, other: "LabStore") -> "LabStore":
        """Copy every table (and the pinned time) into another store, e.g. a SqliteStore."""
        for name in self._names():
            cols, rows = self._get(name)
            other.add_table(name, cols, rows)
        if other.now is None:
            other.now = self.now
        return other

    # =====================================================================
    # Generation
    # =====================================================================
    @classmethod
    def fake(cls, rows: int = 200, *, seed: int = 7, days: int = 7, now: _dt.datetime | None = None,
             tables: Iterable[str] | None = None, registry: Any = None, **kwargs: Any) -> "LabStore":
        """A store full of linked, realistic-looking Defender data."""
        from .fake import FakeGenerator

        store = cls(registry=registry, now=now or _dt.datetime(2026, 6, 1, 12, 0, tzinfo=_dt.timezone.utc), **kwargs)
        FakeGenerator(store, seed=seed, days=days).fill(rows, tables)
        return store

    def summary(self) -> str:
        """One line per table (name, rows, columns), then the views."""
        names = self.names()
        width = max((len(n) for n in names + self.views()), default=10)
        lines = [f"{n.ljust(width)}  {self._row_count(n):>6} rows  {len(self._get_columns(n)):>3} cols" for n in names]
        lines += [f"{n.ljust(width)}  (view)" for n in self.views()]
        return "\n".join(lines)

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {len(self._names())} tables, {len(self._views)} views>"


class _OverlayStore(LabStore):
    def __init__(self, parent: LabStore):
        super().__init__(registry=parent.registry, now=parent.now)
        self.parent = parent
        self._external = parent._external

    def read(self, name: str) -> tuple[Columns, Rows]:
        if self._has(name) or name in self._views:
            return super().read(name)
        return self.parent.read(name)

    def names(self) -> list[str]:
        return sorted(set(self._names()) | set(self.parent.names()))


def _coerce(value: Any, kql_type: KqlType | None) -> Any:
    if isinstance(value, _dt.datetime) and value.tzinfo is None:
        value = value.replace(tzinfo=_dt.timezone.utc)
    if kql_type is KqlType.string:
        if value is None:
            return ""  # Kusto strings are never null; empty is the null value
        if not isinstance(value, str):
            return value if isinstance(value, (list, dict)) else str(value)
    return coerce_value(value, kql_type)


def _read_external(path: pathlib.Path, columns: list[str], props: Mapping[str, Any]) -> Rows:
    import csv

    fmt = str(props.get("format") or path.suffix.lstrip(".") or "csv").lower()
    text = path.read_text(encoding="utf-8")
    if fmt in ("json", "multijson"):
        stripped = text.strip()
        if stripped.startswith("["):
            items = json.loads(stripped)
        else:
            items = [json.loads(line) for line in stripped.splitlines() if line.strip()]
        return [{c: item.get(c) for c in columns} if isinstance(item, Mapping) else dict(zip(columns, item))
                for item in items]
    if fmt == "txt" or fmt == "raw":
        return [{columns[0]: line} for line in text.splitlines() if line]
    delimiter = {"tsv": "\t", "scsv": ";", "psv": "|"}.get(fmt, ",")
    reader = list(csv.reader(text.splitlines(), delimiter=delimiter))
    if props.get("ignoreFirstRecord"):
        reader = reader[1:]
    return [{c: (v if v != "" else None) for c, v in zip(columns, rec)} for rec in reader if rec]
