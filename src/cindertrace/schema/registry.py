"""Schema registry: load table definitions from JSON or a live ``getschema``, and generate Python classes.

The JSON format is small on purpose so you can hand-edit it or produce it from a tenant::

    {"tables": {"DeviceLogonEvents": {"description": "...",
                                      "columns": [["Timestamp", "datetime"], ["DeviceName", "string"]]}}}
"""
from __future__ import annotations

import json
import keyword
import pathlib
import textwrap
from typing import Any, Iterable, Mapping

from ..errors import QueryValidationError
from ..kqltypes import KqlType
from ..table import Table, TableMeta

DATA_DIR = pathlib.Path(__file__).parent / "data"


class SchemaRegistry:
    """A set of tables you can look up by name. Also what the validator and lab use."""

    def __init__(self, tables: Iterable[type[Table]] = ()):
        self._tables: dict[str, type[Table]] = {}
        for table in tables:
            self.add(table)

    # -- building ------------------------------------------------------------
    def add(self, table: type[Table]) -> type[Table]:
        """Register a Table class (also usable as a class decorator)."""
        if not isinstance(table, TableMeta) and type(table).__name__ == "TableMeta":
            raise QueryValidationError(
                f"{table!r} comes from a second copy of cindertrace ({type(table).__module__}). "
                "Import the package as `cindertrace`, not through a folder path like `src.cindertrace`.")
        if not isinstance(table, TableMeta) or not table.__tablename__:
            raise QueryValidationError(f"{table!r} is not a concrete Table class")
        self._tables[table.__tablename__] = table
        return table

    def define(self, name: str, columns: Mapping[str, Any] | Iterable[tuple], description: str = "") -> type[Table]:
        """Create and register a Table class from {column: type}."""
        return self.add(Table.define(name, columns, description))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SchemaRegistry":
        """Build from the dict form written by to_dict()."""
        reg = cls()
        for name, spec in data.get("tables", data).items():
            reg.define(name, [tuple(c) for c in spec["columns"]], spec.get("description", ""))
        return reg

    @classmethod
    def from_json(cls, path: str | pathlib.Path) -> "SchemaRegistry":
        """Read a schema JSON file."""
        return cls.from_dict(json.loads(pathlib.Path(path).read_text(encoding="utf-8")))

    @classmethod
    def builtin(cls, name: str = "defender") -> "SchemaRegistry":
        """A shipped schema; 'defender' is the 23 Advanced Hunting tables."""
        return cls.from_json(DATA_DIR / f"{name}.json")

    def add_getschema(self, table_name: str, result: Any) -> type[Table]:
        """Register a table from the rows of ``Table | getschema`` (ColumnName / ColumnType)."""
        rows = list(result)
        cols = []
        for row in sorted(rows, key=lambda r: r.get("ColumnOrdinal", 0)):
            ctype = row.get("ColumnType") or row.get("DataType") or "string"
            cols.append((row["ColumnName"], KqlType.parse(ctype)))
        if not cols:
            raise QueryValidationError(f"getschema for {table_name} returned no columns")
        return self.define(table_name, cols)

    def merge(self, other: "SchemaRegistry") -> "SchemaRegistry":
        """A new registry with both sets of tables (other wins on clashes)."""
        for table in other:
            self.add(table)
        return self

    # -- lookup --------------------------------------------------------------
    def __getitem__(self, name: str) -> type[Table]:
        try:
            return self._tables[name]
        except KeyError:
            import difflib

            close = difflib.get_close_matches(name, list(self._tables), n=3)
            hint = f" Did you mean {', '.join(close)}?" if close else ""
            raise QueryValidationError(f"Unknown table {name!r}.{hint}") from None

    def __getattr__(self, name: str) -> type[Table]:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self[name]
        except QueryValidationError as e:
            raise AttributeError(str(e)) from None

    def get(self, name: str) -> type[Table] | None:
        """The Table class for a name, or None."""
        return self._tables.get(name)

    def __contains__(self, name: object) -> bool:
        return name in self._tables

    def __iter__(self):
        return iter(self._tables.values())

    def __len__(self) -> int:
        return len(self._tables)

    def names(self) -> list[str]:
        """Table names, sorted."""
        return sorted(self._tables)

    # -- output --------------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        """{table: {columns: [[name, type], …], description}}."""
        return {
            "tables": {
                t.__tablename__: {
                    "description": t.__description__,
                    "columns": [[c.name, c.kql_type.value] for c in t.__columns__.values()],
                }
                for t in self
            }
        }

    def to_json(self, path: str | pathlib.Path) -> None:
        """Write the schema to a JSON file."""
        pathlib.Path(path).write_text(json.dumps(self.to_dict(), indent=1), encoding="utf-8")

    def to_python(self, module_doc: str = "", table_import: str = "cindertrace.table") -> str:
        """Python source defining one Table class per table (what defender.py is made from)."""
        return generate_python(self, module_doc, table_import)


def _py_attr(name: str) -> str:
    if name.isidentifier() and not keyword.iskeyword(name):
        return name
    safe = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)
    if not safe or safe[0].isdigit() or keyword.iskeyword(safe):
        safe = "c_" + safe
    return safe


def generate_python(registry: SchemaRegistry, module_doc: str = "", table_import: str = "cindertrace.table") -> str:
    """Python source with one Table class per table, so your editor can autocomplete columns.

    ``table_import`` is where Column/Table come from: ``cindertrace.table`` for your own files,
    ``..table`` for modules inside the package (so it can't be loaded as a second copy).
    """
    lines = [
        '"""' + (module_doc or "Generated by cindertrace. Regenerate instead of editing by hand.") + '"""',
        f"from {table_import} import Column, Table",
        "",
    ]
    for table in sorted(registry, key=lambda t: t.__tablename__):
        name = table.__tablename__
        lines += ["", f"class {_py_attr(name)}(Table):"]
        if table.__description__:
            doc = textwrap.fill(table.__description__, 92, initial_indent="    ", subsequent_indent="    ")
            lines.append('    """' + doc.strip() + '"""')
        lines.append(f"    __tablename__ = {name!r}")
        if table.__description__:
            lines.append(f"    __description__ = {table.__description__!r}")
        for column in table.__columns__.values():
            attr = _py_attr(column.name)
            named = "" if attr == column.name else f", name={column.name!r}"
            desc = f", {column.description!r}" if column.description else ""
            lines.append(f"    {attr} = Column({column.kql_type.value!r}{desc}{named})")
    lines += ["", "", "TABLES = [" + ", ".join(_py_attr(t.__tablename__) for t in
                                              sorted(registry, key=lambda t: t.__tablename__)) + "]", ""]
    return "\n".join(lines)
