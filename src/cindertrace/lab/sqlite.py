"""SqliteStore: the lab with its tables in a SQLite file (``sqlite3`` ships with Python).

Everything LabStore does works the same (fake data, snapshots, CSV mapping, views,
scenarios), and the same queries run on it. On top:

* tables persist on disk between runs, and grow past what fits comfortably in JSON;
* existing SQL tables (from other tools) can be mapped to cindertrace names and types
  with ``map_table``;
* leading ``where`` filters are pushed into SQL, so SQLite skips non-matching rows before
  Python sees them. Only conditions whose SQL gives exactly the lab's answer are pushed
  (nulls included); the rest run in Python as usual. ``ResultSet.stats["pushdown"]``
  shows what was pushed.
* ``store.sql("SELECT ...")`` is a raw SQL escape hatch returning a Hearth.

    store = SqliteStore("lab.db")                  # or ":memory:"
    LabStore.fake(rows=5000).copy_into(store)
    rs = LabEngine(store).execute(hunts.bruteforce())
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from ..errors import QueryValidationError, QueryBuildError
from ..expr import (
    Alias, Between, BinaryOp, ColumnRef, FuncCall, InList, Literal, Node,
)
from ..kqltypes import KqlType
from .store import Columns, LabStore, Rows

META = "_cindertrace_columns"
STORE_META = "_cindertrace_store"
UTC = _dt.timezone.utc
_SQL_TYPE = {
    KqlType.string: "TEXT", KqlType.guid: "TEXT", KqlType.datetime: "TEXT", KqlType.dynamic: "TEXT",
    KqlType.long: "INTEGER", KqlType.int: "INTEGER", KqlType.bool: "INTEGER",
    KqlType.real: "REAL", KqlType.decimal: "REAL", KqlType.timespan: "REAL",
}
CONVERSIONS = (None, "iso", "unix", "unix_ms", "json", "bool")


@dataclass
class SqlColumn:
    """How a stored SQL column maps onto a table column."""

    name: str                       # column name as cindertrace sees it
    kql_type: KqlType | None
    sql_column: str                 # column name in SQLite
    conversion: str | None = None   # None = cindertrace's own encoding (managed tables)


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _dt_text(value: _dt.datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def encode(value: Any, kql_type: KqlType | None) -> Any:
    """Python value -> what cindertrace stores in SQLite."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, _dt.datetime):
        return _dt_text(value)
    if isinstance(value, _dt.timedelta):
        return value.total_seconds()
    if isinstance(value, (list, dict)):
        return json.dumps(value, default=str, separators=(",", ":"))
    if kql_type is KqlType.dynamic and isinstance(value, str):
        return json.dumps(value)
    return value


def decode(value: Any, column: SqlColumn) -> Any:
    """SQLite value -> Python value, using the column's type and conversion."""
    if value is None:
        return None
    t, conv = column.kql_type, column.conversion
    try:
        if t is KqlType.datetime:
            if conv in ("unix", "unix_ms") or isinstance(value, (int, float)):
                scale = 1000 if conv == "unix_ms" else 1
                return _dt.datetime.fromtimestamp(float(value) / scale, UTC)
            from ..results import parse_datetime

            return parse_datetime(str(value).replace(" ", "T", 1) if re.match(r"\d{4}-\d\d-\d\d \d", str(value)) else str(value))
        if t is KqlType.bool or conv == "bool":
            if isinstance(value, str):
                return value.strip().lower() in ("1", "true", "yes", "y")
            return bool(value)
        if t is KqlType.dynamic or conv == "json":
            if isinstance(value, str):
                try:
                    return json.loads(value)
                except json.JSONDecodeError:
                    return value
            return value
        if t is KqlType.timespan:
            return _dt.timedelta(seconds=float(value))
        if t in (KqlType.long, KqlType.int) and not isinstance(value, int):
            return int(float(value))
        if t in (KqlType.real, KqlType.decimal) and not isinstance(value, float):
            return float(value)
        if t in (KqlType.string, KqlType.guid) and not isinstance(value, str):
            return str(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return value


class SqliteStore(LabStore):
    """The same lab as LabStore, kept in a SQLite file (or in memory).

    Leading where() filters run inside SQLite when that gives exactly Kusto's answer; the rest runs
    in Python. ``map_table`` exposes existing SQL tables read-only; ``sql()`` runs raw SQL.
    """

    source_name = "lab:sqlite"

    def __init__(self, path: Any = ":memory:", registry: Any = None, now: _dt.datetime | None = None):
        super().__init__(registry=registry, now=now)
        self.path = str(path)
        self.conn = sqlite3.connect(self.path)
        self._json1 = _has_json1(self.conn)
        _register_functions(self.conn)
        self.conn.execute(f"CREATE TABLE IF NOT EXISTS {META} (table_name TEXT, ordinal INTEGER, name TEXT, "
                          "kql_type TEXT, sql_column TEXT, conversion TEXT, sql_table TEXT, managed INTEGER)")
        self.conn.execute(f"CREATE TABLE IF NOT EXISTS {STORE_META} (key TEXT PRIMARY KEY, value TEXT)")
        self.conn.commit()
        self._meta: dict[str, tuple[str, bool, list[SqlColumn]]] = {}
        self._load_meta()
        if now is None:
            stored = self.conn.execute(f"SELECT value FROM {STORE_META} WHERE key='now'").fetchone()
            if stored and stored[0]:
                from ..results import parse_datetime

                self.__dict__["_now"] = parse_datetime(stored[0])
        else:
            self._save_now()

    # The pinned time is saved in the database, so a reopened lab answers ago() the same way.
    @property
    def now(self) -> _dt.datetime | None:
        """The pinned 'now' (saved in the file), or None for the real clock."""
        return self.__dict__.get("_now")

    @now.setter
    def now(self, value: _dt.datetime | None) -> None:
        self.__dict__["_now"] = value
        if "conn" in self.__dict__ and value is not None:
            self._save_now()

    # -- lifecycle -------------------------------------------------------------
    def close(self) -> None:
        """Close the database file."""
        if self.now is not None:
            self._save_now()
        self.conn.close()

    def __enter__(self) -> "SqliteStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _save_now(self) -> None:
        self.conn.execute(f"INSERT OR REPLACE INTO {STORE_META} VALUES ('now', ?)",
                          (self.now.isoformat() if self.now else None,))
        self.conn.commit()

    def _load_meta(self) -> None:
        self._meta.clear()
        rows = self.conn.execute(f"SELECT table_name, ordinal, name, kql_type, sql_column, conversion, sql_table, "
                                 f"managed FROM {META} ORDER BY table_name, ordinal").fetchall()
        for table, _, name, ktype, sqlcol, conv, sql_table, managed in rows:
            entry = self._meta.setdefault(table, (sql_table, bool(managed), []))
            entry[2].append(SqlColumn(name, KqlType.parse(ktype) if ktype else None, sqlcol, conv))

    def _write_meta(self, table: str, sql_table: str, managed: bool, columns: list[SqlColumn]) -> None:
        self.conn.execute(f"DELETE FROM {META} WHERE table_name = ?", (table,))
        self.conn.executemany(
            f"INSERT INTO {META} VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [(table, i, c.name, c.kql_type.value if c.kql_type else None, c.sql_column, c.conversion,
              sql_table, int(managed)) for i, c in enumerate(columns)])
        self.conn.commit()
        self._meta[table] = (sql_table, managed, columns)

    # -- storage primitives ------------------------------------------------------
    def _has(self, name: str) -> bool:
        return name in self._meta

    def _names(self) -> list[str]:
        return list(self._meta)

    def _get_columns(self, name: str) -> Columns:
        return {c.name: c.kql_type for c in self._meta[name][2]}

    def _select(self, name: str, where: str = "", params: Iterable[Any] = ()) -> Rows:
        sql_table, _, cols = self._meta[name]
        select = ", ".join(_q(c.sql_column) for c in cols)
        cur = self.conn.execute(f"SELECT {select} FROM {_q(sql_table)}{where}", list(params))
        return [{c.name: decode(v, c) for c, v in zip(cols, rec)} for rec in cur]

    def _get(self, name: str) -> tuple[Columns, Rows]:
        return self._get_columns(name), self._select(name)

    def _create(self, name: str, columns: Columns) -> None:
        cols = [SqlColumn(n, t, n) for n, t in columns.items()]
        decl = ", ".join(f"{_q(c.sql_column)} {_SQL_TYPE.get(c.kql_type, '')}".strip() for c in cols) or '"_empty" TEXT'
        self.conn.execute(f"DROP TABLE IF EXISTS {_q(name)}")
        self.conn.execute(f"CREATE TABLE {_q(name)} ({decl})")
        self._write_meta(name, name, True, cols)

    def _append(self, name: str, rows: Rows) -> None:
        sql_table, managed, cols = self._meta[name]
        if not managed:
            raise QueryValidationError(f"{name} is mapped from an existing SQL table; insert into it with SQL")
        if not rows:
            return
        marks = ", ".join("?" for _ in cols)
        self.conn.executemany(
            f"INSERT INTO {_q(sql_table)} ({', '.join(_q(c.sql_column) for c in cols)}) VALUES ({marks})",
            [[encode(r.get(c.name), c.kql_type) for c in cols] for r in rows])
        self.conn.commit()

    def _set_types(self, name: str, columns: Columns) -> None:
        sql_table, managed, cols = self._meta[name]
        for c in cols:
            if c.name in columns:
                c.kql_type = columns[c.name]
        self._write_meta(name, sql_table, managed, cols)

    def _remove(self, name: str) -> None:
        sql_table, managed, _ = self._meta.pop(name)
        if managed:
            self.conn.execute(f"DROP TABLE IF EXISTS {_q(sql_table)}")
        self.conn.execute(f"DELETE FROM {META} WHERE table_name = ?", (name,))
        self.conn.commit()

    def _row_count(self, name: str) -> int:
        sql_table = self._meta[name][0]
        return self.conn.execute(f"SELECT COUNT(*) FROM {_q(sql_table)}").fetchone()[0]

    # -- mapping existing SQL tables -------------------------------------------------
    def sql_tables(self) -> list[str]:
        """Tables and views in the SQLite file that cindertrace doesn't manage."""
        rows = self.conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view') "
                                 "AND name NOT LIKE 'sqlite_%' AND name NOT IN (?, ?)", (META, STORE_META)).fetchall()
        managed = {t for t, (_, m, _) in self._meta.items() if m}
        return sorted(r[0] for r in rows if r[0] not in managed)

    def map_table(self, sql_table: str, name: str | None = None,
                  columns: Mapping[str, str | tuple[str, Any] | tuple[str, Any, str]] | None = None,
                  *, types: Mapping[str, Any] | None = None, conversions: Mapping[str, str] | None = None) -> None:
        """Expose an existing SQL table or view under a cindertrace table name.

        ``columns``: {cindertrace_name: sql_column} or {name: (sql_column, type[, conversion])}.
        Without it every SQL column is mapped under its own name, typed from the declared SQL type
        or from the registry if ``name`` is a known table. ``conversions``: "iso", "unix",
        "unix_ms", "json" or "bool" for columns stored in other formats.
        """
        info = self.conn.execute(f"PRAGMA table_info({_q(sql_table)})").fetchall()
        if not info:
            raise QueryValidationError(f"SQLite has no table or view {sql_table!r}")
        sql_cols = {row[1]: (row[2] or "").upper() for row in info}
        target = name or sql_table
        known = self._registry_schema(target) or {}
        types = {k: KqlType.parse(v) for k, v in (types or {}).items()}
        conversions = dict(conversions or {})
        cols: list[SqlColumn] = []
        if columns is None:
            items: list[tuple[str, Any]] = [(c, c) for c in sql_cols]
        else:
            items = list(columns.items())
        for kql_name, spec in items:
            if isinstance(spec, tuple):
                sql_col, ktype, *conv = (*spec,)
                ktype = KqlType.parse(ktype) if ktype else None
                conv_name = conv[0] if conv else conversions.get(kql_name)
            else:
                sql_col, ktype, conv_name = spec, None, conversions.get(kql_name)
            if sql_col not in sql_cols:
                raise QueryValidationError(f"{sql_table} has no column {sql_col!r}. Columns: {', '.join(sql_cols)}")
            if conv_name not in CONVERSIONS:
                raise QueryBuildError(f"Unknown conversion {conv_name!r}; use one of {CONVERSIONS[1:]}")
            ktype = ktype or types.get(kql_name) or known.get(kql_name) or _from_sql_decl(sql_cols[sql_col])
            cols.append(SqlColumn(kql_name, ktype, sql_col, conv_name or ("iso" if ktype is KqlType.datetime else None)))
        self._views.pop(target, None)
        self._write_meta(target, sql_table, False, cols)

    def unmap_table(self, name: str) -> None:
        """Forget a mapping made with map_table (the SQL table is untouched)."""
        if name in self._meta and not self._meta[name][1]:
            self._remove(name)

    # -- raw SQL -------------------------------------------------------------------
    def sql(self, statement: str, params: Iterable[Any] = ()) -> Any:
        """Run SQL directly. SELECTs come back as a Hearth; other statements are committed."""
        from ..hearth import Hearth

        cur = self.conn.execute(statement, list(params))
        if cur.description is None:
            self.conn.commit()
            self._load_meta()
            return None
        names = [d[0] for d in cur.description]
        return Hearth(names, [dict(zip(names, rec)) for rec in cur.fetchall()])

    def explain(self, name: str, condition: Any, const: Callable[[Node], Any] | None = None) -> str:
        """The SQL a where-condition on ``name`` would push down, and what stays in Python."""
        plan = self._plan(name, condition, const or _literal_only)
        if plan is None:
            return "nothing pushed down"
        where, params, leftover = plan
        out = f"SQL:{where or ' (none)'}  params={params}"
        out += f"\nPython: {leftover.render()}" if leftover is not None else "\nPython: (nothing)"
        return out

    # -- pushdown ----------------------------------------------------------------------
    def read_filtered(self, name: str, condition: Node, const: Callable[[Node], Any]) -> Any:
        """(columns, rows, leftover_condition, sql) with the translatable part done in SQL, or None."""
        if name in self._views or name not in self._meta:
            return None
        plan = self._plan(name, condition, const)
        if plan is None:
            return None
        where, params, leftover = plan
        if not where:
            return None
        return self._get_columns(name), self._select(name, where, params), leftover, where

    def _plan(self, name: str, condition: Node, const: Callable[[Node], Any]) -> Any:
        if name not in self._meta:
            return None
        _, managed, cols = self._meta[name]
        by_name = {c.name: c for c in cols}
        translator = _Translator(by_name, managed, const, self._json1)
        pushed, params, kept = [], [], []
        for conjunct in _conjuncts(condition):
            sql = translator.atom(conjunct)
            if sql is None:
                kept.append(conjunct)
            else:
                pushed.append(sql[0])
                params.extend(sql[1])
        leftover = None
        for k in kept:
            leftover = k if leftover is None else BinaryOp("and", leftover, k)
        where = (" WHERE " + " AND ".join(f"({p})" for p in pushed)) if pushed else ""
        return where, params, leftover

    def __repr__(self) -> str:
        return f"<SqliteStore {self.path} {len(self._meta)} tables, {len(self._views)} views>"


# ---------------------------------------------------------------------------
# Translating conditions to SQL (only where the result is identical to the lab's)
# ---------------------------------------------------------------------------
def _conjuncts(node: Node) -> list[Node]:
    if isinstance(node, BinaryOp) and node.op == "and":
        return _conjuncts(node.left) + _conjuncts(node.right)
    return [node]


class _NotConstant(Exception):
    pass


def _literal_only(node: Node) -> Any:
    if isinstance(node, Literal):
        return node.value
    raise _NotConstant()


_STRING_TYPES = (KqlType.string, KqlType.guid)
_NUMERIC = (KqlType.long, KqlType.int, KqlType.real, KqlType.decimal)


class _Translator:
    def __init__(self, columns: dict[str, SqlColumn], managed: bool, const: Callable[[Node], Any], json1: bool):
        self.columns = columns
        self.managed = managed
        self.const = const
        self.json1 = json1

    # A column we can compare natively: cindertrace-encoded, or a mapped plain column.
    def column(self, node: Node) -> SqlColumn | None:
        if not isinstance(node, ColumnRef) or isinstance(node, Alias):
            return None
        col = self.columns.get(node.name)
        if col is None:
            return None
        if self.managed:
            return col
        if col.conversion is None and col.kql_type in (*_STRING_TYPES, *_NUMERIC):
            return col
        return None

    def value(self, node: Node) -> Any:
        from ..query import Query, TabularLet

        if isinstance(node, (Query, TabularLet)):  # in (subquery): its first column, evaluated once
            try:
                return self.const(node)
            except Exception:  # noqa: BLE001
                raise _NotConstant() from None
        if any(isinstance(n, ColumnRef) for n in node.walk()):
            raise _NotConstant()
        if any(isinstance(n, (Query, TabularLet)) for n in node.walk()):
            raise _NotConstant()
        try:
            return self.const(node)
        except _NotConstant:
            raise
        except Exception:  # noqa: BLE001 - anything we can't evaluate stays in Python
            raise _NotConstant() from None

    def param(self, col: SqlColumn, value: Any) -> Any:
        """Encode a constant for comparison with ``col``, or raise when types don't line up exactly."""
        t = col.kql_type
        if value is None:
            raise _NotConstant()
        if t in _STRING_TYPES and isinstance(value, str):
            return value
        if t in _NUMERIC and isinstance(value, (int, float)) and not isinstance(value, bool):
            return value
        if t is KqlType.bool and isinstance(value, bool):
            return int(value)
        if t is KqlType.datetime and isinstance(value, _dt.datetime):
            return _dt_text(value)
        if t is KqlType.timespan and isinstance(value, _dt.timedelta):
            return value.total_seconds()
        raise _NotConstant()

    def atom(self, node: Node) -> tuple[str, list[Any]] | None:
        try:
            return self._atom(node)
        except _NotConstant:
            return None

    def _atom(self, node: Node) -> tuple[str, list[Any]] | None:
        if isinstance(node, BinaryOp):
            if node.op in ("and", "or"):
                left = self.atom(node.left)
                right = self.atom(node.right)
                if left is None or right is None:
                    return None
                op = node.op.upper()
                return f"(COALESCE({left[0]}, 0) {op} COALESCE({right[0]}, 0))", left[1] + right[1]
            col = self.column(node.left)
            other = node.right
            op = node.op
            if col is None and node.op in ("==", "!=", "<", "<=", ">", ">="):
                col = self.column(node.right)
                other = node.left
                op = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(op, op)
            if col is None:
                return None
            c = _q(col.sql_column)
            value = self.value(other)
            if op in ("==", "!="):
                return f"COALESCE({c} {'=' if op == '==' else '!='} ?, 0)", [self.param(col, value)]
            if op in ("<", "<=", ">", ">="):
                return f"{c} {op} ?", [self.param(col, value)]
            if col.kql_type not in _STRING_TYPES or not isinstance(value, str):
                return None
            if op == "=~":
                return f"COALESCE(ct_lower({c}) = ?, 0)", [value.lower()]
            if op == "!~":
                return f"COALESCE(ct_lower({c}) != ?, 1)", [value.lower()]
            # has / contains / startswith / ... / matches regex: the lab's own function, in SQL
            return f"ct_binary(?, {c}, ?)", [op, value]
        if isinstance(node, InList):
            col = self.column(node.left)
            if col is None:
                return None
            values: list[Any] = []
            for v in node.values:
                got = self.value(v)
                values.extend(got if isinstance(got, list) else [got])
            if not values or len(values) > 100_000:
                return None
            c = _q(col.sql_column)
            if node.op in ("has_any", "has_all"):
                if col.kql_type not in _STRING_TYPES or not all(isinstance(v, str) for v in values):
                    return None
                return f"ct_has_list({c}, ?, ?)", [json.dumps(values), int(node.op == "has_all")]
            ci = node.op.endswith("~")
            negate = node.op.startswith("!")
            if ci:
                if col.kql_type not in _STRING_TYPES or not all(isinstance(v, str) for v in values):
                    return None
                params = [v.lower() for v in values]
                target = f"ct_lower({c})"
            else:
                params = [self.param(col, v) for v in values]
                target = c
            if self.json1:
                members = "(SELECT value FROM json_each(?))"
                bound = [json.dumps(params)]
            elif len(params) <= 900:
                members = "(" + ", ".join("?" for _ in params) + ")"
                bound = params
            else:
                return None
            if negate:
                return f"COALESCE({target} NOT IN {members}, 1)", bound
            return f"COALESCE({target} IN {members}, 0)", bound
        if isinstance(node, Between):
            col = self.column(node.expr)
            if col is None:
                return None
            low, high = self.value(node.low), self.value(node.high)
            if isinstance(low, _dt.datetime) and isinstance(high, _dt.timedelta):
                high = low + high
            op = "NOT BETWEEN" if node.negate else "BETWEEN"
            return f"{_q(col.sql_column)} {op} ? AND ?", [self.param(col, low), self.param(col, high)]
        if isinstance(node, FuncCall):
            if node.name == "not" and len(node.args) == 1:
                inner = self.atom(node.args[0])
                return None if inner is None else (f"NOT ({inner[0]})", inner[1])
            if node.name in ("isnull", "isnotnull", "isempty", "isnotempty") and len(node.args) == 1:
                col = self.column(node.args[0])
                if col is None:
                    return None
                c = _q(col.sql_column)
                return {
                    "isnull": (f"{c} IS NULL", []),
                    "isnotnull": (f"{c} IS NOT NULL", []),
                    "isempty": (f"({c} IS NULL OR {c} = '')", []),
                    "isnotempty": (f"({c} IS NOT NULL AND {c} != '')", []),
                }[node.name]
        return None


def _register_functions(conn: sqlite3.Connection) -> None:
    from ..engine.local import _has, _to_str, binary_value

    def ct_lower(v: Any) -> Any:
        return None if v is None else _to_str(v).lower()

    def ct_binary(op: str, a: Any, b: Any) -> Any:
        result = binary_value(op, a, b)
        return None if result is None else int(bool(result))

    def ct_has_list(text: Any, terms_json: str, all_terms: int) -> int:
        if text is None:
            return 0
        hits = [_has(_to_str(text), _to_str(t), False) for t in json.loads(terms_json)]
        return int(all(hits) if all_terms else any(hits))

    conn.create_function("ct_lower", 1, ct_lower, deterministic=True)
    conn.create_function("ct_binary", 3, ct_binary, deterministic=True)
    conn.create_function("ct_has_list", 3, ct_has_list, deterministic=True)


def _has_json1(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("SELECT value FROM json_each('[1]')").fetchall()
        return True
    except sqlite3.OperationalError:
        return False


def _from_sql_decl(decl: str) -> KqlType | None:
    d = decl.upper()
    if "INT" in d:
        return KqlType.long
    if any(x in d for x in ("REAL", "FLOA", "DOUB", "NUMERIC", "DECIMAL")):
        return KqlType.real
    if "BOOL" in d:
        return KqlType.bool
    if "DATE" in d or "TIME" in d:
        return KqlType.datetime
    if "JSON" in d:
        return KqlType.dynamic
    if any(x in d for x in ("CHAR", "CLOB", "TEXT")) or d == "":
        return KqlType.string
    return None
