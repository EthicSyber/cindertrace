"""LabEngine: runs queries in-process against a LabStore (fake or snapshotted data).

It interprets the same tree the DSL renders, so a hunt that works here should work in
your tenant. It covers the operators and functions threat hunting uses most; anything
else raises LabUnsupportedError naming the missing piece.

Semantics follow Kusto where it matters for hunting: ``has`` matches whole terms,
string operators are case-insensitive unless ``_cs``, ``==`` is case-sensitive,
long/long division truncates, comparisons with null are false, join's right-side
duplicate columns get a ``1`` suffix, ``innerunique`` de-duplicates the left side.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import json
import math
import random
import re
from typing import Any, Callable, Iterable, Sequence

from ..errors import QueryValidationError, LabUnsupportedError
from ..expr import (
    STAR, Alias, Between, BinaryOp, ColumnRef, Expr, FuncCall, Index, InList, JoinSideRef,
    Literal, MultiAlias, Node, Raw, SortKey, Star, UnaryMinus, infer_name,
    percentile_columns,
)
from ..kqltypes import KqlType, infer_type
from ..operators import (
    As, ColumnListOp, Count, Distinct, Evaluate, Extend, Find, Join, Keyword, MakeSeries, MvApply,
    MvExpand, Operator, Parse, Partition, Project, ProjectRename, RawOperator, Render,
    SampleDistinct, Search, Serialize, Sort, Summarize, Take, Top, TopHitters, TopNested, Union,
    Where,
)
from ..query import (
    Datatable, ExternalData, PrintSource, Query, RangeSource, RawSource, ScalarLet, TableSource,
    TabularLet, UdfCall, UdfSource, as_query,
)
from ..results import ResultSet, coerce_value
from ..validate import merge_join_columns

UTC = _dt.timezone.utc
EPOCH = _dt.datetime(1970, 1, 1, tzinfo=UTC)


class Frame:
    """Columns (ordered name -> type) plus rows (dicts)."""

    __slots__ = ("columns", "rows", "name")

    def __init__(self, columns: dict[str, KqlType | None], rows: list[dict[str, Any]], name: str = ""):
        self.columns = columns
        self.rows = rows
        self.name = name

    def copy_rows(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.rows]


class _Pick(Node):
    """One output of a multi-assignment, (A, B) = f(...)."""

    def __init__(self, multi: MultiAlias, index: int):
        self.multi = multi
        self.index = index
        self.kql_type = KqlType.dynamic

    def children(self):
        return (self.multi.expr,)


WINDOW_FUNCTIONS = {"row_window_session", "row_cumsum", "row_rank_dense", "row_rank_min"}


class _Env:
    """Per-row evaluation state: the row, its neighbours (window functions), and overrides."""

    __slots__ = ("row", "rows", "index", "overrides")

    def __init__(self, row: dict[str, Any], rows: Sequence[dict[str, Any]] = (), index: int = 0,
                 overrides: dict[int, Any] | None = None):
        self.row = row
        self.rows = rows
        self.index = index
        self.overrides = overrides


class LabEngine:
    """Execute queries locally.

    ``now`` pins ``ago()``/``now()`` so results are reproducible (defaults to the
    store's ``now`` if it has one, else the real clock). ``seed`` drives ``sample``.
    """

    name = "lab"

    def __init__(self, store: Any = None, *, now: _dt.datetime | None = None, seed: int = 0):
        from ..lab.store import LabStore

        self.store = store if store is not None else LabStore()
        pinned = now or getattr(self.store, "now", None)
        self.now = _aware(pinned) if pinned else None
        self.seed = seed

    # -- public --------------------------------------------------------------
    def execute(self, query: Any, **_: Any) -> ResultSet:
        """Run a query on the store's data with Kusto's rules and return a ResultSet."""
        q = as_query(query)
        run = _Run(self)
        frame = run.query(q)
        stats = {"pushdown": run.pushdowns} if run.pushdowns else {}
        rows = frame.rows
        if any(t is KqlType.dynamic for t in frame.columns.values()):
            dyn = [c for c, t in frame.columns.items() if t is KqlType.dynamic]
            rows = [{**r, **{c: _as_returned(r.get(c)) for c in dyn}} for r in rows]
        return ResultSet(frame.columns, rows, query=q.render(), source=getattr(self.store, "source_name", "lab"),
                         visualization=run.visualization, stats=stats)

    def explain(self, query: Any) -> str:
        """Text showing what each step does and what was pushed down to SQLite."""
        return as_query(query).kql()


class _Run:
    def __init__(self, engine: LabEngine):
        self.engine = engine
        self.store = engine.store
        self.now = engine.now or _dt.datetime.now(UTC)
        self.rng = random.Random(engine.seed)
        self.let_cache: dict[Any, Any] = {}
        self.named: dict[str, Frame] = {}
        self.visualization: Any = None
        self.bound: list[dict[str, Any]] = []  # parameters of the let-function being evaluated
        self.window_cache: dict[Any, list[Any]] = {}
        self.pushdowns: list[str] = []

    # ======================================================================
    # Tabular
    # ======================================================================
    def query(self, q: Query) -> Frame:
        ops = list(q.ops)
        frame = self.pushdown(q.source, ops)
        if frame is None:
            frame = self.source(q.source)
        for op in ops:
            frame = self.op(op, frame)
        return frame

    def pushdown(self, src: Any, ops: list[Operator]) -> Frame | None:
        """Let stores that can filter (SqliteStore) handle the leading where()s. Mutates ``ops``."""
        reader = getattr(self.store, "read_filtered", None)
        if reader is None or not isinstance(src, TableSource) or src.name in self.named:
            return None
        n = 0
        while n < len(ops) and isinstance(ops[n], Where):
            n += 1
        if n == 0:
            return None
        condition = ops[0].condition
        for w in ops[1:n]:
            condition = BinaryOp("and", condition, w.condition)
        result = reader(src.name, condition, self.constant)
        if result is None:
            return None
        cols, rows, leftover, sql = result
        self.pushdowns.append(f"{src.name}:{sql}")
        del ops[:n]
        frame = Frame(dict(cols), rows, src.name)
        if leftover is not None:
            frame = self.op(Where([leftover]), frame)
        return frame

    def constant(self, node: Node) -> Any:
        """Value of a row-independent expression (or a subquery's first column) for pushdown."""
        if isinstance(node, (Query, TabularLet)):
            key = ("in", id(node))
            if key not in self.let_cache:
                fr = self.query(node) if isinstance(node, Query) else self.source(node)
                first = next(iter(fr.columns), None)
                self.let_cache[key] = [r.get(first) for r in fr.rows] if first else []
            return list(self.let_cache[key])
        return self.ev(node, _Env({}))

    def source(self, src: Any) -> Frame:
        if isinstance(src, TableSource):
            if src.name in self.named:
                f = self.named[src.name]
                return Frame(dict(f.columns), f.copy_rows(), src.name)
            columns, rows = self.store.read(src.name)
            return Frame(dict(columns), [dict(r) for r in rows], src.name)
        if isinstance(src, TabularLet):
            key = id(src)
            if key not in self.let_cache:
                self.let_cache[key] = self.query(src.value)
            f = self.let_cache[key]
            return Frame(dict(f.columns), f.copy_rows(), src.name)
        if isinstance(src, Datatable):
            rows = [{k: _normalize(v, src.columns[k]) for k, v in r.items()} for r in src.rows]
            return Frame(dict(src.columns), rows, "datatable")
        if isinstance(src, RangeSource):
            return self.range(src)
        if isinstance(src, PrintSource):
            row: dict[str, Any] = {}
            cols: dict[str, Any] = {}
            for i, item in enumerate(src.items, start=1):
                name = infer_name(item, i)
                row[name] = self.ev(item, _Env(row))
                cols[name] = getattr(item, "kql_type", None) or infer_type(row[name])
            return Frame(cols, [row], "print")
        if isinstance(src, Union):
            return self.union(src.tables, src.withsource, None)
        if isinstance(src, Search):
            return self.search_source(src)
        if isinstance(src, Find):
            return self.find(src)
        if isinstance(src, ExternalData):
            return self.external(src)
        if isinstance(src, UdfSource):
            values = {p: self.ev(a, _Env({})) for p, a in zip(src.func.params, src.args)}
            self.bound.append(values)
            try:
                return self.query(src.func.value)
            finally:
                self.bound.pop()
        if isinstance(src, RawSource):
            raise LabUnsupportedError("Raw query text can't run in the lab; build it with the DSL.")
        raise LabUnsupportedError(f"Source {type(src).__name__} isn't supported in the lab")

    def range(self, src: RangeSource) -> Frame:
        start = self.ev(src.start, _Env({}))
        stop = self.ev(src.stop, _Env({}))
        step = self.ev(src.step, _Env({}))
        values = []
        v = start
        guard = 0
        while (v <= stop) and guard < 1_000_000:
            values.append(v)
            v = v + step
            guard += 1
        t = infer_type(start)
        return Frame({src.column: t}, [{src.column: x} for x in values], "range")

    def op(self, op: Operator, f: Frame) -> Frame:
        if isinstance(op, Where):
            rows = [r for i, r in enumerate(f.rows) if _truthy(self.ev(op.condition, _Env(r, f.rows, i)))]
            return Frame(f.columns, rows, f.name)
        if isinstance(op, (Extend, Serialize)):
            return self.assign(op.items, f, keep=True)
        if isinstance(op, Project):
            return self.assign(op.items, f, keep=False)
        if isinstance(op, ColumnListOp):
            return self.column_list(op, f)
        if isinstance(op, ProjectRename):
            mapping = {old: new for new, old in op.renames.items()}
            for old in mapping:
                self.need(f, old)
            cols = {mapping.get(k, k): v for k, v in f.columns.items()}
            rows = [{mapping.get(k, k): v for k, v in r.items()} for r in f.rows]
            return Frame(cols, rows, f.name)
        if isinstance(op, Summarize):
            return self.summarize(op, f)
        if isinstance(op, Sort):
            return Frame(f.columns, self.sorted(f.rows, op.keys), f.name)
        if isinstance(op, Top):
            return Frame(f.columns, self.sorted(f.rows, [op.key])[: op.n], f.name)
        if isinstance(op, Take):
            if op.keyword == "sample":
                rows = list(f.rows)
                self.rng.shuffle(rows)
                return Frame(f.columns, rows[: op.n], f.name)
            return Frame(f.columns, f.rows[: op.n], f.name)
        if isinstance(op, Count):
            return Frame({"Count": KqlType.long}, [{"Count": len(f.rows)}])
        if isinstance(op, Distinct):
            return self.distinct(op, f)
        if isinstance(op, Keyword) and op.text == "getschema":
            rows = [{"ColumnName": c, "ColumnOrdinal": i, "DataType": _dotnet(t), "ColumnType": (t or KqlType.dynamic).value}
                    for i, (c, t) in enumerate(f.columns.items())]
            return Frame({"ColumnName": KqlType.string, "ColumnOrdinal": KqlType.int,
                          "DataType": KqlType.string, "ColumnType": KqlType.string}, rows)
        if isinstance(op, Join):
            return self.join(op, f)
        if isinstance(op, Union):
            return self.union(op.tables, op.withsource, f)
        if isinstance(op, MvExpand):
            return self.mv_expand(op, f)
        if isinstance(op, Parse):
            return self.parse(op, f)
        if isinstance(op, MakeSeries):
            return self.make_series(op, f)
        if isinstance(op, Render):
            self.visualization = {"type": op.visualization, **op.props}
            return f
        if isinstance(op, MvApply):
            return self.mv_apply(op, f)
        if isinstance(op, Partition):
            return self.partition(op, f)
        if isinstance(op, TopNested):
            return self.top_nested(op, f)
        if isinstance(op, SampleDistinct):
            values: list[Any] = []
            seen: set[str] = set()
            for r in f.rows:
                v = self.ev(op.column, _Env(r))
                k = _hashable(v)
                if k not in seen:
                    seen.add(k)
                    values.append(v)
            self.rng.shuffle(values)
            name = infer_name(op.column, 1, grouping=True)
            return Frame({name: f.columns.get(name)}, [{name: v} for v in values[: op.n]], f.name)
        if isinstance(op, Search):
            rows = [r for r in f.rows if self.search_match(op, r)]
            return Frame(f.columns, rows, f.name)
        if isinstance(op, Evaluate):
            return self.evaluate(op, f)
        if isinstance(op, TopHitters):
            groups: dict[str, list[Any]] = {}
            for r in f.rows:
                v = self.ev(op.of, _Env(r))
                w = self.ev(op.by, _Env(r)) if op.by is not None else 1
                entry = groups.setdefault(_hashable(v), [v, 0])
                entry[1] += w or 0
            ranked = sorted(groups.values(), key=lambda e: e[1], reverse=True)[: op.n]
            name = infer_name(op.of, 1, grouping=True)
            metric = f"sum_{infer_name(op.by, 1, grouping=True)}" if op.by is not None else "approximate_count_" + name
            return Frame({name: f.columns.get(name), metric: KqlType.long},
                         [{name: v, metric: c} for v, c in ranked], f.name)
        if isinstance(op, As):
            self.named[op.alias] = f
            return f
        if isinstance(op, RawOperator):
            raise LabUnsupportedError(f"Raw operator can't run in the lab: {op.text!r}")
        raise LabUnsupportedError(f"Operator {op.render()!r} isn't supported in the lab yet")

    def need(self, f: Frame, name: str) -> None:
        if name not in f.columns:
            raise QueryValidationError(f"Column {name!r} not found. Available: {', '.join(f.columns)}")

    def assign(self, items: list[Node], f: Frame, keep: bool) -> Frame:
        cols: dict[str, Any] = dict(f.columns) if keep else {}
        names: list[tuple[str, Node | None]] = []
        for n, item in enumerate(items, start=1):
            if item is STAR or isinstance(item, Star):
                for c in f.columns:
                    names.append((c, None))
                    cols[c] = f.columns[c]
                continue
            if isinstance(item, ColumnRef) and not keep:
                self.need(f, item.name)
            if isinstance(item, MultiAlias):
                for i, sub in enumerate(item.names):
                    names.append((sub, _Pick(item, i)))
                continue
            names.append((infer_name(item, n), item))
        out_rows = []
        for i, r in enumerate(f.rows):
            new = dict(r) if keep else {}
            env = _Env(new if keep else dict(r), f.rows, i)
            if not keep:
                env.row = dict(r)
            for name, item in names:
                if item is None:
                    new[name] = r.get(name)
                else:
                    value = self.ev(item, env)
                    new[name] = value
                    if keep:
                        env.row[name] = value  # visible to later items in the same extend
            out_rows.append(new)
        for name, item in names:
            if item is not None:
                t = getattr(item, "kql_type", None)
                if isinstance(item, ColumnRef) and item.name in f.columns:
                    t = f.columns[item.name]
                if t is None:
                    t = next((infer_type(r[name]) for r in out_rows if r.get(name) is not None), None)
                cols[name] = t
        if not keep:
            cols = {name: cols[name] for name, _ in names}
        return Frame(cols, out_rows, f.name)

    def column_list(self, op: ColumnListOp, f: Frame) -> Frame:
        for p in op.patterns:
            if "*" not in p:
                self.need(f, p)
        if op.keyword == "project-away":
            keep = [c for c in f.columns if not op.matches(c)]
        elif op.keyword == "project-keep":
            keep = [c for c in f.columns if op.matches(c)]
        else:
            first = [c for p in op.patterns for c in f.columns if c == p or ("*" in p and op.matches(c))]
            first = list(dict.fromkeys(first))
            keep = first + [c for c in f.columns if c not in first]
        return Frame({c: f.columns[c] for c in keep}, [{c: r.get(c) for c in keep} for r in f.rows], f.name)

    def distinct(self, op: Distinct, f: Frame) -> Frame:
        if (len(op.columns) == 1 and op.columns[0] is STAR):
            items = [(c, ColumnRef(c)) for c in f.columns]
        else:
            items = [(infer_name(c, n, grouping=True), c) for n, c in enumerate(op.columns, start=1)]
        seen: set[str] = set()
        rows = []
        for r in f.rows:
            new = {name: self.ev(node, _Env(r)) for name, node in items}
            key = _hashable(list(new.values()))
            if key not in seen:
                seen.add(key)
                rows.append(new)
        cols = {name: f.columns.get(name) if isinstance(node, ColumnRef) else getattr(node, "kql_type", None)
                for name, node in items}
        return Frame(cols, rows, f.name)

    # -- summarize -----------------------------------------------------------
    def summarize(self, op: Summarize, f: Frame) -> Frame:
        by = [(infer_name(b, n, grouping=True), b) for n, b in enumerate(op.by, start=1)]
        groups: dict[str, tuple[list[Any], list[dict[str, Any]]]] = {}
        for r in f.rows:
            values = [self.ev(b, _Env(r)) for _, b in by]
            key = _hashable(values)
            if key not in groups:
                groups[key] = (values, [])
            groups[key][1].append(r)
        if not by and not groups:
            groups[""] = ([], [])  # summarize with no by over zero rows still returns one row
        cols: dict[str, Any] = {}
        for name, b in by:
            cols[name] = f.columns.get(b.name) if isinstance(b, ColumnRef) else (
                f.columns.get(getattr(b.args[0], "name", "")) if isinstance(b, FuncCall) and b.name == "bin" and b.args
                else getattr(b, "kql_type", None))
        out_rows = []
        for values, rows in groups.values():
            out = {name: v for (name, _), v in zip(by, values)}
            for n, agg in enumerate(op.aggs, start=1):
                inner = agg.expr if isinstance(agg, Alias) else agg
                if isinstance(inner, FuncCall) and inner.name in ("arg_max", "arg_min") and not isinstance(agg, Alias):
                    out.update(self.arg_extreme(inner, rows, f, set(out)))
                elif isinstance(inner, FuncCall) and inner.name == "percentilesw" and not isinstance(agg, Alias):
                    pairs = self.weighted(inner, rows)
                    for name, p_node in percentile_columns(inner):
                        out[name] = _weighted_percentile(pairs, self.ev(p_node, _Env({})))
                elif isinstance(inner, FuncCall) and inner.name == "percentiles" and not isinstance(agg, Alias):
                    vals = sorted(v for v in (self.ev(inner.args[0], _Env(r)) for r in rows) if v is not None)
                    for name, p_node in percentile_columns(inner):
                        out[name] = _percentile(vals, self.ev(p_node, _Env({})))
                else:
                    out[infer_name(agg, n)] = self.agg_expr(inner, rows)
            out_rows.append(out)
        if out_rows:
            for name in out_rows[0]:
                if name not in cols:
                    sample = next((r[name] for r in out_rows if r.get(name) is not None), None)
                    cols[name] = infer_type(sample) if sample is not None else f.columns.get(name)
        else:
            for n, agg in enumerate(op.aggs, start=1):
                cols[infer_name(agg, n)] = getattr(agg, "kql_type", None)
        return Frame(cols, out_rows, f.name)

    def arg_extreme(self, call: FuncCall, rows: list[dict[str, Any]], f: Frame, taken: set[str]) -> dict[str, Any]:
        target = call.args[0]
        best_row, best = None, None
        for r in rows:
            v = self.ev(target, _Env(r))
            if v is None:
                continue
            if best is None or (v > best if call.name == "arg_max" else v < best):
                best, best_row = v, r
        out = {infer_name(target, 1, grouping=True): best}
        for a in call.args[1:]:
            if a is STAR or isinstance(a, Star):
                for c in f.columns:
                    if c not in taken and c not in out:
                        out[c] = best_row.get(c) if best_row else None
            else:
                out[infer_name(a, 1, grouping=True)] = self.ev(a, _Env(best_row)) if best_row else None
        return out

    def weighted(self, call: FuncCall, rows: list[dict[str, Any]]) -> list[tuple[Any, int]]:
        """(value, weight) pairs for the weighted percentiles, sorted by value."""
        pairs = []
        for r in rows:
            v, w = self.ev(call.args[0], _Env(r)), self.ev(call.args[1], _Env(r))
            if v is None:
                continue
            if not isinstance(w, int) or isinstance(w, bool) or w < 1:
                raise LabUnsupportedError(f"{call.name}() needs whole-number weights of 1 or more in the lab; got {w!r}")
            pairs.append((v, w))
        return sorted(pairs, key=lambda vw: vw[0])

    def agg_expr(self, node: Node, rows: list[dict[str, Any]]) -> Any:
        """Evaluate an expression containing aggregates over a group of rows."""
        overrides: dict[int, Any] = {}
        for sub in node.walk():
            if isinstance(sub, FuncCall) and sub.is_aggregate:
                overrides[id(sub)] = self.aggregate(sub, rows)
        if isinstance(node, FuncCall) and id(node) in overrides:
            return overrides[id(node)]
        first = rows[0] if rows else {}
        return self.ev(node, _Env(first, overrides=overrides))

    def aggregate(self, call: FuncCall, rows: list[dict[str, Any]]) -> Any:
        name, args = call.name, call.args

        def values(i: int = 0) -> list[Any]:
            return [self.ev(args[i], _Env(r)) for r in rows]

        def where(i: int) -> list[dict[str, Any]]:
            return [r for r in rows if _truthy(self.ev(args[i], _Env(r)))]

        def non_null(vals: Iterable[Any]) -> list[Any]:
            return [v for v in vals if v is not None and v != ""]

        if name == "count":
            return len(rows) if not args else len([v for v in values() if v is not None])
        if name == "countif":
            return len(where(0))
        if name in ("dcount", "count_distinct"):
            return len({_hashable(v) for v in values() if v is not None})  # "" counts, as in Kusto
        if name in ("dcountif", "count_distinctif"):
            sub = where(1)
            return len({_hashable(self.ev(args[0], _Env(r))) for r in sub} - {_hashable(None)})
        if name == "sum":
            vals = non_null(values())
            return _sum(vals)
        if name == "sumif":
            return _sum(non_null(self.ev(args[0], _Env(r)) for r in where(1)))
        if name in ("avg", "avgif"):
            src = rows if name == "avg" else where(1)
            vals = non_null(self.ev(args[0], _Env(r)) for r in src)
            return (_sum(vals) / len(vals)) if vals else None
        if name in ("min", "max", "minif", "maxif"):
            src = rows if name in ("min", "max") else where(1)
            vals = [v for v in (self.ev(args[0], _Env(r)) for r in src) if v is not None]
            if not vals:
                return None
            return min(vals) if name.startswith("min") else max(vals)
        if name in ("make_set", "make_set_if", "make_list", "make_list_if"):
            is_if = name.endswith("_if")
            src = where(1) if is_if else rows
            limit_idx = 2 if is_if else 1
            limit = self.ev(args[limit_idx], _Env({})) if len(args) > limit_idx else 1_048_576
            out: list[Any] = []
            seen: set[str] = set()
            for r in src:
                v = self.ev(args[0], _Env(r))
                if v is None:
                    continue  # nulls are skipped; "" is kept, as in Kusto
                if name.startswith("make_set"):
                    k = _hashable(v)
                    if k in seen:
                        continue
                    seen.add(k)
                out.append(v)
                if len(out) >= limit:
                    break
            return out
        if name in ("make_bag", "make_bag_if"):
            bag: dict[str, Any] = {}
            for r in (where(1) if name.endswith("_if") else rows):
                v = _as_dynamic(self.ev(args[0], _Env(r)))
                if isinstance(v, dict):
                    for k, val in v.items():
                        bag.setdefault(k, val)
            return bag
        if name in ("take_any", "any"):
            for r in rows:
                v = self.ev(args[0], _Env(r))
                if v is not None:
                    return v
            return None
        if name == "percentile":
            vals = sorted(non_null(values()))
            return _percentile(vals, self.ev(args[1], _Env({})))
        if name in ("stdev", "variance", "stdevif", "varianceif"):
            src = rows if not name.endswith("if") else where(1)
            vals = [float(v) for v in (self.ev(args[0], _Env(r)) for r in src) if v is not None]
            if len(vals) < 2:
                return 0.0
            mean = sum(vals) / len(vals)
            var = sum((v - mean) ** 2 for v in vals) / (len(vals) - 1)
            return math.sqrt(var) if name.startswith("stdev") else var
        if name in ("percentiles_array", "percentiles"):
            vals = sorted(non_null(values()))
            ps = []
            for p_node in args[1:]:
                p = self.ev(p_node, _Env({}))
                ps.extend(p if isinstance(p, list) else [p])
            return [_percentile(vals, p) for p in ps]
        if name == "percentilew":
            return _weighted_percentile(self.weighted(call, rows), self.ev(args[2], _Env({})))
        if name == "percentilesw_array":
            pairs = self.weighted(call, rows)
            ps = []
            for p_node in args[2:]:
                p = self.ev(p_node, _Env({}))
                ps.extend(p if isinstance(p, list) else [p])
            return [_weighted_percentile(pairs, p) for p in ps]
        if name == "percentilesw":
            raise LabUnsupportedError("percentilesw with an alias isn't supported in the lab; leave it unnamed")
        if name == "tdigest":
            return {"tdigest": sorted(non_null(values()))}
        if name == "tdigest_merge":
            merged: list[Any] = []
            for v in values():
                if isinstance(v, dict):
                    merged.extend(v.get("tdigest", []))
            return {"tdigest": sorted(merged)}
        if name == "make_list_with_nulls":
            return values()
        if name in ("hll", "hll_if"):
            src = rows if name == "hll" else where(1)
            return {"hll": sorted({_hashable(self.ev(args[0], _Env(r))) for r in src} - {_hashable(None)})}
        if name == "hll_merge":
            merged: set[str] = set()
            for v in values():
                if isinstance(v, dict):
                    merged.update(v.get("hll", []))
            return {"hll": sorted(merged)}
        if name in ("binary_all_and", "binary_all_or", "binary_all_xor"):
            vals = [int(v) for v in non_null(values())]
            if not vals:
                return None
            acc = vals[0]
            for v in vals[1:]:
                acc = acc & v if name.endswith("and") else (acc | v if name.endswith("or") else acc ^ v)
            return acc
        if name == "take_anyif":
            for r in where(1):
                v = self.ev(args[0], _Env(r))
                if v is not None:
                    return v
            return None
        if name in ("stdevp", "variancep", "variancepif"):
            src = where(1) if name == "variancepif" else rows
            vals = [float(v) for v in non_null(self.ev(args[0], _Env(r)) for r in src)]
            if not vals:
                return 0.0
            mean = sum(vals) / len(vals)
            var = sum((v - mean) ** 2 for v in vals) / len(vals)
            return math.sqrt(var) if name == "stdevp" else var
        if name in ("arg_max", "arg_min"):
            raise LabUnsupportedError(f"{name} with an alias isn't supported in the lab; leave it unnamed")
        raise LabUnsupportedError(f"Aggregation {name}() isn't supported in the lab yet")

    # -- sort ----------------------------------------------------------------
    def sorted(self, rows: list[dict[str, Any]], keys: Sequence[SortKey]) -> list[dict[str, Any]]:
        out = list(rows)
        for key in reversed(keys):  # stable sort, last key first
            desc = key.order == "desc"
            nulls_first = key.nulls == "first" if key.nulls else not desc
            evaluated = [(self.ev(key.expr, _Env(r)), r) for r in out]
            present = [(v, r) for v, r in evaluated if v is not None]
            missing = [r for v, r in evaluated if v is None]
            try:
                present.sort(key=lambda vr: vr[0], reverse=desc)
            except TypeError:
                present.sort(key=lambda vr: str(vr[0]), reverse=desc)
            ordered = [r for _, r in present]
            out = (missing + ordered) if nulls_first else (ordered + missing)
        return out

    # -- join / union --------------------------------------------------------
    def join(self, op: Join, left: Frame) -> Frame:
        right = self.query(op.right)
        for k in op.keys:
            self.need(left, k.left)
            if k.right not in right.columns:
                raise QueryValidationError(f"Right side of join has no column {k.right!r}. Available: {', '.join(right.columns)}")
        lkey = lambda r: _hashable([r.get(k.left) for k in op.keys])  # noqa: E731
        rkey = lambda r: _hashable([r.get(k.right) for k in op.keys])  # noqa: E731
        is_lookup = op.keyword == "lookup"
        kind = op.kind or ("leftouter" if is_lookup else "innerunique")
        index: dict[str, list[dict[str, Any]]] = {}
        for r in right.rows:
            if any(r.get(k.right) is None for k in op.keys):
                continue  # null keys never match
            index.setdefault(rkey(r), []).append(r)

        if kind in ("leftsemi", "leftanti"):
            want = kind == "leftsemi"
            rows = [r for r in left.rows if (lkey(r) in index) == want]
            return Frame(left.columns, rows, left.name)
        if kind in ("rightsemi", "rightanti"):
            lkeys = {lkey(r) for r in left.rows}
            want = kind == "rightsemi"
            rows = [r for r in right.rows if (rkey(r) in lkeys) == want]
            return Frame(right.columns, rows, right.name)

        cols = merge_join_columns(left.columns, right.columns, op.keys if is_lookup else None)
        skip = {k.right for k in op.keys} if is_lookup else set()
        rename: dict[str, str] = {}
        taken = set(left.columns)
        for name in right.columns:
            if name in skip:
                continue
            new, n = name, 1
            while new in taken:
                new, n = f"{name}{n}", n + 1
            taken.add(new)
            rename[name] = new

        def combine(lrow: dict[str, Any] | None, rrow: dict[str, Any] | None) -> dict[str, Any]:
            out = {c: (lrow.get(c) if lrow else _empty(left.columns[c])) for c in left.columns}
            for name, new in rename.items():
                out[new] = rrow.get(name) if rrow else _empty(right.columns[name])
            if is_lookup and lrow is None and rrow is not None:
                for k in op.keys:
                    out[k.left] = rrow.get(k.right)
            return out

        left_rows = left.rows
        if kind == "innerunique":
            seen: set[str] = set()
            dedup = []
            for r in left_rows:
                k = lkey(r)
                if k not in seen:
                    seen.add(k)
                    dedup.append(r)
            left_rows = dedup
        out_rows: list[dict[str, Any]] = []
        matched_right: set[int] = set()
        for lrow in left_rows:
            matches = index.get(lkey(lrow), []) if all(lrow.get(k.left) is not None for k in op.keys) else []
            if matches:
                for rrow in matches:
                    matched_right.add(id(rrow))
                    out_rows.append(combine(lrow, rrow))
            elif kind in ("leftouter", "fullouter"):
                out_rows.append(combine(lrow, None))
        if kind in ("rightouter", "fullouter"):
            if kind == "rightouter":
                out_rows = [r for r in out_rows]
            for rrow in right.rows:
                if id(rrow) not in matched_right:
                    out_rows.append(combine(None, rrow))
        return Frame(cols, out_rows, left.name)

    def union(self, tables: Sequence[Query], withsource: str | None, base: Frame | None) -> Frame:
        frames = ([base] if base is not None else []) + [self.query(t) for t in tables]
        cols: dict[str, Any] = {}
        if withsource:
            cols[withsource] = KqlType.string
        for fr in frames:
            for c, t in fr.columns.items():
                cols.setdefault(c, t)
        rows = []
        for i, fr in enumerate(frames):
            leg = tables[i - (1 if base is not None else 0)] if (base is None or i > 0) else None
            plain = leg is not None and not getattr(leg, "ops", None) and fr.name
            src_name = fr.name if (base is not None and i == 0) or plain else f"union_arg{i}"
            for r in fr.rows:
                row = {c: (r[c] if c in r else _empty(cols[c])) for c in cols}
                if withsource:
                    row[withsource] = src_name
                rows.append(row)
        return Frame(cols, rows, "union")

    # -- mv-expand / parse / make-series ---------------------------------------
    def mv_expand(self, op: MvExpand, f: Frame) -> Frame:
        target = op.column
        name = infer_name(target, 1, grouping=True)
        source = target.expr if isinstance(target, Alias) else target
        rows = []
        for i, r in enumerate(f.rows):
            value = _as_dynamic(self.ev(source, _Env(r, f.rows, i)))
            if isinstance(value, dict):
                items: list[Any] = [{k: v} for k, v in value.items()]
            elif isinstance(value, list):
                items = value
            else:
                items = [value]
            if op.limit is not None:
                items = items[: op.limit]
            for item in items or [None]:
                new = dict(r)
                new[name] = _convert(item, op.to_type) if op.to_type else item
                rows.append(new)
        cols = dict(f.columns)
        cols[name] = op.to_type or KqlType.dynamic
        return Frame(cols, rows, f.name)

    def parse(self, op: Parse, f: Frame) -> Frame:
        parts, captures = [], []
        for n, item in enumerate(op.pattern):
            last = n == len(op.pattern) - 1
            if isinstance(item, tuple):
                captures.append(item)
                parts.append(f"(?P<g{len(captures)}>.*)" if last else f"(?P<g{len(captures)}>.*?)")
            elif item == "*":
                parts.append(".*" if last else ".*?")
            else:
                parts.append(item if op.kind == "regex" else re.escape(item))
        regex = re.compile("^" + "".join(parts) + ("" if op.kind == "relaxed" else "$"), re.S)
        rows = []
        for r in f.rows:
            text = self.ev(op.source, _Env(r))
            m = regex.match(_to_str(text)) if text is not None else None
            new = dict(r)
            for i, (cname, ctype) in enumerate(captures, start=1):
                new[cname] = _convert(m.group(f"g{i}"), ctype) if m else None
            rows.append(new)
        cols = dict(f.columns)
        for cname, ctype in captures:
            cols[cname] = ctype
        return Frame(cols, rows, f.name)

    def make_series(self, op: MakeSeries, f: Frame) -> Frame:
        on_name = infer_name(op.on, 0, grouping=True)
        step = self.ev(op.step, _Env({}))
        times = [self.ev(op.on, _Env(r)) for r in f.rows]
        present = [t for t in times if t is not None]
        start = self.ev(op.start, _Env({})) if op.start is not None else (min(present) if present else None)
        end = self.ev(op.end, _Env({})) if op.end is not None else (max(present) + step if present else None)
        if start is None or end is None:
            return Frame({on_name: KqlType.dynamic}, [])
        start = _bin(start, step)
        bins = []
        t = start
        while t < end and len(bins) < 100_000:
            bins.append(t)
            t = t + step
        by = [(infer_name(b, n, grouping=True), b) for n, b in enumerate(op.by, start=1)]
        groups: dict[str, tuple[list[Any], list[dict[str, Any]]]] = {}
        for r in f.rows:
            vals = [self.ev(b, _Env(r)) for _, b in by]
            groups.setdefault(_hashable(vals), (vals, []))[1].append(r)
        out_rows = []
        for vals, rows in groups.values():
            out = {name: v for (name, _), v in zip(by, vals)}
            buckets: dict[Any, list[dict[str, Any]]] = {}
            for r in rows:
                tv = self.ev(op.on, _Env(r))
                if tv is None or tv < start or tv >= end:
                    continue
                buckets.setdefault(_bin(tv, step, start), []).append(r)
            for n, agg in enumerate(op.aggs, start=1):
                inner = agg.expr if isinstance(agg, Alias) else agg
                out[infer_name(agg, n)] = [self.agg_expr(inner, buckets[b]) if b in buckets else op.default for b in bins]
            out[on_name] = list(bins)
            out_rows.append(out)
        cols = {name: None for name, _ in by}
        for n, agg in enumerate(op.aggs, start=1):
            cols[infer_name(agg, n)] = KqlType.dynamic
        cols[on_name] = KqlType.dynamic
        return Frame(cols, out_rows, f.name)

    # -- search / externaldata -------------------------------------------------
    def search_match(self, op: Search, row: dict[str, Any]) -> bool:
        if op.predicate is not None:
            return _truthy(self.ev(op.predicate, _Env(row)))
        term = op.term or ""
        return any(v is not None and _has(_to_str(v), term, op.case_sensitive)
                   for k, v in row.items() if k != "$table")

    def search_source(self, src: Search) -> Frame:
        if src.tables:
            frames = [self.query(t) for t in src.tables]
        else:
            frames = []
            for name in self.store.names():
                cols, rows = self.store.read(name)
                frames.append(Frame(dict(cols), [dict(r) for r in rows], name))
        cols: dict[str, Any] = {"$table": KqlType.string}
        out = []
        for fr in frames:
            for c, t in fr.columns.items():
                cols.setdefault(c, t)
            for r in fr.rows:
                if self.search_match(src, r):
                    out.append({"$table": fr.name, **r})
        return Frame(cols, [{c: r.get(c) for c in cols} for r in out], "search")

    def find(self, src: Find) -> Frame:
        frames = [self.query(t) for t in src.tables]
        hits = []
        for fr in frames:
            for r in fr.rows:
                try:
                    matched = _truthy(self.ev(src.predicate, _Env(r)))
                except QueryValidationError:
                    matched = False  # a table without the column simply doesn't match
                if matched:
                    hits.append((fr, r))
        if src.columns:
            names = [infer_name(c, n, grouping=True) for n, c in enumerate(src.columns, start=1)]
            cols: dict[str, Any] = {"source_": KqlType.string}
            for n in names:
                cols[n] = next((fr.columns.get(n) for fr in frames if n in fr.columns), None)
            rows = [{"source_": fr.name, **{n: r.get(n) for n in names}} for fr, r in hits]
            return Frame(cols, rows, "find")
        common = [c for c in frames[0].columns if all(c in fr.columns for fr in frames[1:])]
        cols = {"source_": KqlType.string, **{c: frames[0].columns[c] for c in common}, "pack_": KqlType.dynamic}
        rows = []
        for fr, r in hits:
            rest = {k: v for k, v in r.items() if k not in common and v is not None and v != ""}
            rows.append({"source_": fr.name, **{c: r.get(c) for c in common}, "pack_": rest})
        return Frame(cols, rows, "find")

    def external(self, src: ExternalData) -> Frame:
        rows: list[dict[str, Any]] = []
        for uri in src.uris:
            rows.extend(self.store.external_rows(uri, list(src.columns), src.props))
        typed = [{c: _convert(r.get(c), t) for c, t in src.columns.items()} for r in rows]
        return Frame(dict(src.columns), typed, "externaldata")

    # -- mv-apply / partition / top-nested -----------------------------------------
    def mv_apply(self, op: MvApply, f: Frame) -> Frame:
        targets = []
        for n, (node, t) in enumerate(op.items, start=1):
            name = infer_name(node, n, grouping=True)
            source = node.expr if isinstance(node, Alias) else node
            targets.append((name, source, t))
        out_rows: list[dict[str, Any]] = []
        out_cols: dict[str, Any] = {}
        for i, r in enumerate(f.rows):
            arrays = []
            for name, source, t in targets:
                value = _as_dynamic(self.ev(source, _Env(r, f.rows, i)))
                items = value if isinstance(value, list) else ([{k: v} for k, v in value.items()]
                                                               if isinstance(value, dict) else [value])
                arrays.append([_convert(x, t) if t else x for x in items])
            length = max((len(a) for a in arrays), default=0)
            sub_rows = [{name: (arr[j] if j < len(arr) else None) for (name, _, _), arr in zip(targets, arrays)}
                        for j in range(length)]
            sub_cols = {name: (t or KqlType.dynamic) for name, _, t in targets}
            sub = Frame(sub_cols, sub_rows)
            for sub_op in op.ops:
                sub = self.op(sub_op, sub)
            for c, t in sub.columns.items():
                out_cols.setdefault(c, t)
            base = {k: v for k, v in r.items() if k not in sub.columns}
            for sr in sub.rows:
                out_rows.append({**base, **sr})
        cols = {k: v for k, v in f.columns.items() if k not in out_cols}
        cols.update(out_cols)
        return Frame(cols, [{c: row.get(c) for c in cols} for row in out_rows], f.name)

    def partition(self, op: Partition, f: Frame) -> Frame:
        groups: dict[str, list[dict[str, Any]]] = {}
        for r in f.rows:
            key = self.ev(op.by, _Env(r))
            if key is None:
                continue  # Kusto leaves out the rows whose partition key is null
            groups.setdefault(_hashable(key), []).append(r)
        cols: dict[str, Any] = {}
        rows: list[dict[str, Any]] = []
        for group_rows in groups.values():
            sub = Frame(dict(f.columns), group_rows, f.name)
            for sub_op in op.ops:
                sub = self.op(sub_op, sub)
            for c, t in sub.columns.items():
                cols.setdefault(c, t)
            rows.extend(sub.rows)
        if not groups:
            cols = dict(f.columns)
        return Frame(cols, [{c: r.get(c) for c in cols} for r in rows], f.name)

    def top_nested(self, op: TopNested, f: Frame) -> Frame:
        names = []
        for lv in op.levels:
            col_name = infer_name(lv.of, 1, grouping=True)
            agg_name = lv.by.name if isinstance(lv.by, Alias) else f"aggregated_{col_name}"
            names.append((col_name, agg_name))
        out: list[dict[str, Any]] = []

        def recurse(rows: list[dict[str, Any]], level: int, prefix: dict[str, Any]) -> None:
            lv = op.levels[level]
            agg = lv.by.expr if isinstance(lv.by, Alias) else lv.by
            groups: dict[str, tuple[Any, list[dict[str, Any]]]] = {}
            for r in rows:
                v = self.ev(lv.of, _Env(r))
                groups.setdefault(_hashable(v), (v, []))[1].append(r)
            scored = [(value, self.agg_expr(agg, grows), grows) for value, grows in groups.values()]
            present = [x for x in scored if x[1] is not None]
            present.sort(key=lambda x: x[1], reverse=(lv.order == "desc"))
            chosen = present[: lv.n] if lv.n is not None else present
            col_name, agg_name = names[level]
            for value, score, grows in chosen:
                row = {**prefix, col_name: value, agg_name: score}
                if level + 1 < len(op.levels):
                    recurse(grows, level + 1, row)
                else:
                    out.append(row)

        if f.rows:
            recurse(f.rows, 0, {})
        cols: dict[str, Any] = {}
        for (col_name, agg_name), lv in zip(names, op.levels):
            cols[col_name] = f.columns.get(col_name)
            cols[agg_name] = next((infer_type(r[agg_name]) for r in out if r.get(agg_name) is not None), None)
        return Frame(cols, out, f.name)

    # -- evaluate plugins ------------------------------------------------------------
    def evaluate(self, op: Evaluate, f: Frame) -> Frame:
        plugin = op.plugin
        if plugin == "bag_unpack":
            target = op.args[0]
            name = infer_name(target, 1, grouping=True)
            prefix = self.ev(op.args[1], _Env({})) if len(op.args) > 1 else ""
            keys: list[str] = []
            bags = []
            for r in f.rows:
                bag = _as_dynamic(r.get(name))
                bag = bag if isinstance(bag, dict) else {}
                bags.append(bag)
                for k in bag:
                    if prefix + k not in keys:
                        keys.append(prefix + k)
            base_cols = {c: t for c, t in f.columns.items() if c != name}
            cols = {**base_cols, **{k: None for k in keys if k not in base_cols}}
            rows = []
            for r, bag in zip(f.rows, bags):
                row = {c: r.get(c) for c in base_cols}
                for k in keys:
                    if k not in base_cols:
                        row[k] = bag.get(k[len(prefix):])
                rows.append(row)
            for k in keys:
                if cols.get(k) is None:
                    cols[k] = next((infer_type(r[k]) for r in rows if r.get(k) is not None), KqlType.dynamic)
            return Frame(cols, rows, f.name)
        if plugin == "pivot":
            pivot_col = infer_name(op.args[0], 1, grouping=True)
            agg = op.args[1] if len(op.args) > 1 and isinstance(op.args[1], FuncCall) and op.args[1].is_aggregate \
                else FuncCall("count", [])
            by_nodes = op.args[2:] if len(op.args) > 1 and op.args[1] is agg else op.args[1:]
            if by_nodes:
                by = [infer_name(b, 1, grouping=True) for b in by_nodes]
            else:
                used = {pivot_col} | {n.name for n in agg.walk() if isinstance(n, ColumnRef)}
                by = [c for c in f.columns if c not in used]
            groups: dict[str, tuple[list[Any], list[dict[str, Any]]]] = {}
            values: list[Any] = []
            for r in f.rows:
                key_vals = [r.get(b) for b in by]
                groups.setdefault(_hashable(key_vals), (key_vals, []))[1].append(r)
                pv = r.get(pivot_col)
                if _to_str(pv) not in [_to_str(v) for v in values]:
                    values.append(pv)
            names = [_to_str(v) for v in values]
            rows = []
            for key_vals, grows in groups.values():
                row = dict(zip(by, key_vals))
                for v, n in zip(values, names):
                    sub = [r for r in grows if _to_str(r.get(pivot_col)) == n]
                    row[n] = self.agg_expr(agg, sub) if sub else (0 if agg.name in ("count", "countif", "dcount") else None)
                rows.append(row)
            cols = {b: f.columns.get(b) for b in by}
            cols.update({n: next((infer_type(r[n]) for r in rows if r.get(n) is not None), None) for n in names})
            return Frame(cols, rows, f.name)
        if plugin == "narrow":
            rows = [{"Row": i, "Column": c, "Value": _to_str(v)}
                    for i, r in enumerate(f.rows) for c, v in r.items()]
            return Frame({"Row": KqlType.int, "Column": KqlType.string, "Value": KqlType.string}, rows, f.name)
        raise LabUnsupportedError(f"evaluate {plugin}() isn't supported in the lab "
                                  "(bag_unpack, pivot and narrow are)")

    # -- window functions over a serialized row set --------------------------------
    def window(self, node: FuncCall, env: _Env) -> Any:
        key = (id(node), id(env.rows))
        if key not in self.window_cache:
            rows = env.rows or [env.row]
            out: list[Any] = []
            name = node.name
            if name == "row_cumsum":
                total: Any = 0
                for i, r in enumerate(rows):
                    e = _Env(r, rows, i)
                    if len(node.args) > 1 and _truthy(self.ev(node.args[1], e)):
                        total = 0
                    v = self.ev(node.args[0], e)
                    total = total + (v if v is not None else 0)
                    out.append(total)
            elif name in ("row_rank_dense", "row_rank_min"):
                prev: Any = object()
                rank = 0
                for i, r in enumerate(rows):
                    v = self.ev(node.args[0], _Env(r, rows, i))
                    if i == 0 or not _eq(v, prev) and not (v is None and prev is None):
                        rank = rank + 1 if name == "row_rank_dense" else i + 1
                    out.append(rank)
                    prev = v
            else:  # row_window_session
                start = last = None
                for i, r in enumerate(rows):
                    e = _Env(r, rows, i)
                    v = self.ev(node.args[0], e)
                    max_first = self.ev(node.args[1], e)
                    max_gap = self.ev(node.args[2], e)
                    restart = len(node.args) > 3 and _truthy(self.ev(node.args[3], e))
                    if v is None:
                        out.append(start)
                        continue
                    if start is None or restart or v - start > max_first or v - last > max_gap:
                        start = v
                    last = v
                    out.append(start)
            self.window_cache[key] = out
        values = self.window_cache[key]
        return values[env.index] if env.index < len(values) else None

    # ======================================================================
    # Scalar
    # ======================================================================
    def ev(self, node: Node, env: _Env) -> Any:
        if env.overrides and id(node) in env.overrides:
            return env.overrides[id(node)]
        if isinstance(node, Literal):
            return _normalize(node.value, node.kql_type)
        if isinstance(node, ScalarLet):
            key = id(node)
            if key not in self.let_cache:
                self.let_cache[key] = self.ev(node.value, _Env({}))
            return self.let_cache[key]
        if isinstance(node, ColumnRef):
            if self.bound and node.name in self.bound[-1]:
                return self.bound[-1][node.name]
            if node.name in env.row:
                return env.row[node.name]
            raise QueryValidationError(f"Column {node.name!r} not found. Available: {', '.join(env.row)}")
        if isinstance(node, BinaryOp):
            return self.binary(node, env)
        if isinstance(node, FuncCall):
            if node.is_aggregate:
                raise LabUnsupportedError(f"Aggregation {node.name}() used outside summarize")
            return self.call(node, env)
        if isinstance(node, InList):
            return self.in_list(node, env)
        if isinstance(node, Between):
            v = self.ev(node.expr, env)
            lo, hi = self.ev(node.low, env), self.ev(node.high, env)
            if isinstance(lo, _dt.datetime) and isinstance(hi, _dt.timedelta):
                hi = lo + hi
            if v is None or lo is None or hi is None:
                return None
            inside = lo <= v <= hi
            return not inside if node.negate else inside
        if isinstance(node, Alias):
            return self.ev(node.expr, env)
        if isinstance(node, _Pick):
            key = ("pick", id(node.multi), id(env.row))
            if env.overrides is None:
                env.overrides = {}
            if key not in env.overrides:
                value = self.ev(node.multi.expr, env)
                if not isinstance(value, (tuple, list)) or len(value) < len(node.multi.names):
                    raise LabUnsupportedError(
                        f"{node.multi.expr.render()} didn't return {len(node.multi.names)} values")
                env.overrides[key] = value  # type: ignore[index]
            return env.overrides[key][node.index]  # type: ignore[index]
        if isinstance(node, UdfCall):
            values = {p: self.ev(a, env) for p, a in zip(node.func.params, node.args)}
            self.bound.append(values)
            try:
                if isinstance(node.func.value, Query):
                    raise LabUnsupportedError("A tabular let-function can't be used as a scalar")
                return self.ev(node.func.value, env)
            finally:
                self.bound.pop()
        if isinstance(node, MultiAlias):
            raise LabUnsupportedError("(A, B) = ... only works inside extend/project")
        if isinstance(node, UnaryMinus):
            v = self.ev(node.operand, env)
            return None if v is None else -v
        if isinstance(node, Index):
            base = _as_dynamic(self.ev(node.base, env))
            key = self.ev(node.key, env) if isinstance(node.key, Expr) else node.key
            try:
                if isinstance(base, dict):
                    return base.get(key)
                if isinstance(base, list) and isinstance(key, int):
                    return base[key]
            except IndexError:
                return None
            return None
        if isinstance(node, Raw):
            raise LabUnsupportedError(f"Raw KQL can't be evaluated in the lab: {node.text!r}")
        if isinstance(node, JoinSideRef):
            raise LabUnsupportedError("$left/$right only belong in join conditions")
        raise LabUnsupportedError(f"Can't evaluate {type(node).__name__} in the lab")

    def in_list(self, node: InList, env: _Env) -> Any:
        left = self.ev(node.left, env)
        items: list[Any] = []
        for v in node.values:
            if isinstance(v, (Query, TabularLet)):
                key = ("in", id(v))
                if key not in self.let_cache:
                    fr = self.query(v) if isinstance(v, Query) else self.source(v)
                    first = next(iter(fr.columns), None)
                    self.let_cache[key] = [r.get(first) for r in fr.rows] if first else []
                items.extend(self.let_cache[key])
                continue
            value = self.ev(v, env)
            if isinstance(value, (list, tuple, set)):
                items.extend(value)
            else:
                items.append(value)
        op = node.op
        if op in ("has_any", "has_all"):
            if left is None:
                return False
            text = _to_str(left)
            hits = [_has(text, _to_str(t), False) for t in items]
            return any(hits) if op == "has_any" else all(hits)
        negate = op.startswith("!")
        ci = op.endswith("~")
        if left is None:
            return False if not negate else True
        if ci:
            lv = _to_str(left).lower()
            found = any(lv == _to_str(i).lower() for i in items if i is not None)
        else:
            found = any(_eq(left, i) for i in items)
        return not found if negate else found

    def binary(self, node: BinaryOp, env: _Env) -> Any:
        op = node.op
        if op == "and":
            a = self.ev(node.left, env)
            if not _truthy(a):
                return False
            return _truthy(self.ev(node.right, env))
        if op == "or":
            a = self.ev(node.left, env)
            if _truthy(a):
                return True
            return _truthy(self.ev(node.right, env))
        a = self.ev(node.left, env)
        b = self.ev(node.right, env)
        return binary_value(op, a, b)

    def call(self, node: FuncCall, env: _Env) -> Any:
        name = node.name
        # Functions needing lazy or contextual evaluation first.
        if name in ("iff", "iif"):
            cond = self.ev(node.args[0], env)
            return self.ev(node.args[1] if _truthy(cond) else node.args[2], env)
        if name == "case":
            args = node.args
            for i in range(0, len(args) - 1, 2):
                if _truthy(self.ev(args[i], env)):
                    return self.ev(args[i + 1], env)
            return self.ev(args[-1], env)
        if name in ("next", "prev"):
            offset = self.ev(node.args[1], env) if len(node.args) > 1 else 1
            idx = env.index + (offset if name == "next" else -offset)
            if 0 <= idx < len(env.rows):
                return self.ev(node.args[0], _Env(env.rows[idx], env.rows, idx))
            if len(node.args) > 2:
                return self.ev(node.args[2], env)
            sample = self.ev(node.args[0], env)  # this row's value tells the type
            return "" if isinstance(sample, str) else None
        if name == "row_number":
            start = self.ev(node.args[0], env) if node.args else 1
            return env.index + start
        if name in WINDOW_FUNCTIONS:
            return self.window(node, env)
        if name == "pack_all":
            return {k: v for k, v in env.row.items() if v is not None and v != ""}
        if name == "new_guid":
            import uuid as _uuid

            return str(_uuid.UUID(int=self.rng.getrandbits(128), version=4))
        if name == "rand":
            if node.args:
                return self.rng.randrange(int(self.ev(node.args[0], env)))
            return self.rng.random()
        if name == "toscalar":
            fr = self.query(node.args[0]) if isinstance(node.args[0], Query) else None
            if not fr or not fr.rows:
                return None
            return next(iter(fr.rows[0].values()))
        if name == "now":
            off = self.ev(node.args[0], env) if node.args else _dt.timedelta(0)
            return self.now + off
        if name == "ago":
            return self.now - self.ev(node.args[0], env)
        fn = SCALARS.get(name)
        if fn is None:
            raise LabUnsupportedError(f"Function {name}() isn't supported in the lab yet")
        return fn(*[self.ev(a, env) for a in node.args])


# ===========================================================================
# Value helpers
# ===========================================================================
def _aware(value: _dt.datetime) -> _dt.datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _normalize(value: Any, kql_type: KqlType | None = None) -> Any:
    if isinstance(value, _dt.datetime):
        return _aware(value)
    if isinstance(value, _dt.date):
        return _dt.datetime(value.year, value.month, value.day, tzinfo=UTC)
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if value is None and kql_type is KqlType.string:
        return ""
    return value


def _as_returned(value: Any) -> Any:
    """Dates and timespans inside dynamic values come back from Kusto as text; match that."""
    if isinstance(value, list):
        return [_as_returned(v) for v in value]
    if isinstance(value, dict):
        return {k: _as_returned(v) for k, v in value.items()}
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.timezone.utc)
        v = value.astimezone(_dt.timezone.utc)
        return v.strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond:06d}0Z"
    if isinstance(value, _dt.timedelta):
        ticks = round(value.total_seconds() * 10_000_000)
        sign, ticks = ("-" if ticks < 0 else ""), abs(ticks)
        secs, frac = divmod(ticks, 10_000_000)
        days, secs = divmod(secs, 86400)
        text = f"{sign}{f'{days}.' if days else ''}{secs // 3600:02d}:{secs % 3600 // 60:02d}:{secs % 60:02d}"
        return text + (f".{frac:07d}" if frac else "")
    return value


def _empty(kql_type: Any) -> Any:
    """What a missing cell holds: "" for strings (Kusto has no null strings), null otherwise."""
    return "" if kql_type is KqlType.string else None


def _truthy(value: Any) -> bool:
    return bool(value) if value is not None else False


def _to_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, _dt.datetime):
        v = value.astimezone(UTC)
        return v.strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond:06d}0Z"
    if isinstance(value, (list, dict)):
        return json.dumps(value, separators=(",", ":"), default=str)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def _hashable(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=_to_str)


def _eq(a: Any, b: Any) -> bool:
    if a is None or b is None:
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    if isinstance(a, _dt.datetime) and isinstance(b, _dt.datetime):
        return a == b
    if isinstance(a, (list, dict)) or isinstance(b, (list, dict)):
        return _hashable(a) == _hashable(b)
    return _to_str(a) == _to_str(b)


_TERM = r"[A-Za-z0-9]"


def _has(text: str, term: str, cs: bool) -> bool:
    if term == "":
        return True
    pattern = rf"(?<!{_TERM}){re.escape(term)}(?!{_TERM})"
    return re.search(pattern, text, 0 if cs else re.IGNORECASE) is not None


def _hasprefix(text: str, term: str, cs: bool) -> bool:
    return re.search(rf"(?<!{_TERM}){re.escape(term)}", text, 0 if cs else re.IGNORECASE) is not None


def _hassuffix(text: str, term: str, cs: bool) -> bool:
    return re.search(rf"{re.escape(term)}(?!{_TERM})", text, 0 if cs else re.IGNORECASE) is not None


def _string_op(base: str, a: Any, b: Any, cs: bool) -> bool:
    text, term = _to_str(a), _to_str(b)
    if base == "has":
        return _has(text, term, cs)
    if base == "hasprefix":
        return _hasprefix(text, term, cs)
    if base == "hassuffix":
        return _hassuffix(text, term, cs)
    if not cs:
        text, term = text.lower(), term.lower()
    if base == "contains":
        return term in text
    if base == "startswith":
        return text.startswith(term)
    if base == "endswith":
        return text.endswith(term)
    raise LabUnsupportedError(f"String operator {base} isn't supported")


_STRING_OPS = {"has", "contains", "startswith", "endswith", "hasprefix", "hassuffix"}


def binary_value(op: str, a: Any, b: Any) -> Any:
    negate = op.startswith("!") and op not in ("!=", "!~")
    base = op[1:] if negate else op
    cs = base.endswith("_cs")
    if cs:
        base = base[:-3]
    if base in _STRING_OPS:
        if a is None:
            return negate
        result = _string_op(base, a, b, cs)
        return not result if negate else result
    if op == "matches regex":
        return a is not None and re.search(_to_str(b), _to_str(a)) is not None
    if op == "=~":
        return a is not None and b is not None and _to_str(a).lower() == _to_str(b).lower()
    if op == "!~":
        return not (a is not None and b is not None and _to_str(a).lower() == _to_str(b).lower())
    if op == "==":
        return _eq(a, b)
    if op == "!=":
        if a is None or b is None:
            return False
        return not _eq(a, b)
    if op in ("<", "<=", ">", ">="):
        if a is None or b is None:
            return None
        a, b = _comparable(a, b)
        try:
            return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
        except TypeError:
            return None
    if op in ("+", "-", "*", "/", "%"):
        if a is None or b is None:
            return None
        try:
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op == "*":
                return a * b
            if op == "/":
                if isinstance(a, _dt.timedelta) and isinstance(b, _dt.timedelta):
                    return a / b
                if b == 0:
                    return None
                if isinstance(a, int) and isinstance(b, int) and not isinstance(a, bool):
                    q = abs(a) // abs(b)
                    return q if (a >= 0) == (b >= 0) else -q
                return a / b
            if op == "%":
                return None if b == 0 else math.fmod(a, b) if isinstance(a, float) or isinstance(b, float) else \
                    int(math.fmod(a, b))
        except TypeError:
            return None
    raise LabUnsupportedError(f"Operator {op!r} isn't supported in the lab")


def _comparable(a: Any, b: Any) -> tuple[Any, Any]:
    if isinstance(a, _dt.datetime) and isinstance(b, str):
        from ..results import parse_datetime

        return a, parse_datetime(b)
    if isinstance(b, _dt.datetime) and isinstance(a, str):
        from ..results import parse_datetime

        return parse_datetime(a), b
    return a, b


def _sum(values: list[Any]) -> Any:
    if not values:
        return 0
    total = values[0]
    for v in values[1:]:
        total = total + v
    return total


def _percentile(sorted_values: list[Any], p: float) -> Any:
    """Nearest-rank percentile, as Kusto computes it."""
    if not sorted_values:
        return None
    rank = max(1, math.ceil(p / 100 * len(sorted_values)))
    return sorted_values[min(rank, len(sorted_values)) - 1]


def _weighted_percentile(pairs: list[tuple[Any, int]], p: float) -> Any:
    """Nearest-rank percentile with each value repeated ``weight`` times, as Kusto defines it."""
    if not pairs:
        return None
    rank = max(1, math.ceil(p / 100 * sum(w for _, w in pairs)))
    seen = 0
    for value, weight in pairs:
        seen += weight
        if seen >= rank:
            return value
    return pairs[-1][0]


def _as_dynamic(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in "[{":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _convert(value: Any, kql_type: KqlType | None) -> Any:
    if value is None or kql_type is None:
        return value
    if kql_type is KqlType.string:
        return _to_str(value)
    if kql_type in (KqlType.int, KqlType.long):
        return _toint(value)
    if kql_type is KqlType.real:
        return _toreal(value)
    if kql_type is KqlType.bool:
        return _tobool(value)
    if kql_type is KqlType.datetime:
        return _todatetime(value)
    if kql_type is KqlType.dynamic:
        return _as_dynamic(value)
    return coerce_value(value, kql_type)


def _bin(value: Any, size: Any, origin: Any = None) -> Any:
    if value is None or size is None:
        return None
    if isinstance(value, _dt.datetime):
        base = origin if origin is not None else EPOCH
        n = math.floor((value - base) / size)
        return base + n * size
    if isinstance(value, _dt.timedelta):
        return math.floor(value / size) * size
    if size == 0:
        return None
    result = math.floor(value / size) * size
    return int(result) if isinstance(value, int) and isinstance(size, int) else result


def _toint(v: Any) -> Any:
    try:
        if isinstance(v, bool):
            return int(v)
        if isinstance(v, str):
            v = v.strip()
            return int(float(v)) if v else None
        return int(v)
    except (TypeError, ValueError):
        return None


def _toreal(v: Any) -> Any:
    try:
        return float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _tobool(v: Any) -> Any:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        low = v.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
    return None


def _todatetime(v: Any) -> Any:
    if isinstance(v, _dt.datetime):
        return _aware(v)
    if isinstance(v, str) and v:
        from ..results import parse_datetime

        try:
            return parse_datetime(v)
        except ValueError:
            return None
    return None


def _split(s: Any, delim: Any, idx: Any = None) -> Any:
    parts = _to_str(s).split(_to_str(delim))
    if idx is None:
        return parts
    try:
        return [parts[idx]]
    except IndexError:
        return []


def _extract(regex: str, group: int, text: Any) -> Any:
    if text is None:
        return None
    m = re.search(regex, _to_str(text))
    if not m:
        return ""
    try:
        return m.group(group)
    except IndexError:
        return ""


def _substring(s: Any, start: int, length: int | None = None) -> str:
    text = _to_str(s)
    start = max(0, start)
    return text[start:] if length is None else text[start:start + length]


def _strcat(*values: Any) -> str:
    return "".join(_to_str(v) for v in values)


def _coalesce(*values: Any) -> Any:
    for v in values:
        if v is not None and v != "":
            return v
    return values[-1] if values else None


def _format_datetime(value: Any, fmt: str) -> str:
    if value is None:
        return ""
    mapping = [("yyyy", "%Y"), ("yy", "%y"), ("MM", "%m"), ("dd", "%d"), ("HH", "%H"), ("hh", "%I"),
               ("mm", "%M"), ("ss", "%S"), ("tt", "%p")]
    py = fmt
    for k, v in mapping:
        py = py.replace(k, v)
    return value.astimezone(UTC).strftime(py)


def _datetime_diff(part: str, a: Any, b: Any) -> Any:
    if a is None or b is None:
        return None
    seconds = {"week": 604800, "day": 86400, "hour": 3600, "minute": 60, "second": 1, "millisecond": 1e-3}
    part = part.lower()
    if part == "year":
        return a.year - b.year
    if part == "month":
        return (a.year - b.year) * 12 + a.month - b.month
    if part not in seconds:
        raise LabUnsupportedError(f"datetime_diff part {part!r}")
    return int((a - b).total_seconds() // seconds[part])


def _ip_private(ip: Any) -> Any:
    try:
        return ipaddress.ip_address(_to_str(ip)).is_private
    except ValueError:
        return None


def _ip_in_range(ip: Any, cidr: Any) -> Any:
    try:
        return ipaddress.ip_address(_to_str(ip)) in ipaddress.ip_network(_to_str(cidr), strict=False)
    except ValueError:
        return None


def _set_has_element(arr: Any, value: Any) -> bool:
    arr = _as_dynamic(arr)
    return isinstance(arr, list) and any(_eq(x, value) for x in arr)


def _array_length(arr: Any) -> Any:
    arr = _as_dynamic(arr)
    return len(arr) if isinstance(arr, list) else None


def _bag_pack(*args: Any) -> dict[str, Any]:
    return {_to_str(args[i]): args[i + 1] for i in range(0, len(args), 2)}


def _tostring(v: Any) -> str:
    return _to_str(v)


def _round(v: Any, digits: int = 0) -> Any:
    return None if v is None else round(v, digits)


def _not(v: Any) -> Any:
    return None if v is None else not _truthy(v)


def _base64_decode(v: Any) -> Any:
    import base64

    try:
        return base64.b64decode(_to_str(v)).decode("utf-8", errors="replace")
    except ValueError:
        return None


def _parse_path(v: Any) -> dict[str, Any]:
    text = _to_str(v)
    sep = "\\" if "\\" in text else "/"
    directory, _, filename = text.rpartition(sep)
    stem, dot, ext = filename.rpartition(".")
    return {"Scheme": "", "RootPath": text[:3] if re.match(r"^[A-Za-z]:\\", text) else "",
            "DirectoryPath": directory, "DirectoryName": directory.rpartition(sep)[2],
            "Filename": filename, "Extension": ext if dot else "", "AlternateDataStreamName": ""}


def _parse_url(v: Any) -> dict[str, Any]:
    from urllib.parse import parse_qs, urlparse

    u = urlparse(_to_str(v))
    return {"Scheme": u.scheme, "Host": u.hostname or "", "Port": str(u.port or ""), "Path": u.path,
            "Username": u.username or "", "Password": u.password or "",
            "Query Parameters": {k: v[0] for k, v in parse_qs(u.query).items()}, "Fragment": u.fragment}


def _dotnet(t: KqlType | None) -> str:
    return {
        KqlType.string: "System.String", KqlType.long: "System.Int64", KqlType.int: "System.Int32",
        KqlType.real: "System.Double", KqlType.bool: "System.SByte", KqlType.datetime: "System.DateTime",
        KqlType.timespan: "System.TimeSpan", KqlType.guid: "System.Guid", KqlType.decimal: "System.Data.SqlTypes.SqlDecimal",
    }.get(t, "System.Object")  # type: ignore[arg-type]


SCALARS: dict[str, Callable[..., Any]] = {
    "bin": _bin,
    "floor": _bin,
    "tostring": _tostring,
    "tolower": lambda s: None if s is None else _to_str(s).lower(),
    "toupper": lambda s: None if s is None else _to_str(s).upper(),
    "strlen": lambda s: len(_to_str(s)),
    "strcat": _strcat,
    "strcat_delim": lambda d, *v: _to_str(d).join(_to_str(x) for x in v),
    "substring": _substring,
    "split": _split,
    "extract": _extract,
    "replace_string": lambda s, a, b: _to_str(s).replace(_to_str(a), _to_str(b)),
    "trim": lambda regex, s: re.sub(rf"^(?:{regex})+|(?:{regex})+$", "", _to_str(s)),
    "reverse": lambda s: _to_str(s)[::-1],
    "toint": _toint,
    "tolong": _toint,
    "toreal": _toreal,
    "todouble": _toreal,
    "tobool": _tobool,
    "toboolean": _tobool,
    "todatetime": _todatetime,
    "parse_json": _as_dynamic,
    "todynamic": _as_dynamic,
    "coalesce": _coalesce,
    "isempty": lambda v: v is None or v == "",
    "isnotempty": lambda v: not (v is None or v == ""),
    "isnull": lambda v: v is None,
    "isnotnull": lambda v: v is not None,
    "not": _not,
    "array_length": _array_length,
    "set_has_element": _set_has_element,
    "bag_pack": _bag_pack,
    "pack": _bag_pack,
    "pack_array": lambda *v: list(v),
    "startofday": lambda d: None if d is None else d.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0),
    "startofhour": lambda d: None if d is None else d.replace(minute=0, second=0, microsecond=0),
    "dayofweek": lambda d: None if d is None else _dt.timedelta(days=(d.weekday() + 1) % 7),
    "hourofday": lambda d: None if d is None else d.astimezone(UTC).hour,
    "datetime_diff": _datetime_diff,
    "format_datetime": _format_datetime,
    "abs": lambda v: None if v is None else abs(v),
    "round": _round,
    "ipv4_is_private": _ip_private,
    "ipv4_is_in_range": _ip_in_range,
    "binary_and": lambda a, b: None if a is None or b is None else a & b,
    "binary_or": lambda a, b: None if a is None or b is None else a | b,
    "binary_xor": lambda a, b: None if a is None or b is None else a ^ b,
    "binary_not": lambda a: None if a is None else ~a,
    "hash_sha256": lambda v: hashlib.sha256(_to_str(v).encode()).hexdigest(),
    "hash_md5": lambda v: hashlib.md5(_to_str(v).encode()).hexdigest(),  # noqa: S324 - matching KQL
    "base64_decode_tostring": _base64_decode,
    "parse_path": _parse_path,
    "parse_url": _parse_url,
    "countof": lambda s, sub: _to_str(s).count(_to_str(sub)) if sub else 0,
    "gettype": lambda v: infer_type(v).value if v is not None else "null",
}


def _install_extra_scalars() -> None:
    from .lab_functions import EXTRA_SCALARS

    SCALARS.update(EXTRA_SCALARS)
    SCALARS["dcount_hll"] = lambda v: len(v.get("hll", [])) if isinstance(v, dict) else None
    SCALARS["percentile_tdigest"] = lambda d, p, *_: _percentile(d.get("tdigest", []), p) if isinstance(d, dict) else None
    SCALARS["percentile_array_tdigest"] = lambda d, *ps: [_percentile(d.get("tdigest", []), p) for p in ps] \
        if isinstance(d, dict) else None


_install_extra_scalars()
