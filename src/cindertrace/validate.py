"""Static checks on a query before it goes anywhere.

Follows the columns through every pipe step, so it can tell you that ``FileName`` was
dropped by an earlier ``project``, that ``count_`` doesn't exist because you named the
aggregate, or that a hunt has no time filter. Nothing is executed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator

from .errors import QueryValidationError
from .expr import (
    STAR, Alias, BinaryOp, ColumnRef, FuncCall, JoinSideRef, Literal, MultiAlias, Node,
    infer_name, percentile_columns,
)
from .known_functions import is_known_function, similar_functions
from .kqltypes import KqlType
from .operators import (
    As, ColumnListOp, Count, Distinct, Evaluate, Extend, Find, Join, Keyword, MakeSeries, MvApply,
    MvExpand, Operator, Parse, Partition, Project, ProjectRename, RawOperator, Render,
    SampleDistinct, Search, Serialize, Sort, Summarize, Take, Top, TopHitters, TopNested, Union,
    Where,
)
from .query import (
    Datatable, ExternalData, PrintSource, Query, RangeSource, RawSource, TableSource, TabularLet,
    UdfSource,
)

Shape = dict  # column name -> KqlType | None ; None as a whole means "unknown"

TIME_COLUMNS = ("Timestamp", "TimeGenerated")


@dataclass
class Issue:
    level: str  # "error" | "warning" | "info"
    message: str
    step: int | None = None  # 0 = source, 1 = first pipe, ...
    operator: str = ""

    def __str__(self) -> str:
        where = f"[step {self.step}: {self.operator}] " if self.step is not None else ""
        return f"{self.level.upper():7} {where}{self.message}"


@dataclass
class ValidationReport:
    issues: list[Issue] = field(default_factory=list)
    columns: dict[str, KqlType | None] | None = None  # output shape, when known

    @property
    def errors(self) -> list[Issue]:
        """Issues that stop the query from being sent."""
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> list[Issue]:
        """Lint findings: the query runs, but may not do what you mean."""
        return [i for i in self.issues if i.level == "warning"]

    @property
    def ok(self) -> bool:
        """True when there are no errors."""
        return not self.errors

    def raise_for_errors(self) -> "ValidationReport":
        """Raise QueryValidationError listing the errors, or return self."""
        if self.errors:
            raise QueryValidationError("\n".join(str(e) for e in self.errors), issues=self.errors)
        return self

    def __str__(self) -> str:
        if not self.issues:
            return "OK: no issues found"
        return "\n".join(str(i) for i in self.issues)

    def __bool__(self) -> bool:
        return self.ok


def validate(query: Any, registry: Any = None, *, lint: bool = True) -> ValidationReport:
    """Check a query. ``registry`` (a SchemaRegistry) resolves tables given only by name."""
    from .query import as_query

    v = _Validator(registry, lint)
    q = as_query(query)
    shape = v.query(q)
    v.function_names(q)
    return ValidationReport(v.issues, shape)


class _Validator:
    def __init__(self, registry: Any, lint: bool):
        self.registry = registry
        self.lint = lint
        self.issues: list[Issue] = []
        self._depth = 0
        self.params: list[set[str]] = []  # parameters of let-functions being checked
        self.named: set[int] = set()  # calls whose misspelled name is already reported

    def add(self, level: str, message: str, step: int | None = None, op: Any = None) -> None:
        if level == "info" and not self.lint:
            return
        prefix = "(subquery) " if self._depth else ""
        name = getattr(op, "name", "") or getattr(op, "keyword", "") or (type(op).__name__ if op else "")
        self.issues.append(Issue(level, prefix + message, step, name))

    # -- sources -------------------------------------------------------------
    def source(self, src: Any) -> Shape | None:
        if isinstance(src, TableSource):
            table = src.table
            if table is None and self.registry is not None:
                table = self.registry.get(src.name)
            if table is None:
                self.add("info", f"No schema for table {src.name!r}; columns can't be checked.", 0, src)
                return None
            return dict(table.schema())
        if isinstance(src, TabularLet):
            return self.sub(src.value)
        if isinstance(src, Datatable):
            return dict(src.columns)
        if isinstance(src, RangeSource):
            return {src.column: KqlType.long}
        if isinstance(src, PrintSource):
            return {infer_name(item, i + 1): getattr(item, "kql_type", None) for i, item in enumerate(src.items)}
        if isinstance(src, Union):
            return self.union_shape(src.tables, src.withsource, None)
        if isinstance(src, ExternalData):
            return dict(src.columns)
        if isinstance(src, UdfSource):
            self.params.append(set(src.func.params))
            try:
                return self.sub(src.func.value)
            finally:
                self.params.pop()
        if isinstance(src, Search):
            if not src.tables:
                return None
            shape = self.union_shape(src.tables, None, None)
            return None if shape is None else {"$table": KqlType.string, **shape}
        if isinstance(src, Find):
            shapes = [self.sub(t) for t in src.tables]
            if any(s is None for s in shapes):
                return None
            union = {k: v for s in shapes for k, v in s.items()}
            for ref in _refs(src.predicate):
                if ref.name not in union:
                    self.missing(ref.name, union, 0, src)
            if src.columns:
                return {"source_": KqlType.string,
                        **{infer_name(c, n, grouping=True): union.get(infer_name(c, n, grouping=True))
                           for n, c in enumerate(src.columns, start=1)}}
            common = [c for c in shapes[0] if all(c in s for s in shapes[1:])]
            return {"source_": KqlType.string, **{c: shapes[0][c] for c in common}, "pack_": KqlType.dynamic}
        if isinstance(src, RawSource):
            return None
        return None

    def sub(self, q: Query) -> Shape | None:
        self._depth += 1
        try:
            return self.query(q)
        finally:
            self._depth -= 1

    def union_shape(self, tables: Iterable[Query], withsource: str | None, base: Shape | None) -> Shape | None:
        shapes = [self.sub(t) for t in tables]
        if base is not None or shapes:
            if any(s is None for s in shapes) or (base is None and not shapes):
                return None
            out: Shape = dict(base or {})
            for s in shapes:
                for k, t in s.items():
                    out.setdefault(k, t)
            if withsource:
                out = {withsource: KqlType.string, **out}
            return out
        return None

    # -- the pipeline --------------------------------------------------------
    def query(self, q: Query) -> Shape | None:
        shape = self.source(q.source)
        time_filtered = False
        has_time_col = shape is not None and any(c in shape for c in TIME_COLUMNS)
        reduced = False
        for i, op in enumerate(q.ops, start=1):
            if isinstance(op, Render) and i != len(q.ops):
                self.add("error", "render must be the last operator.", i, op)
            if isinstance(op, Where) and _mentions_time(op.condition):
                time_filtered = True
            if isinstance(op, (Summarize, Take, Top, Count, Distinct, MakeSeries)):
                reduced = reduced or isinstance(op, (Summarize, Count, MakeSeries))
            shape = self.step(op, shape, i)
        if (self.lint and self._depth == 0 and has_time_col and not time_filtered
                and isinstance(q.source, TableSource)):
            self.add("warning",
                     "No time filter. Advanced hunting defaults to the last 30 days; scope it with "
                     "where(T.Timestamp > F.ago('7d')) so it's faster and repeatable.", 0, q.source)
        return shape

    def step(self, op: Operator, shape: Shape | None, i: int) -> Shape | None:
        if isinstance(op, Where):
            self.check_refs(op.condition, shape, i, op)
            self.lint_expr(op.condition, shape, i, op)
            return shape
        if isinstance(op, Project):
            return self.assign(op.items, shape, i, op, keep_existing=False)
        if isinstance(op, Extend):
            return self.assign(op.items, shape, i, op, keep_existing=True)
        if isinstance(op, Serialize):
            return self.assign(op.items, shape, i, op, keep_existing=True)
        if isinstance(op, ColumnListOp):
            return self.column_list(op, shape, i)
        if isinstance(op, ProjectRename):
            if shape is None:
                return None
            out = dict(shape)
            for new, old in op.renames.items():
                if old not in out:
                    self.missing(old, shape, i, op)
                    continue
                out = {(new if k == old else k): v for k, v in out.items()}
            return out
        if isinstance(op, Summarize):
            return self.summarize(op, shape, i)
        if isinstance(op, (Sort, Top)):
            keys = op.keys if isinstance(op, Sort) else [op.key]
            for key in keys:
                self.check_refs(key.expr, shape, i, op)
            return shape
        if isinstance(op, Take):
            return shape
        if isinstance(op, Count):
            return {"Count": KqlType.long}
        if isinstance(op, Distinct):
            if (len(op.columns) == 1 and op.columns[0] is STAR):
                return shape
            for c in op.columns:
                self.check_refs(c, shape, i, op)
            return {infer_name(c, n + 1, grouping=True): self.type_of(c, shape) for n, c in enumerate(op.columns)}
        if isinstance(op, Keyword) and op.text == "getschema":
            return {"ColumnName": KqlType.string, "ColumnOrdinal": KqlType.int,
                    "DataType": KqlType.string, "ColumnType": KqlType.string}
        if isinstance(op, Join):
            return self.join(op, shape, i)
        if isinstance(op, Union):
            if shape is None:
                return None
            return self.union_shape(op.tables, op.withsource, shape)
        if isinstance(op, MvExpand):
            self.check_refs(op.column, shape, i, op)
            if shape is not None and isinstance(op.column, Alias):
                return {**shape, op.column.name: KqlType.dynamic}
            return shape
        if isinstance(op, Parse):
            self.check_refs(op.source, shape, i, op)
            if shape is None:
                return None
            out = dict(shape)
            for item in op.pattern:
                if isinstance(item, tuple):
                    out[item[0]] = item[1]
            return out
        if isinstance(op, MakeSeries):
            for node in (*op.aggs, op.on, *op.by):
                self.check_refs(node, shape, i, op)
            out: Shape = {infer_name(b, n + 1, grouping=True): self.type_of(b, shape) for n, b in enumerate(op.by)}
            out[infer_name(op.on, 0, grouping=True)] = KqlType.dynamic
            for n, a in enumerate(op.aggs):
                out[infer_name(a, n + 1)] = KqlType.dynamic
            return out
        if isinstance(op, (Render, As)):
            return shape
        if isinstance(op, Search):
            if op.predicate is not None:
                self.check_refs(op.predicate, shape, i, op)
            return shape
        if isinstance(op, TopHitters):
            self.check_refs(op.of, shape, i, op)
            name = infer_name(op.of, 1, grouping=True)
            if op.by is not None:
                self.check_refs(op.by, shape, i, op)
                return {name: self.type_of(op.of, shape), f"sum_{infer_name(op.by, 1, grouping=True)}": KqlType.long}
            return {name: self.type_of(op.of, shape), f"approximate_count_{name}": KqlType.long}
        if isinstance(op, SampleDistinct):
            self.check_refs(op.column, shape, i, op)
            return {infer_name(op.column, 1, grouping=True): self.type_of(op.column, shape)}
        if isinstance(op, TopNested):
            out: Shape = {}
            for lv in op.levels:
                self.check_refs(lv.of, shape, i, op)
                self.check_refs(lv.by, shape, i, op)
                name = infer_name(lv.of, 1, grouping=True)
                out[name] = self.type_of(lv.of, shape)
                out[lv.by.name if isinstance(lv.by, Alias) else f"aggregated_{name}"] = None
            return out
        if isinstance(op, MvApply):
            sub: Shape = {}
            for n, (node, t) in enumerate(op.items, start=1):
                self.check_refs(node, shape, i, op)
                sub[infer_name(node, n, grouping=True)] = t or KqlType.dynamic
            for sub_op in op.ops:
                sub = self.step(sub_op, sub, i)
            if shape is None or sub is None:
                return None
            return {**{k: v for k, v in shape.items() if k not in sub}, **sub}
        if isinstance(op, Partition):
            self.check_refs(op.by, shape, i, op)
            sub = dict(shape) if shape is not None else None
            for sub_op in op.ops:
                sub = self.step(sub_op, sub, i)
            return sub
        if isinstance(op, Evaluate):
            for a in op.args:
                self.check_refs(a, shape, i, op)
            if op.plugin == "narrow":
                return {"Row": KqlType.int, "Column": KqlType.string, "Value": KqlType.string}
            self.add("info", f"evaluate {op.plugin}: its output columns depend on the data, so column "
                     "checks stop here.", i, op)
            return None
        if isinstance(op, RawOperator):
            self.add("info", f"Raw operator {op.text.split()[0]!r}: column checks stop here.", i, op)
            return None
        return None

    # -- operator helpers ----------------------------------------------------
    def assign(self, items: list[Node], shape: Shape | None, i: int, op: Operator, keep_existing: bool) -> Shape | None:
        working = dict(shape) if shape is not None else None
        out: Shape = dict(shape) if (keep_existing and shape is not None) else {}
        for n, item in enumerate(items, start=1):
            if item is STAR:
                if working is not None:
                    out.update(working)
                continue
            self.check_refs(item, working, i, op)
            if isinstance(item, MultiAlias):
                for sub in item.names:
                    out[sub] = KqlType.dynamic
                    if working is not None and keep_existing:
                        working[sub] = KqlType.dynamic
                continue
            name = infer_name(item, n)
            t = self.type_of(item, working)
            out[name] = t
            if working is not None and keep_existing:
                working[name] = t  # later items in the same extend can use earlier ones
        if shape is None and keep_existing:
            return None
        return out

    def column_list(self, op: ColumnListOp, shape: Shape | None, i: int) -> Shape | None:
        if shape is None:
            return None
        for pattern in op.patterns:
            if "*" not in pattern and pattern not in shape:
                self.missing(pattern, shape, i, op)
            elif "*" in pattern and not any(op.matches(c) for c in shape):
                self.add("warning", f"Pattern {pattern!r} matches no columns.", i, op)
        if op.keyword == "project-away":
            return {k: v for k, v in shape.items() if not op.matches(k)}
        if op.keyword == "project-keep":
            return {k: v for k, v in shape.items() if op.matches(k)}
        first = [k for p in op.patterns for k in shape if (k == p or ("*" in p and op.matches(k)))]
        ordered = list(dict.fromkeys(first))
        return {**{k: shape[k] for k in ordered}, **{k: v for k, v in shape.items() if k not in ordered}}

    def summarize(self, op: Summarize, shape: Shape | None, i: int) -> Shape | None:
        out: Shape = {}
        for n, b in enumerate(op.by, start=1):
            self.check_refs(b, shape, i, op)
            out[infer_name(b, n, grouping=True)] = self.type_of(b, shape)
        for n, agg in enumerate(op.aggs, start=1):
            self.check_refs(agg, shape, i, op)
            inner = agg.expr if isinstance(agg, Alias) else agg
            if not any(isinstance(x, FuncCall) and x.is_aggregate for x in inner.walk()) \
                    and not isinstance(inner, (ColumnRef,)) and not _is_raw(inner):
                hint = ""
                if isinstance(inner, FuncCall) and not is_known_function(inner.name):
                    hint = _did_you_mean(inner.name)
                    self.named.add(id(inner))
                self.add("error", f"{inner.render()} is not an aggregation.{hint}", i, op)
            elif isinstance(inner, ColumnRef):
                self.add("error", f"{inner.name} is a column, not an aggregation; put it in by=.", i, op)
            if isinstance(inner, FuncCall) and inner.name in ("arg_max", "arg_min") and not isinstance(agg, Alias):
                out.update(self.arg_extreme(inner, shape, out))
                continue
            if isinstance(inner, FuncCall) and inner.name in ("percentiles", "percentilesw") \
                    and not isinstance(agg, Alias):
                out.update({name: None for name, _ in percentile_columns(inner)})
                continue
            out[infer_name(agg, n)] = self.type_of(agg, shape)
        return out

    def arg_extreme(self, call: FuncCall, shape: Shape | None, by: Shape) -> Shape:
        cols: Shape = {}
        target = call.args[0]
        cols[infer_name(target, 1, grouping=True)] = self.type_of(target, shape)
        for a in call.args[1:]:
            if a is STAR:
                if shape:
                    for k, v in shape.items():
                        if k not in by and k not in cols:
                            cols[k] = v
            else:
                cols[infer_name(a, 1, grouping=True)] = self.type_of(a, shape)
        return cols

    def join(self, op: Join, shape: Shape | None, i: int) -> Shape | None:
        right = self.sub(op.right)
        if op.kind is None and op.keyword == "join":
            self.add("info", "join without kind= uses innerunique, which keeps only one row per key from the "
                     "left side. Say kind='inner' if you want every match.", i, op)
        for key in op.keys:
            if shape is not None and key.left not in shape:
                self.missing(key.left, shape, i, op, side="left side of the join")
            if right is not None and key.right not in right:
                self.missing(key.right, right, i, op, side="right side of the join")
        if shape is None or right is None:
            return None
        kind = op.kind or ("leftouter" if op.keyword == "lookup" else "innerunique")
        if kind in ("leftanti", "leftsemi"):
            return dict(shape)
        if kind in ("rightanti", "rightsemi"):
            return dict(right)
        return merge_join_columns(shape, right, op.keys if op.keyword == "lookup" else None)

    # -- function names ------------------------------------------------------
    def function_names(self, q: Query) -> None:
        """Find calls to functions KQL doesn't have, wherever they are: subqueries, lets and steps after
        raw text included. A name close to a real one is an error; any other could be a function saved
        in the workspace, so it's a warning."""
        own = _functions_in_raw_text(q)
        seen: set[str] = set()

        def check(root: Node, step: int, op: Any) -> None:
            for node in _walk_with_lets(root):
                if not isinstance(node, FuncCall) or id(node) in self.named or node.name in seen:
                    continue
                if is_known_function(node.name) or node.name in own:
                    continue
                seen.add(node.name)  # once per name is enough
                hint = _did_you_mean(node.name)
                self.add("error" if hint else "warning",
                         f"{node.name}() isn't a KQL function this version knows.{hint} "
                         + ("If the name is right, write the call as text with F.raw(...)." if hint else
                            "Ignore this if it's a function saved in your workspace."), step, op)

        for item in q.explicit_lets:
            check(item, 0, q.source)
        for step, part in enumerate((q.source, *q.ops)):
            check(part, step, part)

    # -- expressions ---------------------------------------------------------
    def check_refs(self, node: Node, shape: Shape | None, i: int, op: Any) -> None:
        if shape is None:
            return
        known_params = self.params[-1] if self.params else set()
        for ref in _refs(node):
            if ref.name not in shape and ref.name not in known_params:
                self.missing(ref.name, shape, i, op)
        for sub in _subqueries(node):
            self.sub(sub)

    def missing(self, name: str, shape: Shape, i: int, op: Any, side: str = "") -> None:
        import difflib

        close = difflib.get_close_matches(name, list(shape), n=3)
        hint = f" Did you mean {', '.join(close)}?" if close else ""
        where = f" on the {side}" if side else ""
        self.add("error", f"Column {name!r} doesn't exist{where} at this point.{hint}", i, op)

    def type_of(self, node: Node, shape: Shape | None) -> KqlType | None:
        if isinstance(node, Alias):
            return self.type_of(node.expr, shape)
        if isinstance(node, ColumnRef) and shape is not None and node.name in shape:
            return shape[node.name]
        if isinstance(node, FuncCall) and node.name == "bin" and node.args:
            return self.type_of(node.args[0], shape)
        return getattr(node, "kql_type", None)

    def lint_expr(self, node: Node, shape: Shape | None, i: int, op: Any) -> None:
        for n in node.walk():
            if isinstance(n, BinaryOp):
                self.lint_binary(n, shape, i, op)

    def lint_binary(self, n: BinaryOp, shape: Shape | None, i: int, op: Any) -> None:
        if n.op in ("contains", "contains_cs") and isinstance(n.right, Literal) \
                and isinstance(n.right.value, str) and re.fullmatch(r"[A-Za-z0-9]{3,}", n.right.value):
            self.add("info", f"{n.render()}: 'has' matches whole terms through the index and is usually "
                     "much faster than 'contains'.", i, op)
        if n.op in ("==", "!=", "<", "<=", ">", ">=") and isinstance(n.left, ColumnRef) and isinstance(n.right, Literal):
            col_t = self.type_of(n.left, shape)
            lit_t = n.right.kql_type
            if n.right.value is None or col_t is None:
                return
            if col_t is KqlType.string and lit_t is not None and lit_t.is_numeric:
                self.add("warning", f"{n.render()}: {n.left.name} is a string but compared to a number.", i, op)
            elif col_t is not None and col_t.is_numeric and lit_t is KqlType.string:
                self.add("warning", f"{n.render()}: {n.left.name} is {col_t.value} but compared to a string.", i, op)
            elif col_t is KqlType.datetime and lit_t is KqlType.string:
                self.add("warning", f"{n.render()}: compare datetimes with F.datetime(...) or F.ago(...), "
                         "not a string.", i, op)


def merge_join_columns(left: Shape, right: Shape, lookup_keys: Any = None) -> Shape:
    """KQL's join naming: right-side duplicates get a numeric suffix (DeviceName -> DeviceName1)."""
    out: Shape = dict(left)
    skip = {k.right for k in lookup_keys} if lookup_keys else set()
    for name, t in right.items():
        if name in skip:
            continue
        new = name
        n = 1
        while new in out:
            new = f"{name}{n}"
            n += 1
        out[new] = t
    return out


def _did_you_mean(name: str) -> str:
    close = similar_functions(name)
    return f" Did you mean {', '.join(close)}?" if close else ""


def _walk_with_lets(root: Node) -> Iterator[Node]:
    """Every node under ``root``, going into the definition of each let once."""
    from .query import LetRef

    todo, seen = [root], set()
    while todo:
        for node in todo.pop(0).walk():
            yield node
            lets = list(node.explicit_lets) if isinstance(node, Query) else []
            for ref in (node, *lets):
                if isinstance(ref, LetRef) and id(ref) not in seen:
                    seen.add(id(ref))
                    todo.append(ref.value)


def _functions_in_raw_text(q: Query) -> set[str]:
    """Names defined by hand-written ``let name = ...`` text, which the query may call."""
    text = [n.text for n in _walk_with_lets(q) if isinstance(n, RawSource)]
    return {name for t in text for name in re.findall(r"\blet\s+(\w+)\s*=", t)}


def _is_raw(node: Node) -> bool:
    from .expr import Raw

    return isinstance(node, Raw)


def _mentions_time(node: Node) -> bool:
    return any(isinstance(r, ColumnRef) and r.name in TIME_COLUMNS for r in node.walk())


def _refs(node: Node) -> list[ColumnRef]:
    """Column references in an expression, not descending into subqueries."""
    out: list[ColumnRef] = []

    def visit(n: Node) -> None:
        if isinstance(n, Query) or isinstance(n, JoinSideRef):
            return
        from .query import LetRef

        if isinstance(n, LetRef):
            return
        if isinstance(n, ColumnRef):
            out.append(n)
        for child in n.children():
            visit(child)

    visit(node)
    return out


def _subqueries(node: Node) -> list[Query]:
    return [n for n in node.walk() if isinstance(n, Query)]
