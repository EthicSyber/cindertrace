"""Tabular operators: the things that go after a pipe.

Each function returns an Operator node; ``query | where(...)`` appends it.
Strings are accepted where they were in the original project: in ``where`` a string is
raw KQL, in ``project``/``sort``/``summarize(by=...)`` a string is a column name.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Any, Iterable, Sequence

from .errors import LengthMismatchError, QueryBuildError
from .expr import (
    STAR, Alias, BinaryOp, ColumnRef, Expr, FuncCall, JoinSideRef, Node, Raw,
    SortKey, coerce_time, lit,
)
from .literals import ident, is_plain_ident, quote_string, to_literal
from .query import INDENT, Query, Source, as_query
from .kqltypes import KqlType


def pascal(name: str) -> str:
    """Keyword names become PascalCase column names: first_seen -> FirstSeen, failures -> Failures.

    Names with a leading/trailing underscore are left alone; use .alias("exact") for anything else.
    """
    if name.startswith("_") or name.endswith("_"):
        return name
    return "".join(part[:1].upper() + part[1:] for part in name.split("_"))


def colref(value: Any) -> Node:
    """A column-ish argument: Column/Expr pass through, strings name a column."""
    if isinstance(value, Node):
        return value
    if isinstance(value, str):
        if value == "*":
            return STAR
        return ColumnRef(value)
    return lit(value)


def _assignments(exprs: Sequence[Any], named: dict[str, Any], *, strings_are_columns: bool = True) -> list[Node]:
    items: list[Node] = [colref(e) if strings_are_columns else lit(e) for e in exprs]
    for name, value in named.items():
        items.append(Alias(pascal(name), value if isinstance(value, Node) else lit(value)))
    return items


def _join(nodes: Iterable[Node]) -> str:
    from .expr import _render_arg

    return ", ".join(_render_arg(n) for n in nodes)


class Operator(Node):
    name = ""

    def render(self, pretty: bool = False, indent: int = 0) -> str:  # type: ignore[override]
        raise NotImplementedError

    def __str__(self) -> str:
        return self.render()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.render()!r}>"


class RawOperator(Operator):
    def __init__(self, text: str):
        self.text = text.strip().lstrip("|").strip()

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return self.text


def as_operator(value: Any) -> Operator:
    """Turn a raw KQL string or an operator into an Operator (raw strings are used verbatim)."""
    if isinstance(value, Operator):
        return value
    if isinstance(value, str):
        return RawOperator(value)
    if isinstance(value, Expr):
        raise QueryBuildError(
            "Piped a bare expression. Wrap it in an operator, e.g. | where(...) or | extend(...)."
        )
    raise QueryBuildError(f"Not a KQL operator: {value!r}")


# ---------------------------------------------------------------------------
# Filtering / shaping
# ---------------------------------------------------------------------------
class Where(Operator):
    name = "where"

    def __init__(self, conditions: Sequence[Any]):
        if not conditions:
            raise QueryBuildError("where() needs at least one condition")
        nodes = [Raw(c) if isinstance(c, str) else lit(c) for c in conditions]
        self.condition: Expr = nodes[0]
        for extra in nodes[1:]:
            self.condition = BinaryOp("and", self.condition, extra)

    def children(self) -> Iterable[Node]:
        return (self.condition,)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"where {self.condition.render()}"


def where(*conditions: Any) -> Where:
    """Keep rows matching every condition (they're joined with ``and``)."""
    return Where(conditions)


filter_ = where


class Project(Operator):
    name = "project"

    def __init__(self, items: list[Node], keyword: str = "project"):
        if not items:
            raise QueryBuildError(f"{keyword} needs at least one column")
        self.items = items
        self.keyword = keyword

    def children(self) -> Iterable[Node]:
        return tuple(self.items)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"{self.keyword} {_join(self.items)}"


def project(*columns: Any, **named: Any) -> Project:
    """Pick (and optionally rename / compute) columns: ``project(T.A, T.B, user=T.AccountName)``."""
    return Project(_assignments(columns, named))


class ColumnListOp(Operator):
    """project-away / project-keep / project-reorder: column names with optional wildcards."""

    def __init__(self, keyword: str, columns: Sequence[Any], suffix: str = ""):
        if not columns:
            raise QueryBuildError(f"{keyword} needs at least one column")
        self.keyword = keyword
        self.name = keyword
        self.patterns = [getattr(c, "name", str(c)) for c in columns]
        for p in self.patterns:
            if not re.fullmatch(r"[A-Za-z0-9_*]+", p):
                raise QueryBuildError(f"Invalid column pattern for {keyword}: {p!r}")
        self.suffix = suffix

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"{self.keyword} {', '.join(self.patterns)}{self.suffix}"

    def matches(self, column: str) -> bool:
        return any(fnmatch.fnmatchcase(column, p) for p in self.patterns)


def project_away(*columns: Any) -> ColumnListOp:
    """Drop columns. Wildcards work: ``project_away("InitiatingProcess*")``."""
    return ColumnListOp("project-away", columns)


def project_keep(*columns: Any) -> ColumnListOp:
    """``project-keep``: keep only these columns, in their original order (wildcards allowed)."""
    return ColumnListOp("project-keep", columns)


def project_reorder(*columns: Any) -> ColumnListOp:
    """``project-reorder``: move these columns to the front; the rest follow."""
    return ColumnListOp("project-reorder", columns)


class ProjectRename(Operator):
    name = "project-rename"

    def __init__(self, renames: dict[str, Any]):
        if not renames:
            raise QueryBuildError("project_rename needs new_name=old_column pairs")
        self.renames = {pascal(new): getattr(old, "name", str(old)) for new, old in renames.items()}

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return "project-rename " + ", ".join(f"{ident(n)} = {ident(o)}" for n, o in self.renames.items())


def project_rename(**renames: Any) -> ProjectRename:
    """``project_rename(User=T.AccountName)`` -> ``project-rename User = AccountName``."""
    return ProjectRename(renames)


class Extend(Operator):
    name = "extend"

    def __init__(self, items: list[Node]):
        if not items:
            raise QueryBuildError("extend needs at least one column")
        self.items = items

    def children(self) -> Iterable[Node]:
        return tuple(self.items)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"extend {_join(self.items)}"


def extend(*exprs: Any, **named: Any) -> Extend:
    """Add computed columns: ``extend(user=F.tostring(T.AccountName))``."""
    return Extend(_assignments(exprs, named))


class Summarize(Operator):
    name = "summarize"

    def __init__(self, aggs: list[Node], by: list[Node]):
        if not aggs and not by:
            raise QueryBuildError("summarize needs an aggregation or a by clause")
        self.aggs = aggs
        self.by = by

    def children(self) -> Iterable[Node]:
        return (*self.aggs, *self.by)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        by = f" by {_join(self.by)}" if self.by else ""
        if pretty and len(self.aggs) > 2:
            pad = INDENT * (indent + 1)
            aggs = (",\n").join(pad + a.render() for a in self.aggs)
            by_line = f"\n{pad}by {_join(self.by)}" if self.by else ""
            return f"summarize\n{aggs}{by_line}"
        return f"summarize {_join(self.aggs)}{by}".replace("summarize  by", "summarize by")


def _normalize_agg(value: Any) -> Node:
    if isinstance(value, Count):  # the count() operator doubles as the count() aggregate
        return FuncCall("count", [], kql_type=KqlType.long)
    if isinstance(value, Node):
        return value
    if isinstance(value, str):
        return Raw(value)
    return lit(value)


def _by_list(by: Any) -> list[Node]:
    if by is None:
        return []
    if not isinstance(by, (list, tuple)):
        by = [by]
    return [colref(b) for b in by]


def summarize(*aggs: Any, by: Any = None, **named: Any) -> Summarize:
    """Aggregate: ``summarize(F.count(), first_seen=F.min(T.Timestamp), by=[T.DeviceName])``."""
    items = [_normalize_agg(a) for a in aggs]
    items += [Alias(pascal(k), _normalize_agg(v)) for k, v in named.items()]
    return Summarize(items, _by_list(by))


class Sort(Operator):
    name = "sort"

    def __init__(self, keys: list[SortKey]):
        if not keys:
            raise QueryBuildError("sort needs at least one column")
        self.keys = keys

    def children(self) -> Iterable[Node]:
        return tuple(self.keys)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return "sort by " + ", ".join(k.render() for k in self.keys)


def _sort_keys(columns: Sequence[Any], order: Any, nulls: str | None) -> list[SortKey]:
    if isinstance(order, (list, tuple)):
        if len(order) != len(columns):
            raise LengthMismatchError(len(columns), len(order))
        orders = list(order)
    else:
        orders = [order] * len(columns)
    keys = []
    for column, o in zip(columns, orders):
        if isinstance(column, SortKey):
            keys.append(column)
        else:
            keys.append(SortKey(colref(column), o or "desc", nulls))
    return keys


def sort(*columns: Any, order: str | Sequence[str] | None = None, nulls: str | None = None) -> Sort:
    """Sort rows. KQL's default is descending; use ``T.Col.asc()`` or ``order="asc"``."""
    return Sort(_sort_keys(columns, order, nulls))


order_by = sort


class Top(Operator):
    name = "top"

    def __init__(self, n: int, key: SortKey):
        self.n = _positive_int(n, "top")
        self.key = key

    def children(self) -> Iterable[Node]:
        return (self.key,)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"top {self.n} by {self.key.render()}"


def top(n: int, by: Any, order: str = "desc", nulls: str | None = None) -> Top:
    """``top n by col [desc|asc]``: the n rows with the largest (or smallest) value."""
    key = by if isinstance(by, SortKey) else SortKey(colref(by), order, nulls)
    return Top(n, key)


def _positive_int(n: Any, what: str) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise QueryBuildError(f"{what} needs a non-negative integer, got {n!r}")
    return n


class Take(Operator):
    name = "take"

    def __init__(self, n: int, keyword: str = "take"):
        self.n = _positive_int(n, keyword)
        self.keyword = keyword

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"{self.keyword} {self.n}"


def take(n: int = 5) -> Take:
    """``take n``: any n rows (not sorted; use top or sort for 'first')."""
    return Take(n)


def limit(n: int) -> Take:
    """``limit n``: the same as take."""
    return Take(n, "limit")


def sample(n: int) -> Take:
    """Random rows (rendered as ``sample``)."""
    return Take(n, "sample")


class Distinct(Operator):
    name = "distinct"

    def __init__(self, columns: list[Node]):
        self.columns = columns or [STAR]

    def children(self) -> Iterable[Node]:
        return tuple(self.columns)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"distinct {_join(self.columns)}"


def distinct(*columns: Any) -> Distinct:
    """``distinct cols``: one row per distinct combination; with no columns, ``distinct *``."""
    return Distinct([colref(c) for c in columns])


class Count(Operator):
    name = "count"

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return "count"


def count() -> Count:
    """As an operator: ``| count``. Inside summarize it means the ``count()`` aggregate."""
    return Count()


class Keyword(Operator):
    def __init__(self, text: str):
        self.text = text
        self.name = text

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return self.text


def getschema() -> Keyword:
    """``getschema``: column names and types of the input instead of its rows."""
    return Keyword("getschema")


class Serialize(Operator):
    name = "serialize"

    def __init__(self, items: list[Node]):
        self.items = items

    def children(self) -> Iterable[Node]:
        return tuple(self.items)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return "serialize" + (f" {_join(self.items)}" if self.items else "")


def serialize(*exprs: Any, **named: Any) -> Serialize:
    """Mark rows as ordered so next()/prev()/row_number() work."""
    return Serialize(_assignments(exprs, named))


# ---------------------------------------------------------------------------
# Combining tables
# ---------------------------------------------------------------------------
JOIN_KINDS = (
    "innerunique", "inner", "leftouter", "rightouter", "fullouter",
    "leftanti", "rightanti", "leftsemi", "rightsemi",
)
_JOIN_ALIASES = {"anti": "leftanti", "leftantisemi": "leftanti", "rightantisemi": "rightanti",
                 "semi": "leftsemi", "outer": "leftouter", "left": "leftouter",
                 "right": "rightouter", "full": "fullouter"}


def left(column: Any) -> JoinSideRef:
    """``$left.Column`` for join conditions where the names differ."""
    return JoinSideRef("left", column)


def right(column: Any) -> JoinSideRef:
    """Refer to the right side's column in a join condition: ``on=[left(A.X) == right(B.Y)]``."""
    return JoinSideRef("right", column)


class JoinKey:
    def __init__(self, left_name: str, right_name: str):
        self.left = left_name
        self.right = right_name

    def render(self) -> str:
        if self.left == self.right:
            return ident(self.left)
        return f"$left.{ident(self.left)} == $right.{ident(self.right)}"


def _join_keys(on: Any) -> list[JoinKey]:
    if on is None:
        raise QueryBuildError("join needs on=...")
    items = on if isinstance(on, list) else [on]
    keys: list[JoinKey] = []
    for item in items:
        if isinstance(item, tuple) and len(item) == 2:
            keys.append(JoinKey(_name_of(item[0]), _name_of(item[1])))
        elif isinstance(item, BinaryOp) and item.op == "==" and isinstance(item.left, JoinSideRef):
            l, r = item.left, item.right
            if not isinstance(r, JoinSideRef):
                raise QueryBuildError("join conditions compare left(...) == right(...)")
            if l.side == "right":
                l, r = r, l
            keys.append(JoinKey(l.name, r.name))
        elif isinstance(item, BinaryOp) and item.op == "==" and isinstance(item.left, ColumnRef) \
                and isinstance(item.right, ColumnRef):
            # EmailEvents.SenderFromAddress == DeviceInfo.AccountUpn
            keys.append(JoinKey(item.left.name, item.right.name))
        else:
            keys.append(JoinKey(_name_of(item), _name_of(item)))
    return keys


def _name_of(value: Any) -> str:
    if isinstance(value, ColumnRef):
        return value.name
    if isinstance(value, JoinSideRef):
        return value.name
    if isinstance(value, str) and is_plain_ident(value):
        return value
    raise QueryBuildError(f"Join keys must be columns or column names, got {value!r}")


def _render_tabular(query: Query, pretty: bool, indent: int) -> str:
    from .query import TableSource

    if not query.ops and isinstance(query.source, TableSource):
        return query.source.render()
    if pretty:
        inner = query.render(pretty=True, inline=True, indent=indent + 1)
        pad = INDENT * (indent + 1)
        return f"(\n{pad}{inner}\n{INDENT * indent})"
    return f"({query.render(inline=True)})"


class Join(Operator):
    name = "join"

    def __init__(self, right: Any, on: Any, kind: str | None = None, hint: dict[str, str] | None = None,
                 keyword: str = "join"):
        if kind is not None:
            kind = _JOIN_ALIASES.get(kind.lower(), kind.lower())
            if kind not in JOIN_KINDS:
                raise QueryBuildError(f"Unknown join kind {kind!r}. Use one of: {', '.join(JOIN_KINDS)}")
        self.kind = kind
        self.right = as_query(right)
        self.keys = _join_keys(on)
        self.hint = hint or {}
        self.keyword = keyword
        self.name = keyword

    def children(self) -> Iterable[Node]:
        return (self.right,)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        parts = [self.keyword]
        if self.kind:
            parts.append(f"kind={self.kind}")
        for k, v in self.hint.items():
            if not re.fullmatch(r"[A-Za-z_.]+", k) or not re.fullmatch(r"[A-Za-z0-9_]+", str(v)):
                raise QueryBuildError(f"Invalid join hint {k}={v}")
            parts.append(f"hint.{k}={v}")
        parts.append(_render_tabular(self.right, pretty, indent))
        parts.append("on " + ", ".join(k.render() for k in self.keys))
        return " ".join(parts)


def join(right: Any, on: Any, kind: str | None = "inner", hint: dict[str, str] | None = None) -> Join:
    """Join with another table/query.

    ``kind`` defaults to ``inner`` here, not KQL's ``innerunique`` (which silently
    de-duplicates the left side). Pass ``kind=None`` to get KQL's default.
    ``on`` takes columns with the same name on both sides, ``(left_col, right_col)``
    tuples, or ``left(A) == right(B)``.
    """
    return Join(right, on, kind, hint)


def join_kind(kind: str, expr: Any = None, on: Any = None) -> Join:
    """Original API: ``join_kind("inner", OtherQuery, on=T.Col)``."""
    return Join(expr, on, kind)


def lookup(right: Any, on: Any, kind: str | None = None) -> Join:
    """``lookup``: like a leftouter join against a small dimension table, keys not duplicated."""
    if kind not in (None, "leftouter", "inner"):
        raise QueryBuildError("lookup kind must be 'leftouter' or 'inner'")
    return Join(right, on, kind, keyword="lookup")


class Union(Operator, Source):
    """``union`` works both as a pipeline start and after a pipe."""

    name = "union"
    __kql_tabular__ = True

    def __init__(self, tables: Sequence[Any], kind: str | None = None, withsource: str | None = None,
                 isfuzzy: bool | None = None):
        if not tables:
            raise QueryBuildError("union needs at least one table")
        if kind not in (None, "inner", "outer"):
            raise QueryBuildError("union kind must be 'inner' or 'outer'")
        self.tables = [as_query(t) for t in tables]
        self.kind = kind
        self.withsource = withsource
        self.isfuzzy = isfuzzy

    def children(self) -> Iterable[Node]:
        return tuple(self.tables)

    def _head(self) -> str:
        parts = ["union"]
        if self.kind:
            parts.append(f"kind={self.kind}")
        if self.withsource:
            parts.append(f"withsource={ident(self.withsource)}")
        if self.isfuzzy is not None:
            parts.append(f"isfuzzy={'true' if self.isfuzzy else 'false'}")
        return " ".join(parts)

    def render(self, pretty: bool = False, indent: int = 0) -> str:  # type: ignore[override]
        tables = ", ".join(_render_tabular(t, pretty, indent) for t in self.tables)
        return f"{self._head()} {tables}"

    def __or__(self, operator: Any) -> Query:
        return Query(self) | operator


def union(*tables: Any, kind: str | None = None, withsource: str | None = None,
          isfuzzy: bool | None = None) -> Union:
    """``union``: rows of several tables or queries together (``withsource=`` adds a column naming the source)."""
    return Union(tables, kind, withsource, isfuzzy)


# ---------------------------------------------------------------------------
# Expanding / parsing / series
# ---------------------------------------------------------------------------
class MvExpand(Operator):
    name = "mv-expand"

    def __init__(self, column: Node, to_type: KqlType | None, limit_: int | None):
        self.column = column
        self.to_type = to_type
        self.limit = limit_

    def children(self) -> Iterable[Node]:
        return (self.column,)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        out = f"mv-expand {self.column.render()}"
        if self.to_type:
            out += f" to typeof({self.to_type.value})"
        if self.limit is not None:
            out += f" limit {self.limit}"
        return out


def mv_expand(column: Any = None, to_type: KqlType | str | None = None, limit: int | None = None,
              **named: Any) -> MvExpand:
    """One row per element of a dynamic array: ``mv_expand(T.RecipientDetails)``."""
    if named:
        if column is not None or len(named) != 1:
            raise QueryBuildError("mv_expand takes one column (optionally as name=column)")
        (name, value), = named.items()
        node: Node = Alias(pascal(name), colref(value))
    else:
        node = colref(column)
    return MvExpand(node, KqlType.parse(to_type) if to_type else None, limit)


class Parse(Operator):
    name = "parse"

    def __init__(self, source: Node, pattern: Sequence[Any], kind: str | None):
        if kind not in (None, "simple", "regex", "relaxed"):
            raise QueryBuildError("parse kind must be simple, regex or relaxed")
        self.source = source
        self.kind = kind
        self.pattern: list[Any] = []
        for item in pattern:
            if isinstance(item, tuple):
                name, t = item
                self.pattern.append((str(name), KqlType.parse(t)))
            elif item == "*":
                self.pattern.append("*")
            elif isinstance(item, str):
                self.pattern.append(item)
            else:
                raise QueryBuildError(f"parse pattern items are strings, '*' or (name, type): {item!r}")

    def children(self) -> Iterable[Node]:
        return (self.source,)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        bits = []
        for item in self.pattern:
            if isinstance(item, tuple):
                bits.append(f"{ident(item[0])}:{item[1].value}")
            elif item == "*":
                bits.append("*")
            else:
                bits.append(quote_string(item))
        kind = f" kind={self.kind}" if self.kind else ""
        return f"parse{kind} {self.source.render()} with {' '.join(bits)}"


def parse(source: Any, *pattern: Any, kind: str | None = None) -> Parse:
    """``parse(T.ProcessCommandLine, "-enc ", ("Payload", "string"), " ", "*")``."""
    return Parse(colref(source), pattern, kind)


class MakeSeries(Operator):
    name = "make-series"

    def __init__(self, aggs: list[Node], on: Node, step: Node, start: Node | None, end: Node | None,
                 by: list[Node], default: Any):
        self.aggs, self.on, self.step = aggs, on, step
        self.start, self.end, self.by, self.default = start, end, by, default

    def children(self) -> Iterable[Node]:
        nodes = [*self.aggs, self.on, self.step, *self.by]
        return tuple(nodes + [n for n in (self.start, self.end) if n is not None])

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        aggs = ", ".join(f"{a.render()} default={to_literal(self.default)}" for a in self.aggs)
        out = f"make-series {aggs} on {self.on.render()}"
        if self.start is not None:
            out += f" from {self.start.render()}"
        if self.end is not None:
            out += f" to {self.end.render()}"
        out += f" step {self.step.render()}"
        if self.by:
            out += f" by {_join(self.by)}"
        return out


def make_series(*aggs: Any, on: Any, step: Any, start: Any = None, end: Any = None, by: Any = None,
                default: Any = 0, **named: Any) -> MakeSeries:
    """``make-series``: aggregate into arrays over evenly spaced time steps, for series_* analysis."""
    items = [_normalize_agg(a) for a in aggs] + [Alias(pascal(k), _normalize_agg(v)) for k, v in named.items()]
    if not items:
        raise QueryBuildError("make_series needs an aggregation")
    return MakeSeries(items, colref(on), lit(coerce_time(step)),
                      None if start is None else lit(start), None if end is None else lit(end),
                      _by_list(by), default)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
VISUALIZATIONS = (
    "anomalychart", "areachart", "barchart", "card", "columnchart", "ladderchart",
    "linechart", "piechart", "pivotchart", "scatterchart", "stackedareachart",
    "table", "timechart", "timepivot", "treemap",
)
_RENDER_PROPS = {
    "accumulate", "kind", "legend", "series", "ymin", "ymax", "title", "xaxis",
    "xcolumn", "xtitle", "yaxis", "ycolumns", "ysplit", "ytitle", "anomalycolumns",
}


_TEXT_PROPS = {"title", "xtitle", "ytitle"}


class Render(Operator):
    name = "render"

    def __init__(self, visualization: str, props: dict[str, Any]):
        if visualization not in VISUALIZATIONS:
            raise QueryBuildError(f"Unknown visualization {visualization!r}. Use one of: {', '.join(VISUALIZATIONS)}")
        unknown = set(props) - _RENDER_PROPS
        if unknown:
            raise QueryBuildError(f"Unknown render properties: {sorted(unknown)}")
        self.visualization = visualization
        self.props = props

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        out = f"render {self.visualization}"
        if self.props:
            out += " with (" + ", ".join(
                f"{k}={quote_string(str(v)) if k in _TEXT_PROPS else _prop(v)}" for k, v in self.props.items()) + ")"
        return out


def _prop(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return ", ".join(getattr(v, "name", str(v)) for v in value)
    if isinstance(value, ColumnRef):
        return value.name
    text = str(value)
    return text if re.fullmatch(r"[A-Za-z0-9_]+", text) else quote_string(text)


def render(visualization: str, **props: Any) -> Render:
    """Chart hint, always last: ``render("timechart", title="Logons")``."""
    return Render(visualization, props)


class As(Operator):
    name = "as"

    def __init__(self, name: str):
        if not is_plain_ident(name):
            raise QueryBuildError(f"Invalid name for as: {name!r}")
        self.alias = name

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"as {self.alias}"


def as_(name: str) -> As:
    """``as name``: name the result so later steps (or a union) can refer to it."""
    return As(name)



# ---------------------------------------------------------------------------
# Sub-pipelines: mv-apply, partition
# ---------------------------------------------------------------------------
def _subpipeline(ops: Any) -> list[Operator]:
    if ops is None:
        raise QueryBuildError("needs on=[operators]")
    if isinstance(ops, (Operator, str)):
        ops = [ops]
    out = [as_operator(o) for o in ops]
    if not out:
        raise QueryBuildError("the sub-pipeline needs at least one operator")
    return out


def _render_subpipeline(ops: Sequence[Operator]) -> str:
    return "(" + " | ".join(o.render() for o in ops) + ")"


class MvApply(Operator):
    name = "mv-apply"

    def __init__(self, items: list[tuple[Node, KqlType | None]], ops: list[Operator]):
        if not items:
            raise QueryBuildError("mv_apply needs at least one column")
        self.items = items
        self.ops = ops

    def children(self) -> Iterable[Node]:
        return (*[n for n, _ in self.items], *self.ops)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        cols = ", ".join(n.render() + (f" to typeof({t.value})" if t else "") for n, t in self.items)
        return f"mv-apply {cols} on {_render_subpipeline(self.ops)}"


def mv_apply(*columns: Any, on: Any, to_type: KqlType | str | None = None, **named: Any) -> MvApply:
    """Run a small pipeline over each row's array elements, e.g. the top item per row::

        mv_apply(x=T.Scores, to_type="long", on=[top(1, col("X"))])
    """
    t = KqlType.parse(to_type) if to_type else None
    items: list[tuple[Node, KqlType | None]] = [(colref(c), t) for c in columns]
    items += [(Alias(pascal(k), colref(v)), t) for k, v in named.items()]
    return MvApply(items, _subpipeline(on))


class Partition(Operator):
    name = "partition"

    def __init__(self, by: Node, ops: list[Operator], strategy: str | None):
        if strategy not in (None, "native", "shuffle", "legacy"):
            raise QueryBuildError("partition strategy must be native, shuffle or legacy")
        self.by = by
        self.ops = ops
        self.strategy = strategy

    def children(self) -> Iterable[Node]:
        return (self.by, *self.ops)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        hint = f" hint.strategy={self.strategy}" if self.strategy else ""
        return f"partition{hint} by {self.by.render()} {_render_subpipeline(self.ops)}"


def partition(by: Any, *ops: Any, strategy: str | None = None) -> Partition:
    """Run a pipeline per group: ``partition(T.DeviceName, top(3, T.Timestamp))`` = latest 3 per device."""
    return Partition(colref(by), _subpipeline(list(ops)), strategy)


# ---------------------------------------------------------------------------
# top-nested, sample-distinct
# ---------------------------------------------------------------------------
class NestedLevel:
    def __init__(self, n: int | None, of: Node, by: Node, order: str):
        if n is not None:
            _positive_int(n, "top-nested")
        if order not in ("asc", "desc"):
            raise QueryBuildError("order must be 'asc' or 'desc'")
        self.n, self.of, self.by, self.order = n, of, by, order

    def render(self) -> str:
        n = f"{self.n} " if self.n is not None else ""
        return f"top-nested {n}of {self.of.render()} by {self.by.render()} {self.order}"


def nested(n: int | None, of: Any, by: Any = None, order: str = "desc", **named: Any) -> NestedLevel:
    """One level of top_nested. ``by`` defaults to count(); ``n=None`` keeps every value."""
    if named:
        (k, v), = named.items()
        agg: Node = Alias(pascal(k), _normalize_agg(v))
    else:
        agg = _normalize_agg(by) if by is not None else FuncCall("count", [], kql_type=KqlType.long)
    return NestedLevel(n, colref(of), agg, order)


class TopNested(Operator):
    name = "top-nested"

    def __init__(self, levels: list[NestedLevel]):
        if not levels:
            raise QueryBuildError("top_nested needs at least one level")
        self.levels = levels

    def children(self) -> Iterable[Node]:
        return tuple(x for lv in self.levels for x in (lv.of, lv.by))

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return ", ".join(lv.render() for lv in self.levels)


def top_nested(*levels: NestedLevel) -> TopNested:
    """Hierarchical top-N: ``top_nested(nested(5, T.DeviceName), nested(3, T.AccountName))``."""
    return TopNested(list(levels))


class SampleDistinct(Operator):
    name = "sample-distinct"

    def __init__(self, n: int, column: Node):
        self.n = _positive_int(n, "sample-distinct")
        self.column = column

    def children(self) -> Iterable[Node]:
        return (self.column,)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"sample-distinct {self.n} of {self.column.render()}"


def sample_distinct(n: int, column: Any) -> SampleDistinct:
    """``sample-distinct n of col``: up to n distinct values of a column."""
    return SampleDistinct(n, colref(column))


# ---------------------------------------------------------------------------
# evaluate plugins
# ---------------------------------------------------------------------------
class Evaluate(Operator):
    name = "evaluate"

    def __init__(self, plugin: str, args: Sequence[Any], hints: dict[str, Any] | None = None):
        if not is_plain_ident(plugin):
            raise QueryBuildError(f"Invalid plugin name {plugin!r}")
        self.plugin = plugin
        self.args = [a if isinstance(a, Node) else lit(a) for a in args]
        self.hints = hints or {}
        for k, v in self.hints.items():
            if not re.fullmatch(r"[A-Za-z_.]+", k) or not re.fullmatch(r"[A-Za-z0-9_]+", str(v)):
                raise QueryBuildError(f"Invalid evaluate hint {k}={v}")

    def children(self) -> Iterable[Node]:
        return tuple(self.args)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        hints = "".join(f" hint.{k}={v}" for k, v in self.hints.items())
        return f"evaluate{hints} {self.plugin}({_join(self.args)})"


def evaluate(plugin: str, *args: Any, **hints: Any) -> Evaluate:
    """Any plugin: ``evaluate("autocluster")``, ``evaluate("ipv4_lookup", "Ranges", T.IP, col("Net"))``.

    Strings are literals here; pass columns as columns.
    """
    return Evaluate(plugin, args, hints)


def bag_unpack(column: Any, prefix: str | None = None) -> Evaluate:
    """Spread a property bag into columns: ``bag_unpack(T.AdditionalFields)``."""
    args: list[Any] = [colref(column)]
    if prefix is not None:
        args.append(prefix)
    return Evaluate("bag_unpack", args)


def pivot(column: Any, aggregation: Any = None, *by: Any) -> Evaluate:
    """One output column per distinct value of ``column`` (count by default)."""
    args: list[Any] = [colref(column)]
    if aggregation is not None:
        args.append(_normalize_agg(aggregation))
    args += [colref(b) for b in by]
    return Evaluate("pivot", args)


def narrow() -> Evaluate:
    """Unpivot every row into (Row, Column, Value) triples."""
    return Evaluate("narrow", [])


# ---------------------------------------------------------------------------
# search
# ---------------------------------------------------------------------------
class Search(Operator, Source):
    """``search "term"`` / ``search in (T1, T2) Col has "x"``. Works as a start or after a pipe."""

    name = "search"
    __kql_tabular__ = True

    def __init__(self, predicate: Any, tables: Sequence[Any] | None, case_sensitive: bool):
        if isinstance(predicate, str):
            self.term: str | None = predicate
            self.predicate: Node | None = None
        else:
            self.term = None
            self.predicate = lit(predicate)
        self.tables = [as_query(t) for t in tables] if tables else []
        self.case_sensitive = case_sensitive

    def children(self) -> Iterable[Node]:
        return (*self.tables, *((self.predicate,) if self.predicate is not None else ()))

    def render(self, pretty: bool = False, indent: int = 0) -> str:  # type: ignore[override]
        parts = ["search"]
        if self.case_sensitive:
            parts.append("kind=case_sensitive")
        if self.tables:
            parts.append("in (" + ", ".join(_render_tabular(t, False, 0) for t in self.tables) + ")")
        parts.append(quote_string(self.term) if self.term is not None else self.predicate.render())  # type: ignore[union-attr]
        return " ".join(parts)

    def __or__(self, operator: Any) -> Query:
        return Query(self) | operator


def search(predicate: Any, *, tables: Sequence[Any] | None = None, case_sensitive: bool = False) -> Search:
    """Free-text search across columns (and tables). Slow on big tables: scope it first."""
    return Search(predicate, tables, case_sensitive)




# ---------------------------------------------------------------------------
# find, top-hitters
# ---------------------------------------------------------------------------
class Find(Operator, Source):
    """``find in (T1, T2) where SHA256 == "..." [project A, B]``: one condition across tables.

    Output: ``source_`` (the table), then the requested columns, or by default the columns
    every table shares plus ``pack_`` holding the rest of each row.
    """

    name = "find"
    __kql_tabular__ = True

    def __init__(self, predicate: Any, tables: Sequence[Any], columns: Sequence[Any] | None):
        if not tables:
            raise QueryBuildError("find needs tables=[...]")
        self.tables = [as_query(t) for t in tables]
        self.predicate = Raw(predicate) if isinstance(predicate, str) else lit(predicate)
        self.columns = [colref(c) for c in columns] if columns else []

    def children(self) -> Iterable[Node]:
        return (*self.tables, self.predicate, *self.columns)

    def render(self, pretty: bool = False, indent: int = 0) -> str:  # type: ignore[override]
        tables = ", ".join(_render_tabular(t, False, 0) for t in self.tables)
        out = f"find in ({tables}) where {self.predicate.render()}"
        if self.columns:
            out += f" project {_join(self.columns)}"
        return out

    def __or__(self, operator: Any) -> Query:
        return Query(self) | operator


def find(predicate: Any, *, tables: Sequence[Any], project: Sequence[Any] | None = None) -> Find:
    """``find(T.SHA256 == h, tables=[DeviceProcessEvents, DeviceFileEvents])``."""
    return Find(predicate, tables, project)


class TopHitters(Operator):
    name = "top-hitters"

    def __init__(self, n: int, of: Node, by: Node | None):
        self.n = _positive_int(n, "top-hitters")
        self.of = of
        self.by = by

    def children(self) -> Iterable[Node]:
        return (self.of,) + ((self.by,) if self.by is not None else ())

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        by = f" by {self.by.render()}" if self.by is not None else ""
        return f"top-hitters {self.n} of {self.of.render()}{by}"


def top_hitters(n: int, of: Any, by: Any = None) -> TopHitters:
    """Most frequent values (or largest sums of ``by``). The lab computes it exactly."""
    return TopHitters(n, colref(of), None if by is None else colref(by))
