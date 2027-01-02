"""The expression tree.

Everything you write inside ``where(...)``, ``extend(...)`` or ``summarize(...)`` builds
one of these nodes instead of a string. A node knows how to render itself as KQL and
what its children are, which is what lets the same query be printed, validated, and
run against the local lab engine.

Python's ``and`` / ``or`` / ``not`` can't be overloaded, so combine conditions with
``&``, ``|`` and ``~`` (wrap each side in parentheses, Python binds ``&`` tighter than
``==``)::

    (DeviceEvents.ActionType == "LogonFailed") & DeviceEvents.DeviceName.has("srv")
"""
from __future__ import annotations

import datetime as _dt
from typing import Any, Iterable, Iterator, Sequence

from .errors import QueryBuildError
from .literals import ident, is_plain_ident, to_literal
from .kqltypes import KqlType, infer_type

# Operator precedence, low to high.
P_OR, P_AND, P_CMP, P_ADD, P_MUL, P_UNARY, P_ATOM = 1, 2, 3, 4, 5, 6, 100

AGGREGATES = frozenset(
    {
        "count", "countif", "dcount", "dcountif", "sum", "sumif", "avg", "avgif",
        "min", "max", "minif", "maxif", "make_set", "make_set_if", "make_list",
        "make_list_if", "make_bag", "make_bag_if", "arg_max", "arg_min",
        "percentile", "percentiles", "percentiles_array", "stdev", "stdevif",
        "variance", "varianceif", "take_any", "take_anyif", "any", "hll",
        "hll_merge", "tdigest", "tdigest_merge", "binary_all_and", "binary_all_or",
        "binary_all_xor", "count_distinct", "make_list_with_nulls", "hll_if", "stdevp", "variancep",
        "buildschema", "count_distinctif", "percentilew", "percentilesw", "percentilesw_array", "variancepif",
    }
)


class Node:
    """Anything that appears in a query tree."""

    def render(self) -> str:  # pragma: no cover - abstract
        raise NotImplementedError

    def children(self) -> Iterable["Node"]:
        return ()

    def walk(self) -> Iterator["Node"]:
        """Depth-first walk over this node and everything under it."""
        yield self
        for child in self.children():
            yield from child.walk()

    def __str__(self) -> str:
        return self.render()


class Expr(Node):
    """A scalar expression. Python operators on it build bigger expressions."""

    precedence = P_ATOM
    kql_type: KqlType | None = None

    # Comparisons return expressions, so keep identity hashing for dict/set use.
    __hash__ = object.__hash__

    def __bool__(self) -> bool:
        raise TypeError(
            "A KQL expression has no truth value. Use & (and), | (or), ~ (not) "
            "and wrap each comparison in parentheses."
        )

    # -- comparison -----------------------------------------------------------
    def __eq__(self, other: Any) -> "Expr":  # type: ignore[override]
        if other is None:
            return FuncCall("isnull", [self])
        return BinaryOp("==", self, other)

    def __ne__(self, other: Any) -> "Expr":  # type: ignore[override]
        if other is None:
            return FuncCall("isnotnull", [self])
        return BinaryOp("!=", self, other)

    def __lt__(self, other: Any) -> "Expr":
        return BinaryOp("<", self, other)

    def __le__(self, other: Any) -> "Expr":
        return BinaryOp("<=", self, other)

    def __gt__(self, other: Any) -> "Expr":
        return BinaryOp(">", self, other)

    def __ge__(self, other: Any) -> "Expr":
        return BinaryOp(">=", self, other)

    # -- logic ----------------------------------------------------------------
    def __and__(self, other: Any) -> "Expr":
        return BinaryOp("and", self, other)

    def __rand__(self, other: Any) -> "Expr":
        return BinaryOp("and", other, self)

    def __or__(self, other: Any) -> "Expr":
        return BinaryOp("or", self, other)

    def __ror__(self, other: Any) -> "Expr":
        return BinaryOp("or", other, self)

    def __invert__(self) -> "Expr":
        return FuncCall("not", [self])

    # -- arithmetic -----------------------------------------------------------
    def __add__(self, other: Any) -> "Expr":
        return BinaryOp("+", self, other)

    def __radd__(self, other: Any) -> "Expr":
        return BinaryOp("+", other, self)

    def __sub__(self, other: Any) -> "Expr":
        return BinaryOp("-", self, other)

    def __rsub__(self, other: Any) -> "Expr":
        return BinaryOp("-", other, self)

    def __mul__(self, other: Any) -> "Expr":
        return BinaryOp("*", self, other)

    def __rmul__(self, other: Any) -> "Expr":
        return BinaryOp("*", other, self)

    def __truediv__(self, other: Any) -> "Expr":
        return BinaryOp("/", self, other)

    def __rtruediv__(self, other: Any) -> "Expr":
        return BinaryOp("/", other, self)

    def __mod__(self, other: Any) -> "Expr":
        return BinaryOp("%", self, other)

    def __rmod__(self, other: Any) -> "Expr":
        return BinaryOp("%", other, self)

    def __neg__(self) -> "Expr":
        return UnaryMinus(self)

    # -- dynamic access: AdditionalFields["Key"], RecipientDetails[0] ----------
    def __getitem__(self, key: str | int) -> "Expr":
        return Index(self, key)

    # -- equality variants ----------------------------------------------------
    def ieq(self, other: Any) -> "Expr":
        """Case-insensitive equality (``=~``)."""
        return BinaryOp("=~", self, other)

    def ine(self, other: Any) -> "Expr":
        """Case-insensitive inequality (``!~``)."""
        return BinaryOp("!~", self, other)

    # -- string operators -----------------------------------------------------
    def _str_op(self, base: str, value: Any, case_sensitive: bool, negate: bool) -> "Expr":
        op = ("!" if negate else "") + base + ("_cs" if case_sensitive else "")
        return BinaryOp(op, self, value)

    def has(self, term: Any, case_sensitive: bool = False, negate: bool = False) -> "Expr":
        """Whole-term match. Faster than ``contains`` because it uses the term index."""
        return self._str_op("has", term, case_sensitive, negate)

    def not_has(self, term: Any, case_sensitive: bool = False) -> "Expr":
        """``!has``: the column does not contain the whole term (case-insensitive unless case_sensitive)."""
        return self.has(term, case_sensitive, negate=True)

    def contains(self, sub: Any, case_sensitive: bool = False, negate: bool = False) -> "Expr":
        """Substring match anywhere in the value."""
        return self._str_op("contains", sub, case_sensitive, negate)

    def not_contains(self, sub: Any, case_sensitive: bool = False) -> "Expr":
        """``!contains``: the text does not contain the substring anywhere."""
        return self.contains(sub, case_sensitive, negate=True)

    def startswith(self, prefix: Any, case_sensitive: bool = False, negate: bool = False) -> "Expr":
        """``startswith``: text begins with prefix (``startswith_cs`` if case_sensitive, ``!startswith`` if negate)."""
        return self._str_op("startswith", prefix, case_sensitive, negate)

    def endswith(self, suffix: Any, case_sensitive: bool = False, negate: bool = False) -> "Expr":
        """``endswith``: text ends with suffix (``endswith_cs`` if case_sensitive, ``!endswith`` if negate)."""
        return self._str_op("endswith", suffix, case_sensitive, negate)

    def hasprefix(self, prefix: Any, case_sensitive: bool = False, negate: bool = False) -> "Expr":
        """``hasprefix``: some whole term in the text starts with prefix (indexed, faster than startswith)."""
        return self._str_op("hasprefix", prefix, case_sensitive, negate)

    def hassuffix(self, suffix: Any, case_sensitive: bool = False, negate: bool = False) -> "Expr":
        """``hassuffix``: some whole term in the text ends with suffix."""
        return self._str_op("hassuffix", suffix, case_sensitive, negate)

    def matches_regex(self, pattern: str) -> "Expr":
        """``matches regex``: the whole value matches the regular expression (RE2 syntax in Kusto)."""
        return BinaryOp("matches regex", self, pattern)

    def has_any(self, *terms: Any) -> "Expr":
        """True when any of the terms appears as a whole term."""
        return InList("has_any", self, terms)

    def has_all(self, *terms: Any) -> "Expr":
        """``has_all(...)``: the text contains every one of the terms."""
        return InList("has_all", self, terms)

    # -- membership / ranges --------------------------------------------------
    def in_(self, *values: Any, case_sensitive: bool = True) -> "Expr":
        """``Col in (...)``. Accepts values, one list, a let variable or a subquery."""
        return InList("in" if case_sensitive else "in~", self, values)

    is_in = in_  # name from the original project

    def in_ci(self, *values: Any) -> "Expr":
        """Case-insensitive membership (``in~``)."""
        return InList("in~", self, values)

    def not_in(self, *values: Any, case_sensitive: bool = True) -> "Expr":
        """``!in`` (or ``!in~`` when case_sensitive=False): the value is none of the given values."""
        return InList("!in" if case_sensitive else "!in~", self, values)

    def between(self, low: Any, high: Any) -> "Expr":
        """Inclusive range: ``Col between (low .. high)``."""
        return Between(self, low, high)

    def not_between(self, low: Any, high: Any) -> "Expr":
        """``!between (low .. high)``: outside the inclusive range."""
        return Between(self, low, high, negate=True)

    # -- null / empty ---------------------------------------------------------
    def isempty(self) -> "Expr":
        """``isempty(x)``: null or the empty string."""
        return FuncCall("isempty", [self])

    def isnotempty(self) -> "Expr":
        """``isnotempty(x)``: not null and not the empty string."""
        return FuncCall("isnotempty", [self])

    def isnull(self) -> "Expr":
        """``isnull(x)``: null (strings are never null in Kusto; use isempty for them)."""
        return FuncCall("isnull", [self])

    def isnotnull(self) -> "Expr":
        """``isnotnull(x)``: anything but null."""
        return FuncCall("isnotnull", [self])

    # -- common scalar functions ----------------------------------------------
    def bin(self, size: Any) -> "Expr":
        """Round down to a bucket: ``bin(Timestamp, 1h)``. Strings like "1h" become timespans."""
        if isinstance(size, str):
            from .functions import timespan

            size = timespan(size)
        return FuncCall("bin", [self, size])

    def tostring(self) -> "Expr":
        """``tostring(x)``: convert to string (dynamic values become JSON text)."""
        return FuncCall("tostring", [self], kql_type=KqlType.string)

    def tolower(self) -> "Expr":
        """``tolower(x)``."""
        return FuncCall("tolower", [self], kql_type=KqlType.string)

    def toupper(self) -> "Expr":
        """``toupper(x)``."""
        return FuncCall("toupper", [self], kql_type=KqlType.string)

    def strlen(self) -> "Expr":
        """``strlen(x)``: length in characters."""
        return FuncCall("strlen", [self], kql_type=KqlType.long)

    def split(self, delimiter: str) -> "Expr":
        """``split(x, delimiter)``: a dynamic array of the parts."""
        return FuncCall("split", [self, delimiter], kql_type=KqlType.dynamic)

    def extract(self, regex: str, group: int = 1) -> "Expr":
        """``extract(regex, group, x)``: the text captured by a regex group, or empty."""
        return FuncCall("extract", [regex, group, self], kql_type=KqlType.string)

    def to(self, kql_type: KqlType | str) -> "Expr":
        """Convert: ``.to("long")`` -> ``tolong(Col)``."""
        t = KqlType.parse(kql_type)
        fn = {KqlType.dynamic: "todynamic", KqlType.real: "toreal"}.get(t, f"to{t.value}")
        return FuncCall(fn, [self], kql_type=t)

    # -- aggregations (inside summarize) --------------------------------------
    def count(self) -> "Expr":
        """Renders ``count(x)``. For KQL's usual row count, ``count()``, use ``F.count()``."""
        return FuncCall("count", [self], kql_type=KqlType.long)

    def dcount(self, accuracy: int | None = None) -> "Expr":
        """``dcount(x)``: number of distinct values (approximate in Kusto for large sets)."""
        args: list[Any] = [self] if accuracy is None else [self, accuracy]
        return FuncCall("dcount", args, kql_type=KqlType.long)

    def sum(self) -> "Expr":
        """``sum(x)`` aggregation."""
        return FuncCall("sum", [self])

    def avg(self) -> "Expr":
        """``avg(x)`` aggregation."""
        return FuncCall("avg", [self], kql_type=KqlType.real)

    def min(self) -> "Expr":
        """``min(x)`` aggregation."""
        return FuncCall("min", [self], kql_type=self.kql_type)

    def max(self) -> "Expr":
        """``max(x)`` aggregation."""
        return FuncCall("max", [self], kql_type=self.kql_type)

    def make_set(self, max_size: int | None = None) -> "Expr":
        """``make_set(x)``: list of distinct values (nulls skipped, empty strings kept), optionally capped."""
        args: list[Any] = [self] if max_size is None else [self, max_size]
        return FuncCall("make_set", args, kql_type=KqlType.dynamic)

    def make_list(self, max_size: int | None = None) -> "Expr":
        """``make_list(x)``: list of all values in order, optionally capped."""
        args: list[Any] = [self] if max_size is None else [self, max_size]
        return FuncCall("make_list", args, kql_type=KqlType.dynamic)

    def percentile(self, p: float = 95) -> "Expr":
        """``percentile(x, p)``: the p-th percentile."""
        return FuncCall("percentile", [self, _clamp_pct(p)])

    def take_any(self) -> "Expr":
        """``take_any(x)``: any one value from the group."""
        return FuncCall("take_any", [self], kql_type=self.kql_type)

    # -- naming / sorting -----------------------------------------------------
    def alias(self, name: str | Sequence[str]) -> "Alias | MultiAlias":
        """Name the result: ``count().alias("Logons")`` -> ``Logons = count()``.

        A tuple/list of names assigns a multi-value function's outputs:
        ``F.series_decompose_anomalies(y).alias(("Flags", "Score", "Baseline"))``.
        """
        if isinstance(name, (tuple, list)):
            return MultiAlias(name, self)
        return Alias(name, self)

    as_ = alias
    label = alias

    def asc(self, nulls: str | None = None) -> "SortKey":
        """Sort key, ascending (``nulls='first'|'last'`` to override where nulls go)."""
        return SortKey(self, "asc", nulls)

    def desc(self, nulls: str | None = None) -> "SortKey":
        """Sort key, descending (the KQL default for sort and top)."""
        return SortKey(self, "desc", nulls)


def _clamp_pct(p: float) -> float:
    if not 0 <= p <= 100:
        raise QueryBuildError(f"Percentile must be between 0 and 100, got {p}")
    return p


def lit(value: Any) -> Expr:
    """Wrap a Python value as an expression (expressions pass through)."""
    if isinstance(value, Expr):
        return value
    from .query import Query  # local import: query depends on expr

    if isinstance(value, Query) or getattr(value, "__kql_tabular__", False):
        raise QueryBuildError(
            "A tabular query can't be used as a scalar value here. "
            "Use it inside in_(...) or wrap it with F.toscalar(...)."
        )
    return Literal(value)


# ---------------------------------------------------------------------------
# Leaf nodes
# ---------------------------------------------------------------------------
class Literal(Expr):
    def __init__(self, value: Any, kql_type: KqlType | str | None = None):
        self.value = value
        self.kql_type = KqlType.parse(kql_type) if kql_type else infer_type(value)

    def render(self) -> str:
        return to_literal(self.value, self.kql_type)

    def __repr__(self) -> str:
        return f"Literal({self.value!r})"


class Raw(Expr):
    """Verbatim KQL. The escape hatch for anything the DSL doesn't cover yet."""

    def __init__(self, text: str, kql_type: KqlType | str | None = None):
        self.text = str(text)
        self.kql_type = KqlType.parse(kql_type) if kql_type else None

    def render(self) -> str:
        return self.text

    def __repr__(self) -> str:
        return f"Raw({self.text!r})"


class Star(Expr):
    """``*`` as used in ``arg_max(Timestamp, *)`` or ``distinct *``."""

    def render(self) -> str:
        return "*"


STAR = Star()


class ColumnRef(Expr):
    """A reference to a column by name. Table columns are a subclass of this."""

    def __init__(self, name: str, kql_type: KqlType | str | None = None, table: str | None = None):
        self.name = name
        self.kql_type = KqlType.parse(kql_type) if kql_type else None
        self.table = table

    def render(self) -> str:
        return ident(self.name)

    def __repr__(self) -> str:
        where = f"{self.table}." if self.table else ""
        return f"ColumnRef({where}{self.name})"


def col(name: str, kql_type: KqlType | str | None = None) -> ColumnRef:
    """Refer to a column by name, e.g. one created by ``extend`` or ``summarize``."""
    return ColumnRef(name, kql_type)


class JoinSideRef(Expr):
    """``$left.Column`` / ``$right.Column`` inside a join condition."""

    def __init__(self, side: str, column: Any):
        if side not in ("left", "right"):
            raise QueryBuildError("side must be 'left' or 'right'")
        self.side = side
        self.name = column.name if isinstance(column, ColumnRef) else str(column)

    def render(self) -> str:
        return f"${self.side}.{ident(self.name)}"


# ---------------------------------------------------------------------------
# Composite nodes
# ---------------------------------------------------------------------------
_PRECEDENCE = {
    "or": P_OR, "and": P_AND,
    "+": P_ADD, "-": P_ADD, "*": P_MUL, "/": P_MUL, "%": P_MUL,
}
_ASSOCIATIVE = {"or", "and", "+", "*"}


class BinaryOp(Expr):
    def __init__(self, op: str, left: Any, right: Any):
        self.op = op
        self.left = lit(left)
        self.right = lit(right)
        self.precedence = _PRECEDENCE.get(op, P_CMP)
        if self.precedence == P_CMP or op in ("and", "or"):
            self.kql_type = KqlType.bool
        else:
            self.kql_type = _arith_type(op, self.left.kql_type, self.right.kql_type)

    def children(self) -> Iterable[Node]:
        return (self.left, self.right)

    def render(self) -> str:
        left = self.left.render()
        if self.left.precedence < self.precedence:
            left = f"({left})"
        right = self.right.render()
        if self.right.precedence < self.precedence or (
            self.right.precedence == self.precedence and self.op not in _ASSOCIATIVE
        ):
            right = f"({right})"
        return f"{left} {self.op} {right}"

    def __repr__(self) -> str:
        return f"BinaryOp({self.op!r}, {self.left!r}, {self.right!r})"


def _arith_type(op: str, a: KqlType | None, b: KqlType | None) -> KqlType | None:
    if a is KqlType.datetime and b is KqlType.datetime and op == "-":
        return KqlType.timespan
    if KqlType.datetime in (a, b):
        return KqlType.datetime
    if KqlType.timespan in (a, b):
        return KqlType.timespan
    if KqlType.real in (a, b) or op == "/" and a is not None:
        return KqlType.real if (a and a.is_numeric) or (b and b.is_numeric) else None
    if a in (KqlType.long, KqlType.int) and b in (KqlType.long, KqlType.int):
        return KqlType.long
    return a or b


class UnaryMinus(Expr):
    precedence = P_UNARY

    def __init__(self, operand: Any):
        self.operand = lit(operand)
        self.kql_type = self.operand.kql_type

    def children(self) -> Iterable[Node]:
        return (self.operand,)

    def render(self) -> str:
        inner = self.operand.render()
        if self.operand.precedence < P_ATOM:
            inner = f"({inner})"
        return f"-{inner}"


class FuncCall(Expr):
    """``name(arg, ...)``. Aggregations are FuncCalls whose name is in AGGREGATES."""

    def __init__(self, name: str, args: Sequence[Any] = (), kql_type: KqlType | str | None = None):
        if not is_plain_ident(name):
            raise QueryBuildError(f"Invalid function name: {name!r}")
        self.name = name
        self.args = [a if isinstance(a, Node) else lit(a) for a in args]
        self.kql_type = KqlType.parse(kql_type) if kql_type else None

    @property
    def is_aggregate(self) -> bool:
        return self.name in AGGREGATES

    def children(self) -> Iterable[Node]:
        return tuple(self.args)

    def render(self) -> str:
        return f"{self.name}({', '.join(_render_arg(a) for a in self.args)})"

    def __repr__(self) -> str:
        return f"FuncCall({self.name!r}, {self.args!r})"


def _render_arg(node: Node) -> str:
    from .query import Query

    if isinstance(node, Query):
        return node.render(inline=True)
    return node.render()


class Index(Expr):
    """Dynamic property / array access: ``AdditionalFields["Command"]``, ``Arr[0]``."""

    def __init__(self, base: Any, key: str | int | Expr):
        self.base = lit(base)
        self.key = key
        self.kql_type = KqlType.dynamic

    def children(self) -> Iterable[Node]:
        return (self.base,) + ((self.key,) if isinstance(self.key, Expr) else ())

    def render(self) -> str:
        base = self.base.render()
        if self.base.precedence < P_ATOM:
            base = f"({base})"
        key = self.key.render() if isinstance(self.key, Expr) else to_literal(self.key)
        return f"{base}[{key}]"


class InList(Expr):
    """``x in (...)``, ``x has_any (...)`` and friends."""

    precedence = P_CMP
    kql_type = KqlType.bool

    def __init__(self, op: str, left: Any, values: Sequence[Any]):
        self.op = op
        self.left = lit(left)
        # in_(["a", "b"]) and in_("a", "b") mean the same thing.
        if len(values) == 1 and isinstance(values[0], (list, tuple, set, frozenset)):
            values = list(values[0])
        if not values:
            raise QueryBuildError(f"{op} needs at least one value")
        self.values: list[Node] = [_as_list_item(v) for v in values]

    def children(self) -> Iterable[Node]:
        return (self.left, *self.values)

    def render(self) -> str:
        items = ", ".join(_render_arg(v) for v in self.values)
        left = self.left.render()
        if self.left.precedence <= P_CMP:
            left = f"({left})"
        return f"{left} {self.op} ({items})"


def _as_list_item(value: Any) -> Node:
    from .query import as_query

    if isinstance(value, Node):
        return value
    if getattr(value, "__kql_tabular__", False):
        return as_query(value)
    return lit(value)


class Between(Expr):
    precedence = P_CMP
    kql_type = KqlType.bool

    def __init__(self, expr: Any, low: Any, high: Any, negate: bool = False):
        self.expr = lit(expr)
        self.low = lit(low)
        self.high = lit(high)
        self.negate = negate

    def children(self) -> Iterable[Node]:
        return (self.expr, self.low, self.high)

    def render(self) -> str:
        op = "!between" if self.negate else "between"
        left = self.expr.render()
        if self.expr.precedence <= P_CMP:
            left = f"({left})"
        return f"{left} {op} ({self.low.render()} .. {self.high.render()})"


class Alias(Expr):
    """``Name = expr``. Only valid where KQL accepts assignments (project/extend/summarize)."""

    def __init__(self, name: str, expr: Any):
        self.name = str(name)
        self.expr = expr if isinstance(expr, Node) else lit(expr)
        self.kql_type = getattr(self.expr, "kql_type", None)

    def children(self) -> Iterable[Node]:
        return (self.expr,)

    def render(self) -> str:
        return f"{ident(self.name)} = {_render_arg(self.expr)}"


class MultiAlias(Expr):
    """``(A, B, C) = expr`` for functions that return several values."""

    def __init__(self, names: Sequence[str], expr: Any):
        self.names = [str(n) for n in names]
        if len(self.names) < 2:
            raise QueryBuildError("A multi-assignment needs at least two names")
        self.expr = expr if isinstance(expr, Node) else lit(expr)

    def children(self) -> Iterable[Node]:
        return (self.expr,)

    def render(self) -> str:
        return f"({', '.join(ident(n) for n in self.names)}) = {_render_arg(self.expr)}"


class SortKey(Node):
    def __init__(self, expr: Any, order: str = "desc", nulls: str | None = None):
        order = str(order).lower()
        if order in ("dsc", "descending"):
            order = "desc"
        if order in ("ascending",):
            order = "asc"
        if order not in ("asc", "desc"):
            raise QueryBuildError(f"Sort order must be 'asc' or 'desc', got {order!r}")
        if nulls is not None and nulls not in ("first", "last"):
            raise QueryBuildError(f"nulls must be 'first' or 'last', got {nulls!r}")
        self.expr = lit(expr) if not isinstance(expr, Node) else expr
        self.order = order
        self.nulls = nulls

    def children(self) -> Iterable[Node]:
        return (self.expr,)

    def render(self) -> str:
        out = f"{self.expr.render()} {self.order}"
        if self.nulls:
            out += f" nulls {self.nulls}"
        return out


# ---------------------------------------------------------------------------
# Output column naming (shared by the validator and the lab engine)
# ---------------------------------------------------------------------------
_AGG_PREFIX = {"make_set": "set", "make_list": "list", "take_any": "any", "make_bag": "bag",
               "buildschema": "schema", "percentilesw_array": "percentile"}


def first_column(expr: Node) -> str | None:
    for node in expr.walk():
        if isinstance(node, ColumnRef):
            return node.name
    return None


def infer_name(expr: Node, position: int = 1, *, grouping: bool = False) -> str:
    """The column name KQL gives an unnamed expression in project/extend/summarize."""
    if isinstance(expr, Alias):
        return expr.name
    if isinstance(expr, MultiAlias):
        return expr.names[0]
    if isinstance(expr, ColumnRef):
        return expr.name
    if isinstance(expr, FuncCall) and expr.is_aggregate:
        prefix = _AGG_PREFIX.get(expr.name, expr.name)
        if expr.name in ("count", "countif", "dcountif", "sumif", "avgif") or not expr.args:
            if expr.name == "count" and expr.args and isinstance(expr.args[0], ColumnRef):
                return f"count_{expr.args[0].name}"
            return f"{prefix}_"
        target = first_column(expr.args[0]) if expr.args else None
        if expr.name == "percentile" and len(expr.args) > 1 and target:
            return f"percentile_{target}_{_num_suffix(expr.args[1])}"
        if expr.name == "percentilew" and len(expr.args) > 2 and target:
            return f"percentile_{target}_{_num_suffix(expr.args[2])}"
        return f"{prefix}_{target}" if target else f"{prefix}_"
    if grouping:
        # Kusto keeps the column's name only through bin()-style rounding: `by bin(Timestamp, 1h)` is
        # Timestamp, but `by tolower(User)` is Column1 (checked against a real cluster).
        inner = expr
        while isinstance(inner, FuncCall) and inner.name in _NAME_KEEPING and inner.args:
            inner = inner.args[0]
        if inner is not expr or isinstance(inner, ColumnRef):
            return infer_name(inner, position, grouping=True)
    if isinstance(expr, FuncCall) and expr.name in _CONVERSIONS and len(expr.args) == 1 and isinstance(expr.args[0], Index):
        expr = expr.args[0]
    if isinstance(expr, Index):
        base = first_column(expr.base)
        if base and isinstance(expr.key, (str, int)):
            return f"{base}_{expr.key}"
    return f"Column{position}"


def percentile_columns(call: FuncCall) -> list[tuple[str, Node]]:
    """The column each percentile of an unnamed ``percentiles()`` or ``percentilesw()`` comes back in."""
    target = infer_name(call.args[0], 1, grouping=True)
    first = 2 if call.name == "percentilesw" else 1  # percentilesw(value, weight, p1, ...)
    return [(f"percentile_{target}_{_num_suffix(p)}", p) for p in call.args[first:]]


_NAME_KEEPING = frozenset({"bin", "bin_at", "floor", "bin_auto"})
_CONVERSIONS = frozenset({"tostring", "toint", "tolong", "toreal", "todouble", "todecimal", "tobool",
                          "todatetime", "totimespan", "toguid"})


def _num_suffix(node: Node) -> str:
    from .query import ScalarLet

    if isinstance(node, ScalarLet):
        node = node.value  # named after the number, not after the let
    text = node.render()
    return text.replace(".", "_")


def collect(node: Node, kind: type) -> list[Any]:
    return [n for n in node.walk() if isinstance(n, kind)]


def coerce_time(value: Any) -> Any:
    """Accept '7d' style strings where a timespan is expected."""
    if isinstance(value, str):
        from .functions import timespan

        return timespan(value)
    if isinstance(value, _dt.timedelta):
        return Literal(value)
    return value
