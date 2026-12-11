"""Scalar and aggregation functions.

Use them through the ``F`` namespace::

    from cindertrace import F
    F.ago("7d"), F.count(), F.make_set(EmailEvents.Subject), F.iff(cond, "yes", "no")

Any function the DSL hasn't wrapped is still reachable: ``F.series_decompose_anomalies(x)``
renders as ``series_decompose_anomalies(x)``.
"""
from __future__ import annotations

import datetime as _dt
from typing import Any

from .errors import KqlUnevenArgumentError, KqlValueError
from .expr import STAR, Expr, FuncCall, Literal, Raw, _clamp_pct, lit
from .literals import parse_timespan, timespan_literal
from .kqltypes import KqlType


# -- literals ----------------------------------------------------------------
def timespan(value: str | _dt.timedelta | int | float) -> Expr:
    """A timespan literal from "7d", "90m", a timedelta, or seconds."""
    return Literal(parse_timespan(value), KqlType.timespan)


def datetime(value: str | _dt.datetime | _dt.date) -> Expr:
    """A datetime literal. Strings are parsed as ISO 8601 so they can't inject KQL."""
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        try:
            value = _dt.datetime.fromisoformat(text)
        except ValueError:
            raise KqlValueError(f"Not an ISO 8601 datetime: {value!r}") from None
    return Literal(value, KqlType.datetime)


def dynamic(value: Any) -> Expr:
    """``dynamic([...])`` / ``dynamic({...})``."""
    return Literal(value if value is not None else None, KqlType.dynamic)


def null(kql_type: KqlType | str) -> Expr:
    return Literal(None, kql_type)


def raw(text: str) -> Expr:
    """Verbatim KQL text (not escaped: only use with text you wrote yourself)."""
    return Raw(text)


# -- time --------------------------------------------------------------------
def ago(span: str | _dt.timedelta | int | float) -> Expr:
    return FuncCall("ago", [timespan(span)], kql_type=KqlType.datetime)


def now(offset: str | _dt.timedelta | None = None) -> Expr:
    args = [] if offset is None else [timespan(offset)]
    return FuncCall("now", args, kql_type=KqlType.datetime)


def bin(value: Any, size: Any) -> Expr:
    if isinstance(size, str):
        size = timespan(size)
    return FuncCall("bin", [value, size])


def startofday(value: Any) -> Expr:
    return FuncCall("startofday", [value], kql_type=KqlType.datetime)


def datetime_diff(part: str, a: Any, b: Any) -> Expr:
    return FuncCall("datetime_diff", [part, a, b], kql_type=KqlType.long)


def format_datetime(value: Any, fmt: str) -> Expr:
    return FuncCall("format_datetime", [value, fmt], kql_type=KqlType.string)


# -- logic -------------------------------------------------------------------
def not_(expr: Any) -> Expr:
    return FuncCall("not", [lit(expr)], kql_type=KqlType.bool)


def iff(condition: Any, if_true: Any, if_false: Any) -> Expr:
    return FuncCall("iff", [condition, if_true, if_false])


def case(*pairs_then_else: Any) -> Expr:
    """``case(cond1, val1, cond2, val2, ..., else_value)``."""
    if len(pairs_then_else) < 3 or len(pairs_then_else) % 2 == 0:
        raise KqlValueError("case() takes condition/value pairs followed by an else value")
    return FuncCall("case", list(pairs_then_else))


def coalesce(*values: Any) -> Expr:
    return FuncCall("coalesce", list(values))


def isempty(value: Any) -> Expr:
    return FuncCall("isempty", [value], kql_type=KqlType.bool)


def isnotempty(value: Any) -> Expr:
    return FuncCall("isnotempty", [value], kql_type=KqlType.bool)


# -- strings / dynamic --------------------------------------------------------
def strcat(*values: Any) -> Expr:
    return FuncCall("strcat", list(values), kql_type=KqlType.string)


def tostring(value: Any) -> Expr:
    return FuncCall("tostring", [value], kql_type=KqlType.string)


def toint(value: Any) -> Expr:
    return FuncCall("toint", [value], kql_type=KqlType.int)


def tolong(value: Any) -> Expr:
    return FuncCall("tolong", [value], kql_type=KqlType.long)


def todatetime(value: Any) -> Expr:
    return FuncCall("todatetime", [value], kql_type=KqlType.datetime)


def parse_json(value: Any) -> Expr:
    return FuncCall("parse_json", [value], kql_type=KqlType.dynamic)


todynamic = parse_json


def split(value: Any, delimiter: str, index: int | None = None) -> Expr:
    args = [value, delimiter] + ([] if index is None else [index])
    return FuncCall("split", args, kql_type=KqlType.dynamic)


def extract(regex: str, group: int, source: Any) -> Expr:
    return FuncCall("extract", [regex, group, source], kql_type=KqlType.string)


def bag_pack(*args: Any) -> Expr:
    """``bag_pack("key1", val1, "key2", val2)`` -> a property bag."""
    if len(args) % 2:
        raise KqlUnevenArgumentError(len(args))
    return FuncCall("bag_pack", list(args), kql_type=KqlType.dynamic)


pack = bag_pack


def array_length(value: Any) -> Expr:
    return FuncCall("array_length", [value], kql_type=KqlType.long)


def toscalar(query: Any) -> Expr:
    """Use a single-value tabular result as a scalar."""
    from .query import as_query

    return FuncCall("toscalar", [as_query(query)])


# -- bitwise -----------------------------------------------------------------
def binary_and(a: Any, b: Any) -> Expr:
    return FuncCall("binary_and", [a, b], kql_type=KqlType.long)


def binary_or(a: Any, b: Any) -> Expr:
    return FuncCall("binary_or", [a, b], kql_type=KqlType.long)


def binary_xor(a: Any, b: Any) -> Expr:
    return FuncCall("binary_xor", [a, b], kql_type=KqlType.long)


def binary_not(a: Any) -> Expr:
    return FuncCall("binary_not", [a], kql_type=KqlType.long)


# -- network -----------------------------------------------------------------
def ipv4_is_private(ip: Any) -> Expr:
    return FuncCall("ipv4_is_private", [ip], kql_type=KqlType.bool)


def ipv4_is_in_range(ip: Any, cidr: str) -> Expr:
    return FuncCall("ipv4_is_in_range", [ip, cidr], kql_type=KqlType.bool)


# -- window functions (need a serialized row set) ----------------------------
def next_(column: Any, offset: int = 1, default: Any = None) -> Expr:
    args = [column, offset] + ([] if default is None else [default])
    return FuncCall("next", args)


def prev(column: Any, offset: int = 1, default: Any = None) -> Expr:
    args = [column, offset] + ([] if default is None else [default])
    return FuncCall("prev", args)


def row_number(start: int = 1) -> Expr:
    return FuncCall("row_number", [] if start == 1 else [start], kql_type=KqlType.long)


def row_window_session(expr: Any, max_distance_from_first: Any, max_distance_between: Any,
                       restart: Any = None) -> Expr:
    """Session start time for each row of a serialized, time-sorted row set."""
    args = [expr, _ts(max_distance_from_first), _ts(max_distance_between)]
    if restart is not None:
        args.append(restart)
    return FuncCall("row_window_session", args, kql_type=KqlType.datetime)


def _ts(value: Any) -> Any:
    return timespan(value) if isinstance(value, str) else value


# -- aggregations ------------------------------------------------------------
def count() -> Expr:
    return FuncCall("count", [], kql_type=KqlType.long)


def countif(predicate: Any) -> Expr:
    return FuncCall("countif", [predicate], kql_type=KqlType.long)


def dcount(value: Any, accuracy: int | None = None) -> Expr:
    return FuncCall("dcount", [value] + ([] if accuracy is None else [accuracy]), kql_type=KqlType.long)


def dcountif(value: Any, predicate: Any) -> Expr:
    return FuncCall("dcountif", [value, predicate], kql_type=KqlType.long)


def sum(value: Any) -> Expr:  # noqa: A001 - mirrors KQL
    return FuncCall("sum", [value])


def sumif(value: Any, predicate: Any) -> Expr:
    return FuncCall("sumif", [value, predicate])


def avg(value: Any) -> Expr:
    return FuncCall("avg", [value], kql_type=KqlType.real)


def min(value: Any) -> Expr:  # noqa: A001
    return FuncCall("min", [value], kql_type=getattr(value, "kql_type", None))


def max(value: Any) -> Expr:  # noqa: A001
    return FuncCall("max", [value], kql_type=getattr(value, "kql_type", None))


def make_set(value: Any, max_size: int | None = None) -> Expr:
    return FuncCall("make_set", [value] + ([] if max_size is None else [max_size]), kql_type=KqlType.dynamic)


def make_set_if(value: Any, predicate: Any, max_size: int | None = None) -> Expr:
    args = [value, predicate] + ([] if max_size is None else [max_size])
    return FuncCall("make_set_if", args, kql_type=KqlType.dynamic)


def make_list(value: Any, max_size: int | None = None) -> Expr:
    return FuncCall("make_list", [value] + ([] if max_size is None else [max_size]), kql_type=KqlType.dynamic)


def make_bag(value: Any) -> Expr:
    return FuncCall("make_bag", [value], kql_type=KqlType.dynamic)


def arg_max(by: Any, *columns: Any) -> Expr:
    """Row with the largest ``by``. No columns means ``*`` (all of them)."""
    return FuncCall("arg_max", [by, *(columns or (STAR,))])


def arg_min(by: Any, *columns: Any) -> Expr:
    return FuncCall("arg_min", [by, *(columns or (STAR,))])


def percentile(value: Any, p: float = 95) -> Expr:
    return FuncCall("percentile", [value, _clamp_pct(p)])


def percentiles(value: Any, *ps: float) -> Expr:
    if not ps:
        raise KqlValueError("percentiles() needs at least one percentile")
    return FuncCall("percentiles", [value, *(_clamp_pct(p) for p in ps)])


def stdev(value: Any) -> Expr:
    return FuncCall("stdev", [value], kql_type=KqlType.real)


def variance(value: Any) -> Expr:
    return FuncCall("variance", [value], kql_type=KqlType.real)


def take_any(value: Any) -> Expr:
    return FuncCall("take_any", [value])


class _FunctionNamespace:
    """``F.<name>(...)``: wrapped helpers first, otherwise a generic call."""

    def __init__(self, module_globals: dict[str, Any]):
        self._funcs = {
            k.rstrip("_") if k.endswith("_") and k not in ("next_",) else k: v
            for k, v in module_globals.items()
            if callable(v) and not k.startswith("_") and getattr(v, "__module__", None) == __name__
        }
        self._funcs["next"] = module_globals["next_"]
        self._funcs["not"] = module_globals["not_"]

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        if name in self._funcs:
            return self._funcs[name]

        def generic(*args: Any) -> Expr:
            return FuncCall(name, list(args))

        generic.__name__ = name
        return generic

    def call(self, name: str, *args: Any) -> Expr:
        return FuncCall(name, list(args))

    def __dir__(self) -> list[str]:
        return sorted(self._funcs)


F = _FunctionNamespace(globals())

__all__ = ["F", "timespan", "datetime", "dynamic", "ago", "now", "timespan_literal"]
