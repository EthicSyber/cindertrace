"""Method chaining: ``DeviceEvents.where(...).project(...)`` as an alternative to pipes.

Every method is ``self | operator(...)``; both styles build the same query. The chart
operator is ``render_chart`` because ``render()`` already returns the query text.
"""
from __future__ import annotations

from typing import Any, Callable

from . import operators as ops

FACTORIES: dict[str, Callable[..., Any]] = {
    "where": ops.where, "project": ops.project, "project_away": ops.project_away,
    "project_keep": ops.project_keep, "project_rename": ops.project_rename,
    "project_reorder": ops.project_reorder, "extend": ops.extend, "summarize": ops.summarize,
    "sort": ops.sort, "order_by": ops.order_by, "top": ops.top, "take": ops.take, "limit": ops.limit,
    "sample": ops.sample, "distinct": ops.distinct, "count": ops.count, "getschema": ops.getschema,
    "serialize": ops.serialize, "join": ops.join, "lookup": ops.lookup, "union": ops.union,
    "mv_expand": ops.mv_expand, "mv_apply": ops.mv_apply, "parse": ops.parse,
    "make_series": ops.make_series, "render_chart": ops.render, "as_": ops.as_,
    "evaluate": ops.evaluate, "bag_unpack": ops.bag_unpack, "pivot": ops.pivot, "narrow": ops.narrow,
    "partition": ops.partition, "top_nested": ops.top_nested, "sample_distinct": ops.sample_distinct,
    "search": ops.search, "top_hitters": ops.top_hitters,
}


def _method(name: str, factory: Callable[..., Any]) -> Callable[..., Any]:
    def method(self: Any, *args: Any, **kwargs: Any) -> Any:
        from .query import as_query

        return as_query(self) | factory(*args, **kwargs)

    method.__name__ = name
    method.__qualname__ = name
    method.__doc__ = factory.__doc__
    method.__wrapped__ = factory  # so help() and editors show the operator's real parameters
    return method


def install(cls: type) -> None:
    for name, factory in FACTORIES.items():
        if name not in cls.__dict__:
            setattr(cls, name, _method(name, factory))


def instance_method(obj: Any, name: str) -> Callable[..., Any] | None:
    factory = FACTORIES.get(name)
    if factory is None:
        return None
    bound = _method(name, factory)
    return lambda *a, **k: bound(obj, *a, **k)


def install_all() -> None:
    """Called once from the package __init__, after every module has loaded."""
    from . import operators, query, table

    for cls in (query.Query, query.TabularLet, query.Datatable, query.PrintSource, query.RangeSource,
                query.ExternalData, query.UdfSource, operators.Union, operators.Search, operators.Find,
                table.TableMeta):
        install(cls)
