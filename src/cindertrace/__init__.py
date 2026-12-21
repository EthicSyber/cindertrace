"""cindertrace: write KQL in Python, check it, run it in a local lab or against your tenant.

    from cindertrace import where, project, summarize, F
    from cindertrace.schema.defender import DeviceLogonEvents as L

    q = (
        L
        | where(L.Timestamp > F.ago("10d"), L.ActionType == "LogonFailed")
        | summarize(failures=F.count(), by=[L.DeviceName, L.AccountName])
        | where(F.col("Failures") > 3)
    )
    print(q.kql())
"""
from __future__ import annotations

from .errors import (
    AuthError, ChannelReadError, CinderException, CollectError, CollectorBlockedError, CollectorOutputError,
    CollectorUnavailableError, CollectTimeoutError, ControlCommandRefusedError, EngineError, EngineUnavailableError, EnvFileError,
    LabUnsupportedError, LengthMismatchError, LimitExceededError, PermissionDeniedError, QueryBuildError,
    QueryRejectedError, QueryValidationError, SecretInEnvFileError, ThrottledError, UnevenArgumentsError,
)
from .envfile import load_env
from .expr import STAR, Alias, ColumnRef, Expr, FuncCall, Literal, Raw, SortKey, col, lit
from .hearth import Hearth, Series
from .functions import F
from .kqltypes import KqlType
from .operators import (
    bag_unpack, evaluate, find, mv_apply, narrow, nested, partition, pivot, sample_distinct, search,
    top_hitters, top_nested,
)
from .operators import (
    as_, count, distinct, extend, getschema, join, join_kind, left, limit, lookup, make_series,
    mv_expand, order_by, parse, project, project_away, project_keep, project_rename,
    project_reorder, render, right, sample, serialize, sort, summarize, take, top, union, where,
)
from .query import Query, as_query, datatable, externaldata, let, let_function, print_, range_
from .table import Column, Table
from .chain import install_all as _install_chaining

_install_chaining()

# Name used by the original project for the same thing.
KQLQuery = Query

# Original top-level helpers, kept so old scripts keep working.
not_ = F.not_
percentile = F.percentile
percentiles = F.percentiles
binary_and = F.binary_and
binary_not = F.binary_not
bag_pack = F.bag_pack
next_ = F.next_
row_window_session = F.row_window_session

F.col = col  # type: ignore[attr-defined]  # F.col("Failures") reads nicely in where()

__version__ = "0.1.1"

__all__ = [
    "F", "Hearth", "Series", "Table", "Column", "Query", "KQLQuery", "KqlType", "col", "lit", "STAR",
    "where", "project", "project_away", "project_keep", "project_rename", "project_reorder",
    "extend", "summarize", "sort", "order_by", "top", "take", "limit", "sample", "distinct",
    "count", "getschema", "serialize", "join", "join_kind", "lookup", "left", "right", "union",
    "mv_expand", "parse", "make_series", "render", "as_", "let", "datatable", "print_", "range_",
    "as_query", "externaldata", "let_function", "mv_apply", "partition", "top_nested", "nested",
    "sample_distinct", "search", "find", "top_hitters", "evaluate", "bag_unpack", "pivot", "narrow", "not_", "percentile", "percentiles", "binary_and", "binary_not", "bag_pack",
    "next_", "row_window_session",
    "Expr", "ColumnRef", "FuncCall", "Literal", "Raw", "Alias", "SortKey",
    "CinderException", "QueryBuildError", "QueryValidationError", "LengthMismatchError",
    "UnevenArgumentsError", "LabUnsupportedError", "EngineError", "AuthError", "PermissionDeniedError",
    "QueryRejectedError", "ThrottledError", "LimitExceededError", "ControlCommandRefusedError",
    "EngineUnavailableError", "EnvFileError", "SecretInEnvFileError", "CollectError", "CollectorUnavailableError",
    "CollectorBlockedError", "CollectTimeoutError", "CollectorOutputError", "ChannelReadError", "load_env",
]


def __getattr__(name: str):
    """The 0.1 error names (``KqlError`` and friends) still import, with a DeprecationWarning."""
    from . import errors

    if name in errors._OLD_NAMES:
        import warnings

        new = errors._OLD_NAMES[name]
        warnings.warn(f"{name} is now {new}; the old name is removed in cindertrace 0.3.",
                      DeprecationWarning, stacklevel=2)
        return getattr(errors, new)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
