"""The query pipeline: a source, a chain of operators, and the let statements it needs."""
from __future__ import annotations

from typing import Any, Iterable, Iterator, Mapping, Sequence

from .errors import QueryBuildError
from .expr import Expr, Node, lit
from .literals import ident, to_literal
from .kqltypes import KqlType

INDENT = "    "


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
class Source(Node):
    """Where a pipeline starts."""

    def render(self, pretty: bool = False, indent: int = 0) -> str:  # type: ignore[override]
        raise NotImplementedError


class TableSource(Source):
    def __init__(self, name: str, table: Any = None):
        self.name = name
        self.table = table  # the Table class, when known (gives the validator a schema)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return ident(self.name)


class RawSource(Source):
    def __init__(self, text: str):
        self.text = text

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return self.text


# ---------------------------------------------------------------------------
# Let statements
# ---------------------------------------------------------------------------
class LetRef:
    """Mixin for let-bound names. The definition is hoisted to the top of the query."""

    name: str
    value: Node

    def definition(self, pretty: bool = False) -> str:
        if isinstance(self.value, Query):
            body = self.value.render(pretty=pretty, inline=True, indent=1 if pretty else 0)
            if getattr(self, "materialize", False):
                body = f"materialize({body})"
        else:
            body = self.value.render()
        return f"let {ident(self.name)} = {body};"


class ScalarLet(LetRef, Expr):
    def __init__(self, name: str, value: Any):
        self.name = name
        self.value = lit(value)
        self.kql_type = self.value.kql_type

    def render(self) -> str:
        return ident(self.name)

    def __repr__(self) -> str:
        return f"ScalarLet({self.name})"


class TabularLet(LetRef, Source):
    __kql_tabular__ = True

    def __init__(self, name: str, value: Any, materialize: bool = False):
        self.name = name
        self.value = as_query(value)
        self.materialize = materialize

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return ident(self.name)

    def __or__(self, operator: Any) -> "Query":
        return Query(self) | operator

    def __repr__(self) -> str:
        return f"TabularLet({self.name})"


def _make_let(name: str, value: Any, materialize: bool = False) -> LetRef:
    if not isinstance(name, str) or not name:
        raise QueryBuildError("let needs a name")
    if getattr(value, "__kql_tabular__", False):
        return TabularLet(name, value, materialize)
    return ScalarLet(name, value)


class LetBlock:
    """Several lets at once. ``let({...}) + Table`` prepends them (the original API)."""

    def __init__(self, lets: Sequence[LetRef]):
        self.lets = list(lets)

    def __getattr__(self, name: str) -> LetRef:
        for item in self.__dict__.get("lets", []):
            if item.name == name:
                return item
        raise AttributeError(name)

    def __getitem__(self, name: str) -> LetRef:
        return self.__getattr__(name)

    def __iter__(self) -> Iterator[LetRef]:
        return iter(self.lets)

    def __add__(self, other: Any) -> "Query":
        q = as_query(other)
        return Query(q.source, q.ops, explicit_lets=[*self.lets, *q.explicit_lets])

    def render(self) -> str:
        """The let statements as KQL text, one per line."""
        return "\n".join(item.definition() for item in self.lets) + "\n"

    __str__ = render


def let(*args: Any, materialize: bool = False, **kwargs: Any) -> Any:
    """Bind names.

    * ``let("Hashes", [...])`` returns one reference you can use in expressions or pipe from.
    * ``let({"A": ..., "B": ...})`` / ``let(A=..., B=...)`` returns a LetBlock;
      ``block.A`` is a reference and ``block + Table | ...`` prepends them.

    Lets you reference are hoisted automatically, so prepending is optional.
    """
    if len(args) == 2 and isinstance(args[0], str) and not kwargs:
        return _make_let(args[0], args[1], materialize)
    mapping: dict[str, Any] = {}
    for arg in args:
        if not isinstance(arg, Mapping):
            raise QueryBuildError("let() takes (name, value), a dict, or keyword arguments")
        mapping.update(arg)
    mapping.update(kwargs)
    return LetBlock([_make_let(k, v, materialize) for k, v in mapping.items()])


# ---------------------------------------------------------------------------
# datatable / print / range sources
# ---------------------------------------------------------------------------
class Datatable(Source):
    __kql_tabular__ = True

    def __init__(self, columns: Mapping[str, Any], rows: Iterable[Any]):
        self.columns = {name: KqlType.parse(t) for name, t in columns.items()}
        self.rows: list[dict[str, Any]] = []
        names = list(self.columns)
        for row in rows:
            if isinstance(row, Mapping):
                unknown = set(row) - set(names)
                if unknown:
                    raise QueryBuildError(f"datatable row has unknown columns: {sorted(unknown)}")
                self.rows.append({n: row.get(n) for n in names})
            else:
                values = list(row)
                if len(values) != len(names):
                    from .errors import LengthMismatchError

                    raise LengthMismatchError(len(names), len(values))
                self.rows.append(dict(zip(names, values)))

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        schema = ", ".join(f"{ident(n)}:{t.value}" for n, t in self.columns.items())
        lines = [
            ", ".join(to_literal(row[n], self.columns[n]) for n in self.columns)
            for row in self.rows
        ]
        if not pretty:
            return f"datatable({schema}) [{', '.join(lines)}]"
        pad = INDENT * (indent + 1)
        body = ",\n".join(pad + line for line in lines)
        return f"datatable({schema})\n{INDENT * indent}[\n{body}\n{INDENT * indent}]"

    def __or__(self, operator: Any) -> "Query":
        return Query(self) | operator


def datatable(columns: Mapping[str, Any], rows: Iterable[Any]) -> Datatable:
    """Inline table: ``datatable({"User": "string", "Score": "long"}, [{"User": "a", "Score": 1}])``."""
    return Datatable(columns, rows)


class PrintSource(Source):
    __kql_tabular__ = True

    def __init__(self, *exprs: Any, **named: Any):
        from .operators import _assignments

        self.items = _assignments(exprs, named)

    def children(self) -> Iterable[Node]:
        return tuple(self.items)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return "print " + ", ".join(i.render() for i in self.items)

    def __or__(self, operator: Any) -> "Query":
        return Query(self) | operator


def print_(*exprs: Any, **named: Any) -> PrintSource:
    """``print``: a one-row table of expressions, e.g. ``print_(x=F.now())``; handy for testing functions."""
    return PrintSource(*exprs, **named)


class RangeSource(Source):
    __kql_tabular__ = True

    def __init__(self, column: Any, start: Any, stop: Any, step: Any):
        from .expr import coerce_time

        self.column = getattr(column, "name", str(column))
        self.start, self.stop = lit(start), lit(stop)
        self.step = lit(coerce_time(step))

    def children(self) -> Iterable[Node]:
        return (self.start, self.stop, self.step)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return (f"range {ident(self.column)} from {self.start.render()} "
                f"to {self.stop.render()} step {self.step.render()}")

    def __or__(self, operator: Any) -> "Query":
        return Query(self) | operator


def range_(column: Any, start: Any, stop: Any, step: Any) -> RangeSource:
    """``range x from 1 to 10 step 1``: a one-column table of values."""
    return RangeSource(column, start, stop, step)


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------
class Query(Node):
    """An immutable pipeline. ``query | op`` returns a new Query."""

    __kql_tabular__ = True

    def __init__(self, source: Any, ops: Sequence[Any] = (), explicit_lets: Sequence[LetRef] = ()):
        self.source: Source = source if isinstance(source, Source) else as_query(source).source
        self.ops = tuple(ops)
        self.explicit_lets = list(explicit_lets)

    # -- building ------------------------------------------------------------
    def __or__(self, operator: Any) -> "Query":
        from .operators import as_operator

        return Query(self.source, (*self.ops, as_operator(operator)), self.explicit_lets)

    def __radd__(self, other: Any) -> "Query":
        if isinstance(other, LetBlock):
            return other + self
        if isinstance(other, str):  # original API: "let ...;\n" + Table
            return Query(RawSource(other.rstrip() + "\n" + self.source.render()), self.ops,
                         self.explicit_lets)
        return NotImplemented

    def pipe(self, *operators: Any) -> "Query":
        """Add several operators at once: ``q.pipe(a, b)`` is ``q | a | b``."""
        q = self
        for op in operators:
            q = q | op
        return q

    # -- tree ----------------------------------------------------------------
    def children(self) -> Iterable[Node]:
        """The source and operators (for walking the syntax tree)."""
        return (self.source, *self.ops)

    @property
    def table(self) -> Any:
        """The Table class this query starts from, or None (datatable, print, …)."""
        return getattr(self.source, "table", None)

    def lets(self) -> list[LetRef]:
        """Every let this query needs, dependencies first."""
        ordered: list[LetRef] = []
        seen: set[int] = set()

        def visit(node: Node) -> None:
            for child in node.walk():
                if isinstance(child, LetRef) and id(child) not in seen:
                    seen.add(id(child))
                    visit(child.value)  # its own dependencies go first
                    ordered.append(child)

        for explicit in self.explicit_lets:
            if id(explicit) not in seen:
                seen.add(id(explicit))
                visit(explicit.value)
                ordered.append(explicit)
        visit(self)
        names: dict[str, LetRef] = {}
        for item in ordered:
            other = names.get(item.name)
            if other is not None and other is not item:
                raise QueryBuildError(f"Two different lets are named {item.name!r}")
            names[item.name] = item
        return ordered

    # -- output --------------------------------------------------------------
    def render(self, pretty: bool = False, inline: bool = False, indent: int = 0) -> str:  # type: ignore[override]
        """The KQL text on one line (pretty=True for one operator per line).

        inline=True leaves out the let statements, for embedding inside another query.
        """
        parts = [self.source.render(pretty=pretty, indent=indent)]
        for op in self.ops:
            parts.append(op.render(pretty=pretty, indent=indent))
        if pretty:
            pad = INDENT * indent
            body = parts[0] + "".join(f"\n{pad}| {p}" for p in parts[1:])
        else:
            body = " | ".join(parts)
        if inline:
            return body
        lets = self.lets()
        if not lets:
            return body
        sep = "\n"
        return sep.join(item.definition(pretty=pretty) for item in lets) + sep + body

    def kql(self, pretty: bool = True) -> str:
        """The finished query text (pretty-printed by default)."""
        return self.render(pretty=pretty)

    def __str__(self) -> str:
        return self.render()

    def __repr__(self) -> str:
        return f"<Query {self.render()!r}>"

    # -- conveniences --------------------------------------------------------
    def run(self, engine: Any, **kwargs: Any):
        """Execute against an engine (LabEngine, DefenderEngine, LogAnalyticsEngine...)."""
        return engine.execute(self, **kwargs)

    def validate(self, **kwargs: Any):
        """Check the query against the schema; returns a ValidationReport."""
        from .validate import validate

        return validate(self, **kwargs)




def as_query(value: Any) -> Query:
    """Turn a Table class/instance, let, datatable, union or Query into a Query."""
    from .table import Table, TableMeta

    if isinstance(value, Query):
        return value
    if isinstance(value, TableMeta):
        if value.__tablename__ is None:
            raise QueryBuildError(f"{value.__name__} is abstract and has no table name")
        return Query(TableSource(value.__tablename__, value))
    if isinstance(value, Table):
        cls = type(value)
        return Query(TableSource(value.table_name, cls if cls.__columns__ else None))
    if isinstance(value, Source):
        return Query(value)
    to_source = getattr(value, "as_source", None)
    if callable(to_source):
        return Query(to_source())
    if isinstance(value, str):
        return Query(TableSource(value))
    raise QueryBuildError(f"Can't start a query from {type(value).__name__}: {value!r}")


# ---------------------------------------------------------------------------
# externaldata
# ---------------------------------------------------------------------------
_EXTERNAL_FORMATS = {"csv", "tsv", "json", "multijson", "txt", "scsv", "psv", "parquet", "avro", "raw"}


class ExternalData(Source):
    """``externaldata(Ip:string) ["https://.../iocs.csv"] with (format="csv")``.

    Handy for IOC feeds. In the lab, register what each URI should return with
    ``store.register_external(uri, rows_or_local_path)``; local paths also work directly.
    """

    __kql_tabular__ = True

    def __init__(self, columns: Mapping[str, Any], uris: Sequence[str], props: Mapping[str, Any]):
        self.columns = {name: KqlType.parse(t) for name, t in columns.items()}
        if isinstance(uris, str):
            uris = [uris]
        self.uris = [str(u) for u in uris]
        if not self.uris:
            raise QueryBuildError("externaldata needs at least one URI")
        fmt = props.get("format")
        if fmt is not None and fmt not in _EXTERNAL_FORMATS:
            raise QueryBuildError(f"Unknown externaldata format {fmt!r}")
        for key in props:
            if not str(key).isidentifier():
                raise QueryBuildError(f"Invalid externaldata property {key!r}")
        self.props = dict(props)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        """The ``externaldata (...) [uris] with (...)`` text."""
        schema = ", ".join(f"{ident(n)}:{t.value}" for n, t in self.columns.items())
        uris = ", ".join(to_literal(u) for u in self.uris)
        out = f"externaldata({schema}) [{uris}]"
        if self.props:
            out += " with (" + ", ".join(f"{k}={to_literal(v)}" for k, v in self.props.items()) + ")"
        return out

    def __or__(self, operator: Any) -> "Query":
        return Query(self) | operator


def externaldata(columns: Mapping[str, Any], uris: str | Sequence[str], format: str | None = None,
                 **props: Any) -> ExternalData:
    """External file as a table: ``externaldata({"Ip": "string"}, url, format="csv", ignoreFirstRecord=True)``."""
    if format is not None:
        props = {"format": format, **props}
    return ExternalData(columns, uris, props)


# ---------------------------------------------------------------------------
# User-defined functions:  let IsRisky = (ip:string) { ... };
# ---------------------------------------------------------------------------
class FunctionLet(LetRef, Node):
    """A ``let`` function. Build with :func:`let_function`; call it like a function."""

    def __init__(self, name: str, params: Mapping[str, Any], body: Any):
        from .expr import ColumnRef

        if not name.isidentifier():
            raise QueryBuildError(f"Invalid function name {name!r}")
        self.name = name
        self.params = {p: KqlType.parse(t) for p, t in params.items()}
        refs = [ColumnRef(p, t) for p, t in self.params.items()]
        value = body(*refs) if callable(body) else body
        self.tabular = bool(getattr(value, "__kql_tabular__", False))
        self.value = as_query(value) if self.tabular else lit(value)

    def definition(self, pretty: bool = False) -> str:
        """The ``let name = (params) { body };`` statement."""
        params = ", ".join(f"{ident(p)}:{t.value}" for p, t in self.params.items())
        body = self.value.render(pretty=pretty, inline=True, indent=1 if pretty else 0) \
            if isinstance(self.value, Query) else self.value.render()
        return f"let {ident(self.name)} = ({params}) {{ {body} }};"

    def render(self) -> str:
        """The function's name, as used where it's called."""
        return ident(self.name)

    def __call__(self, *args: Any) -> Any:
        if len(args) != len(self.params):
            from .errors import LengthMismatchError

            raise LengthMismatchError(len(self.params), len(args))
        args = tuple(_coerce_arg(a, t) for a, t in zip(args, self.params.values()))
        if self.tabular:
            return Query(UdfSource(self, args))
        return UdfCall(self, args)

    def __repr__(self) -> str:
        return f"FunctionLet({self.name})"


def _coerce_arg(value: Any, kql_type: KqlType) -> Any:
    """'7d' for a timespan parameter, '2026-05-01' for a datetime one."""
    if isinstance(value, str):
        from .functions import datetime as dt_lit, timespan

        if kql_type is KqlType.timespan:
            return timespan(value)
        if kql_type is KqlType.datetime:
            return dt_lit(value)
    return value


class UdfCall(Expr):
    """A call to a scalar :class:`FunctionLet`."""

    def __init__(self, func: FunctionLet, args: Sequence[Any]):
        self.func = func
        self.args = [a if isinstance(a, Node) else lit(a) for a in args]
        self.kql_type = getattr(func.value, "kql_type", None)

    def children(self) -> Iterable[Node]:
        return (self.func, *self.args)

    def render(self) -> str:
        return f"{ident(self.func.name)}({', '.join(a.render() for a in self.args)})"


class UdfSource(Source):
    """A call to a tabular :class:`FunctionLet`, used as a pipeline start."""

    __kql_tabular__ = True

    def __init__(self, func: FunctionLet, args: Sequence[Any]):
        self.func = func
        self.args = [a if isinstance(a, Node) else lit(a) for a in args]

    def children(self) -> Iterable[Node]:
        return (self.func, *self.args)

    def render(self, pretty: bool = False, indent: int = 0) -> str:
        return f"{ident(self.func.name)}({', '.join(a.render() for a in self.args)})"

    def __or__(self, operator: Any) -> "Query":
        return Query(self) | operator


def let_function(name: str, params: Mapping[str, Any], body: Any) -> FunctionLet:
    """Define a KQL function. ``body`` gets one column reference per parameter.

        is_admin_port = let_function("IsAdminPort", {"port": "long"},
                                     lambda port: port.in_(22, 3389, 5985))
        T | where(is_admin_port(T.RemotePort))

    Return a query from ``body`` for a tabular function.
    """
    return FunctionLet(name, params, body)

