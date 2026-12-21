"""Tables and columns, declared as Python classes.

    class DeviceLogonEvents(Table):
        Timestamp = Column("datetime", "When the event was recorded")
        DeviceName = Column("string")
        ip = Column("string", name="RemoteIP")   # Python name -> KQL name

    DeviceLogonEvents | where(DeviceLogonEvents.ip == "10.0.0.5")

The class itself is the table: no need to instantiate it before piping.
"""
from __future__ import annotations

import copy
import difflib
from typing import Any, Iterable, Mapping

from .errors import QueryValidationError
from .expr import ColumnRef
from .kqltypes import KqlType


class Column(ColumnRef):
    """A typed column on a Table. Accepts a KQL type name, a KqlType or a Python type."""

    def __init__(self, kql_type: KqlType | str | type = KqlType.string,
                 description: str = "", *, name: str | None = None):
        super().__init__(name or "", KqlType.parse(kql_type))
        self.description = description
        self.attr_name: str | None = None

    def __set_name__(self, owner: type, attr: str) -> None:
        self.attr_name = attr
        if not self.name:
            self.name = attr

    def __repr__(self) -> str:
        where = f"{self.table}." if self.table else ""
        return f"Column({where}{self.name}: {self.kql_type})"


class TableMeta(type):
    """Binds each table's columns to it and lets the class be piped (``Table | where(...)``)."""

    __kql_tabular__ = True

    def __new__(mcls, name: str, bases: tuple[type, ...], ns: dict[str, Any], **kw: Any):
        cls = super().__new__(mcls, name, bases, ns, **kw)
        abstract = ns.get("__abstract__", False)
        if "__tablename__" not in ns:
            cls.__tablename__ = None if abstract else name
        columns: dict[str, Column] = {}
        for base in reversed(cls.__mro__[1:]):
            columns.update(getattr(base, "__columns__", {}))
        for attr, value in ns.items():
            if isinstance(value, Column):
                columns[attr] = value
        bound: dict[str, Column] = {}
        for attr, column in columns.items():
            # Each table gets its own copy, so a column shared through a registry
            # (or inherited from a base class) still knows which table it's on.
            copied = copy.copy(column)
            copied.name = column.name or attr
            copied.attr_name = attr
            copied.table = cls.__tablename__
            type.__setattr__(cls, attr, copied)
            bound[attr] = copied
        cls.__columns__ = bound
        return cls

    # Piping straight off the class.
    def __or__(cls, operator: Any):
        from .query import as_query

        return as_query(cls) | operator

    def __str__(cls) -> str:
        return cls.__tablename__ or cls.__name__

    # where/project/summarize/... are installed on the metaclass by chain.install (see bottom).

    def __getattr__(cls, attr: str) -> Any:
        # Only reached when normal lookup fails: give a "did you mean" hint.
        if attr.startswith("__"):
            raise AttributeError(attr)
        known = list(cls.__dict__.get("__columns__", {}))
        close = difflib.get_close_matches(attr, known, n=3)
        hint = f" Did you mean {', '.join(close)}?" if close else ""
        raise AttributeError(f"Table {cls.__name__} has no column {attr!r}.{hint}")


class Table(metaclass=TableMeta):
    """Base class for every table. Set ``__tablename__`` when the KQL name differs."""

    __abstract__ = True
    __tablename__: str | None = None
    __description__: str = ""
    __columns__: dict[str, Column] = {}

    def __init__(self, name: str | None = None):
        # Instances work too (the original API): Table("SigninLogs") | where(...)
        self.table_name = name or type(self).__tablename__ or type(self).__name__

    def __or__(self, operator: Any):
        from .query import as_query

        return as_query(self) | operator

    def __getattr__(self, name: str) -> Any:
        # Method chaining on instances: Table("SigninLogs").where(...)
        from .chain import instance_method

        method = instance_method(self, name)
        if method is None:
            raise AttributeError(name)
        return method

    def __radd__(self, other: Any):
        from .query import as_query

        return as_query(self).__radd__(other)

    def __str__(self) -> str:
        return self.table_name

    @property
    def __kql_tabular__(self) -> bool:  # instances are tabular too
        return True

    # -- schema helpers ------------------------------------------------------
    @classmethod
    def columns(cls) -> dict[str, Column]:
        """Columns keyed by their KQL name."""
        return {c.name: c for c in cls.__columns__.values()}

    @classmethod
    def column(cls, name: str) -> Column:
        """The Column object for a name (raises if the table has no such column)."""
        try:
            return cls.columns()[name]
        except KeyError:
            close = difflib.get_close_matches(name, list(cls.columns()), n=3)
            hint = f" Did you mean {', '.join(close)}?" if close else ""
            raise QueryValidationError(f"{cls.__tablename__} has no column {name!r}.{hint}") from None

    @classmethod
    def schema(cls) -> dict[str, KqlType]:
        """Column name -> KqlType for this table."""
        return {c.name: c.kql_type for c in cls.__columns__.values()}  # type: ignore[misc]

    @classmethod
    def define(cls, name: str, columns: Mapping[str, Any] | Iterable[tuple[str, Any]],
               description: str = "") -> type["Table"]:
        """Build a table class at runtime from {name: type} (or (name, type[, description]) rows)."""
        items = columns.items() if isinstance(columns, Mapping) else columns
        ns: dict[str, Any] = {"__tablename__": name, "__description__": description}
        for item in items:
            col_name, col_type, *rest = item
            ns[col_name] = Column(col_type, rest[0] if rest else "")
        return TableMeta(name, (cls,), ns)


def table_name(source: Any) -> str | None:
    """The KQL table name of a Table class or instance, else None."""
    if isinstance(source, TableMeta):
        return source.__tablename__
    if isinstance(source, Table):
        return source.table_name
    return None


def table_columns(source: Any) -> dict[str, KqlType] | None:
    """The column types of a Table class/instance, or None if it isn't a known table."""
    if isinstance(source, TableMeta):
        return source.schema()
    if isinstance(source, Table) and type(source).__columns__:
        return type(source).schema()
    return None


