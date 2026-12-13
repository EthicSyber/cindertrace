"""KQL scalar data types and their mapping to Python and to the cloud APIs' type names."""
from __future__ import annotations

import datetime as _dt
import decimal as _decimal
import uuid as _uuid
from enum import Enum
from typing import Any


class KqlType(str, Enum):
    """The scalar types Kusto supports. The value is the KQL spelling."""

    bool = "bool"
    datetime = "datetime"
    decimal = "decimal"
    dynamic = "dynamic"
    guid = "guid"
    int = "int"
    long = "long"
    real = "real"
    string = "string"
    timespan = "timespan"

    def __str__(self) -> str:  # so f"{KqlType.string}" -> "string"
        return self.value

    @property
    def is_numeric(self) -> bool:
        """True for int, long, real and decimal."""
        return self in (KqlType.int, KqlType.long, KqlType.real, KqlType.decimal)

    @classmethod
    def parse(cls, value: Any) -> "KqlType":
        """Accept a KqlType, a KQL name, an alias, an API type name or a Python type."""
        if isinstance(value, KqlType):
            return value
        if isinstance(value, type):
            try:
                return _PY_TO_KQL[value]
            except KeyError:
                raise ValueError(f"No KQL type for Python type {value.__name__}") from None
        key = str(value).strip()
        lowered = key.lower()
        if lowered.startswith("system."):  # getschema DataType column: System.String
            lowered = lowered[len("system."):]
        try:
            return _ALIASES[lowered]
        except KeyError:
            raise ValueError(f"Unknown KQL type: {value!r}") from None


_ALIASES: dict[str, KqlType] = {t.value: t for t in KqlType}
_ALIASES.update(
    {
        # KQL synonyms
        "boolean": KqlType.bool,
        "date": KqlType.datetime,
        "double": KqlType.real,
        "float": KqlType.real,
        "int32": KqlType.int,
        "int64": KqlType.long,
        "uniqueid": KqlType.guid,
        "time": KqlType.timespan,
        # .NET / Graph / Log Analytics names
        "object": KqlType.dynamic,
        "sbyte": KqlType.bool,
        "sqldecimal": KqlType.decimal,
        "str": KqlType.string,
        "uuid": KqlType.guid,
        "array": KqlType.dynamic,
    }
)

_PY_TO_KQL: dict[type, KqlType] = {
    bool: KqlType.bool,
    int: KqlType.long,
    float: KqlType.real,
    str: KqlType.string,
    _dt.datetime: KqlType.datetime,
    _dt.date: KqlType.datetime,
    _dt.timedelta: KqlType.timespan,
    _uuid.UUID: KqlType.guid,
    _decimal.Decimal: KqlType.decimal,
    dict: KqlType.dynamic,
    list: KqlType.dynamic,
    tuple: KqlType.dynamic,
}


def infer_type(value: Any) -> KqlType:
    """Best-effort KQL type of a Python value (dynamic when unknown)."""
    for py, kql in _PY_TO_KQL.items():
        if type(value) is py:
            return kql
    if isinstance(value, bool):
        return KqlType.bool
    if isinstance(value, _dt.datetime):
        return KqlType.datetime
    return KqlType.dynamic
