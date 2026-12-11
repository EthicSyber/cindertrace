"""Refresh table schemas from a live engine with ``getschema``."""
from __future__ import annotations

from typing import Any, Iterable

from ..operators import getschema
from ..query import Query, TableSource
from .registry import SchemaRegistry


def pull_schemas(engine: Any, tables: Iterable[str], registry: SchemaRegistry | None = None,
                 *, on_error: str = "warn") -> SchemaRegistry:
    """Run ``<Table> | getschema`` for each table and collect the results.

    ``on_error``: "warn" (print and continue), "skip" (silently continue) or "raise".
    """
    reg = registry or SchemaRegistry()
    for name in tables:
        q = Query(TableSource(name)) | getschema()
        try:
            result = engine.execute(q)
        except Exception as e:  # noqa: BLE001 - one bad table shouldn't stop the rest
            if on_error == "raise":
                raise
            if on_error == "warn":
                print(f"[schema] {name}: {e}")
            continue
        reg.add_getschema(name, result)
    return reg
