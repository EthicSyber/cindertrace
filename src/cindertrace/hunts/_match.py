"""Small pieces the hunts share for matching what someone typed."""
from __future__ import annotations

import re
from typing import Any, Iterable

from .. import F
from ..errors import QueryBuildError

_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def texts(value: Iterable[str] | str, what: str) -> list[str]:
    """One value or a list, without blanks. A plain string stays whole: file names can hold commas."""
    out = [v.strip() for v in ([value] if isinstance(value, str) else value) if v.strip()]
    if not out:
        raise QueryBuildError(f"This hunt needs {what}.")
    return out


def split_hashes(values: list[str]) -> tuple[list[str], list[str]]:
    """(SHA256 values in lower case, everything else)."""
    return ([v.lower() for v in values if _SHA256.fullmatch(v)], [v for v in values if not _SHA256.fullmatch(v)])


def any_of(conditions: list[Any]) -> Any:
    """The conditions joined with ``or``."""
    out = conditions[0]
    for condition in conditions[1:]:
        out = out | condition
    return out


def first_filled(*values: Any) -> Any:
    """The first value that isn't empty."""
    out = values[-1]
    for value in reversed(values[:-1]):
        out = F.iff(F.isnotempty(value), value, out)
    return out


def filled_set(column: Any, size: int = 50) -> Any:
    """``make_set`` without the empty strings."""
    return F.make_set_if(column, F.isnotempty(column), size)
