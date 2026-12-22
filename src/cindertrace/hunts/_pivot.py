"""Going from one hunt's results to the next hunt."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from ..errors import QueryBuildError
from ._registry import Hunt, catalog, get

# kind of value -> the result columns that hold it. A hunt says which kind it takes with @hunt(takes=...).
PIVOT_COLUMNS: dict[str, tuple[str, ...]] = {
    "upn": ("AccountUpn", "Account", "Mailbox", "Person", "RecipientEmailAddress", "Recipients",
            "InitiatingProcessAccountUpn", "SignedIn", "PasswordAccepted"),
    "account_name": ("AccountName", "InitiatingProcessAccountName", "Person", "SignedIn"),
    "ip": ("IPAddress", "RemoteIP", "Sources", "RemoteIPs", "Addresses"),
    "device": ("DeviceName", "Devices", "DevicesWithFile", "DevicesExecuted"),
    "sha256": ("SHA256", "Hashes", "FileHashes"),
    "file_name": ("FileName", "FileNames", "FilesSeen"),
    "sender": ("SenderFromAddress", "Senders"),
    "message_id": ("NetworkMessageId",),
}
MAX_VALUES = 500


@dataclass
class Pivot:
    """One place a result can lead: the hunt, and the values it would be given."""

    hunt: Hunt
    kind: str
    columns: list[str]
    values: list[str]

    @property
    def name(self) -> str:
        """The hunt's name."""
        return self.hunt.name

    @property
    def many(self) -> bool:
        """True when the hunt accepts several values at once."""
        return _takes_many(self.hunt)

    def summary(self) -> str:
        """What would be passed on, and what the hunt answers."""
        note = "" if self.many or len(self.values) == 1 else ", narrow to one first"
        return f"{len(self.values)} {self.kind} from {', '.join(self.columns)}{note}: {self.hunt.description}"

    def __str__(self) -> str:
        return f"{self.name}: {self.summary()}"


def _takes_many(hunt: Hunt) -> bool:
    return "Iterable" in str(hunt.params[hunt.takes[0]].annotation)  # type: ignore[index]


def _fits(kind: str, value: str) -> bool:
    if kind == "upn":
        return "@" in value
    if kind == "account_name":
        return "@" not in value
    if kind == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
    return True


def _values(rs: Any, kind: str, columns: list[str]) -> list[str]:
    """Distinct values of one kind, first-seen order, ignoring case; lists are flattened."""
    seen: dict[str, str] = {}
    for row in rs.rows:
        for column in columns:
            cell = row.get(column)
            for value in cell if isinstance(cell, list) else [cell]:
                if isinstance(value, str) and value.strip() and _fits(kind, value):
                    seen.setdefault(value.lower(), value)
    return list(seen.values())


def pivots(rs: Any) -> list[Pivot]:
    """Every hunt this result has values for (the same as ``rs.pivots()``)."""
    out = []
    for h in catalog():
        if h.takes is None:
            continue
        kind = h.takes[1]
        columns = [c for c in PIVOT_COLUMNS[kind] if c in rs.columns]
        values = _values(rs, kind, columns)
        if values:
            out.append(Pivot(h, kind, columns, values))
    return out


def pivot(rs: Any, hunt: str, *, column: str | None = None, **params: Any) -> Any:
    """The named hunt as a Query, given the values found in ``rs`` (the same as ``rs.pivot(...)``)."""
    h = get(hunt)
    if h.takes is None:
        raise QueryBuildError(f"{hunt} doesn't take values from a result.",
                              hint="rs.pivots() lists the hunts this result can lead to.")
    param, kind = h.takes
    if column is not None:
        rs.column(column)  # raises with suggestions if it isn't there
    columns = [column] if column else [c for c in PIVOT_COLUMNS[kind] if c in rs.columns]
    if not columns:
        raise QueryBuildError(f"{hunt} needs a {kind}, and no column here is known to hold one "
                              f"(columns: {', '.join(rs.columns)}).", hint="Name the column: pivot(..., column=\"...\").")
    values = _values(rs, kind, columns)
    if not values:
        raise QueryBuildError(f"Nothing to pivot on: no {kind} in {', '.join(columns)} ({len(rs)} row(s)).")
    if len(values) > MAX_VALUES:
        raise QueryBuildError(f"{len(values)} values is too many to put in one query (the most is {MAX_VALUES}).",
                              hint="Narrow the result first, for example rs.head(100).pivot(...).")
    if _takes_many(h):
        return h(**{param: values}, **params)
    if len(values) > 1:
        shown = ", ".join(values[:5]) + (", ..." if len(values) > 5 else "")
        raise QueryBuildError(f"{hunt} takes one {kind}, and this result has {len(values)}: {shown}.",
                              hint="Keep the rows you want first, for example rs[:1].pivot(...).")
    return h(**{param: values[0]}, **params)
