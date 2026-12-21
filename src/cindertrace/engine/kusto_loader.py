"""Upload lab tables into an Azure Data Explorer database, for testing hunts on real Kusto.

This is the only part of cindertrace that writes anywhere, and it's kept separate from the
query engines (which stay read-only). It only ever creates, fills and drops tables in its own
folder (``cindertrace``) and refuses to touch a table that isn't in that folder.

    from cindertrace.engine.kusto_loader import KustoLoader
    store = LabStore.fake(rows=2000, now=datetime.now(UTC), days=5)   # timestamps relative to now
    plant_phishing_attachment(store)
    KustoLoader(cluster, database, credential).upload_store(store)

Meant for a test database such as the free cluster: data goes in with inline ingestion,
which is fine for thousands of rows, not for production volumes.
"""
from __future__ import annotations

import csv
import datetime as _dt
import io
import json
import uuid
from typing import Any, Iterable, Mapping, Sequence

from ..auth import credential_from_env, kusto_scope
from ..errors import EngineError, QueryBuildError, error_from_response
from ..kqltypes import KqlType
from ..literals import ident, quote_string
from ..results import ResultSet
from .azure import parse_kusto_v1_response
from .defender import Transport, _urllib_transport

FOLDER = "cindertrace"


def _csv_value(value: Any, kql_type: KqlType | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, _dt.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=_dt.timezone.utc)
        return value.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, _dt.timedelta):
        total = value.total_seconds()
        sign = "-" if total < 0 else ""
        total = abs(total)
        days, rem = divmod(int(total), 86400)
        hours, rem = divmod(rem, 3600)
        minutes, seconds = divmod(rem, 60)
        frac = round((total - int(total)) * 10_000_000)
        return f"{sign}{days}.{hours:02d}:{minutes:02d}:{seconds:02d}.{frac:07d}"
    if isinstance(value, (list, dict)) or kql_type is KqlType.dynamic:
        return json.dumps(value, default=str, separators=(",", ":"))
    return str(value)


def to_csv_lines(columns: Mapping[str, KqlType | None], rows: Iterable[Mapping[str, Any]]) -> str:
    """Rows as CSV text in the formats Kusto's inline ingestion expects."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in rows:
        writer.writerow([_csv_value(row.get(c), t) for c, t in columns.items()])
    return buf.getvalue()


class KustoLoader:
    """Upload lab tables into an Azure Data Explorer database (test databases only).

    Creates, fills and drops tables only inside its own folder (``cindertrace``) and refuses to touch
    any table outside it. The query engines stay read-only; this is the one part that writes.
    """

    def __init__(self, cluster: str, database: str, credential: Any = None, *, transport: Transport | None = None,
                 timeout: float = 300, folder: str = FOLDER):
        if not folder.replace("_", "").isalnum():
            raise QueryBuildError("folder must be letters, digits or _")
        self.cluster = cluster.rstrip("/")
        self.database = database
        self.credential = credential or credential_from_env()
        self.transport = transport or _urllib_transport
        self.timeout = timeout
        self.folder = folder

    # -- low level -------------------------------------------------------------
    def _command(self, command: str) -> ResultSet:
        token = self.credential.get_token(kusto_scope(self.cluster)).token
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=utf-8",
                   "Accept": "application/json", "x-ms-app": "cindertrace",
                   "x-ms-client-request-id": f"cindertrace;{uuid.uuid4()}"}
        body = json.dumps({"db": self.database, "csl": command}).encode("utf-8")
        status, _, raw = self.transport(f"{self.cluster}/v1/rest/mgmt", headers, body, self.timeout)
        if status >= 400:
            raise error_from_response(status, raw, engine="kusto", label="Kusto command")
        return parse_kusto_v1_response(json.loads(raw.decode("utf-8")))

    # -- what's there ------------------------------------------------------------
    def tables(self) -> dict[str, str]:
        """Every table in the database -> its folder."""
        rs = self._command(".show tables details | project TableName, Folder")
        return {r["TableName"]: (r.get("Folder") or "") for r in rs.rows}

    def own_tables(self) -> list[str]:
        """Names of the tables in the cindertrace folder."""
        return sorted(name for name, folder in self.tables().items() if folder == self.folder)

    def _check_ours(self, name: str, existing: dict[str, str]) -> None:
        if name in existing and existing[name] != self.folder:
            raise EngineError(f"Table {name!r} already exists outside the {self.folder!r} folder; "
                              "cindertrace won't change it. Use another database or rename that table.")

    # -- writing (only our folder) -------------------------------------------------
    def create_table(self, name: str, columns: Mapping[str, KqlType | None], *, replace: bool = False,
                     existing: dict[str, str] | None = None) -> None:
        """Create (or with replace=True, recreate) a table in the cindertrace folder."""
        existing = self.tables() if existing is None else existing
        self._check_ours(name, existing)
        if replace and name in existing:
            self._command(f".drop table {ident(name)} ifexists")
        schema = ", ".join(f"{ident(c)}:{(t or KqlType.string).value}" for c, t in columns.items())
        self._command(f".create-merge table {ident(name)} ({schema}) "
                      f"with (folder={quote_string(self.folder)}, docstring={quote_string('cindertrace lab data')})")

    def append(self, name: str, columns: Mapping[str, KqlType | None], rows: Sequence[Mapping[str, Any]],
               chunk: int = 1000) -> int:
        """Inline-ingest rows (CSV, in chunks). Returns the number of rows sent."""
        sent = 0
        for start in range(0, len(rows), chunk):
            part = rows[start:start + chunk]
            data = to_csv_lines(columns, part)
            if data:
                self._command(f".ingest inline into table {ident(name)} <|\n{data}")
                sent += len(part)
        return sent

    def drop_table(self, name: str) -> None:
        """Drop one table, only if it is in the cindertrace folder."""
        existing = self.tables()
        if name not in existing:
            return
        if existing[name] != self.folder:
            raise EngineError(f"{name!r} isn't in the {self.folder!r} folder; cindertrace only drops its own tables")
        self._command(f".drop table {ident(name)} ifexists")

    def drop_all(self) -> list[str]:
        """Drop every table in the cindertrace folder (and nothing else)."""
        names = self.own_tables()
        for name in names:
            self._command(f".drop table {ident(name)} ifexists")
        return names

    def upload_store(self, store: Any, tables: Iterable[str] | None = None, *, replace: bool = True,
                     skip_empty: bool = True, progress: Any = None) -> dict[str, int]:
        """Create each table (replacing earlier uploads) and fill it. Returns rows per table."""
        existing = self.tables()
        names = list(tables) if tables is not None else store.names()
        counts: dict[str, int] = {}
        for name in names:
            columns, rows = store.read(name)
            if skip_empty and not rows:
                continue
            self.create_table(name, columns, replace=replace, existing=existing)
            counts[name] = self.append(name, columns, list(rows))
            if progress:
                progress(name, counts[name])
        return counts
