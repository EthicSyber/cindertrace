"""Sentinel / Log Analytics and Azure Data Explorer engines, over their REST APIs (standard library only).

    LogAnalyticsEngine(workspace_id, credential)          # Log Analytics API, delegated Data.Read
    KustoEngine("https://<cluster>.<region>.kusto.windows.net", "MyDatabase", credential)
                                                          # Azure Data Explorer, user_impersonation

Without a credential, both use ``credential_from_env()``. A free Data Explorer cluster (only a
Microsoft account needed) is a good place to test queries against the real engine.
"""
from __future__ import annotations

import datetime as _dt
import json
import time
import uuid
from typing import Any

from ..auth import SCOPE_LOG_ANALYTICS, credential_from_env, kusto_scope
from ..errors import EngineError, ThrottledError, error_from_response
from ..kqltypes import KqlType
from ..results import ResultSet, coerce_value
from .base import Engine, iso8601_timespan
from .defender import Transport, _retry_wait, _urllib_transport

LOG_ANALYTICS_URL = "https://api.loganalytics.azure.com/v1/workspaces/{workspace}/query"


def _safe_type(name: Any) -> KqlType | None:
    try:
        return KqlType.parse(name) if name else None
    except ValueError:
        return None


class _RestEngine(Engine):
    scope = ""

    def __init__(self, credential: Any, *, timeout: float, max_retries: int, transport: Transport | None,
                 validate: bool, registry: Any):
        super().__init__(validate=validate, registry=registry)
        self.credential = credential or credential_from_env()
        self.timeout = timeout
        self.max_retries = max_retries
        self.transport = transport or _urllib_transport

    def _post(self, url: str, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> tuple[int, bytes]:
        body = json.dumps(payload).encode("utf-8")
        for attempt in range(self.max_retries + 1):
            token = self.credential.get_token(self.scope).token
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=utf-8",
                       "Accept": "application/json", **(extra_headers or {})}
            status, resp_headers, raw = self.transport(url, headers, body, self.timeout)
            error = error_from_response(status, raw, engine=self.name, label=type(self).__name__,
                                        headers=resp_headers) if status >= 400 else None
            if isinstance(error, ThrottledError) and attempt < self.max_retries:
                time.sleep(_retry_wait(error, attempt))
                continue
            if isinstance(error, ThrottledError):
                error.details["retry_after"] = _retry_wait(error, attempt)
                error.message = f"{type(self).__name__} kept throttling (429) after {attempt + 1} tries"
            if error is not None:
                raise error
            return status, raw
        raise EngineError("unreachable")  # pragma: no cover - the loop always returns or raises


class LogAnalyticsEngine(_RestEngine):
    """Microsoft Sentinel / Log Analytics (tables like SigninLogs, SecurityEvent, DeviceEvents)."""

    name = "loganalytics"
    scope = SCOPE_LOG_ANALYTICS

    def __init__(self, workspace_id: str, credential: Any = None, *, additional_workspaces: list[str] | None = None,
                 default_timespan: Any = _dt.timedelta(days=1), server_timeout: int = 180,
                 url: str = LOG_ANALYTICS_URL, timeout: float = 300, max_retries: int = 3,
                 transport: Transport | None = None, validate: bool = True, registry: Any = None):
        super().__init__(credential, timeout=timeout, max_retries=max_retries, transport=transport,
                         validate=validate, registry=registry)
        self.workspace_id = workspace_id
        self.additional_workspaces = additional_workspaces
        self.default_timespan = default_timespan
        self.server_timeout = server_timeout
        self.url = url

    def _run(self, text: str, timespan: Any, **_: Any) -> ResultSet:
        payload: dict[str, Any] = {"query": text}
        ts = iso8601_timespan(timespan if timespan is not None else self.default_timespan)
        if ts:
            payload["timespan"] = ts
        if self.additional_workspaces:
            payload["workspaces"] = list(self.additional_workspaces)
        status, raw = self._post(self.url.format(workspace=self.workspace_id), payload,
                                 {"Prefer": f"wait={int(self.server_timeout)}"})
        if status == 204 or not raw:  # an empty workspace answers "no content"
            return ResultSet({}, [], source="loganalytics")
        return parse_log_analytics_response(json.loads(raw.decode("utf-8")))


def parse_log_analytics_response(data: dict[str, Any]) -> ResultSet:
    """Turn a Log Analytics query response into a ResultSet."""
    tables = data.get("tables") or []
    stats: dict[str, Any] = {}
    if data.get("error"):  # partial success: rows plus an error description
        stats["partial_error"] = data["error"].get("message", str(data["error"]))
    if not tables:
        return ResultSet({}, [], source="loganalytics", stats=stats)
    table = tables[0]
    columns = {c["name"]: _safe_type(c.get("type")) for c in table.get("columns", [])}
    names = list(columns)
    rows = [{n: coerce_value(v, columns[n]) for n, v in zip(names, row)} for row in table.get("rows", [])]
    return ResultSet(columns, rows, source="loganalytics", stats=stats)


class KustoEngine(_RestEngine):
    """Azure Data Explorer (or any Kusto endpoint) over the v1 REST query API."""

    name = "kusto"

    def __init__(self, cluster: str, database: str, credential: Any = None, *, timeout: float = 300,
                 max_retries: int = 3, transport: Transport | None = None, validate: bool = True,
                 registry: Any = None):
        self.cluster = cluster.rstrip("/")
        self.scope = kusto_scope(self.cluster)
        super().__init__(credential, timeout=timeout, max_retries=max_retries, transport=transport,
                         validate=validate, registry=registry)
        self.database = database

    def _run(self, text: str, timespan: Any, **_: Any) -> ResultSet:
        if timespan is not None:
            raise EngineError("KustoEngine has no timespan parameter; filter on time inside the query")
        payload = {"db": self.database, "csl": text,
                   "properties": json.dumps({"Options": {"servertimeout": f"00:{min(int(self.timeout // 60), 59):02d}:00"}})}
        _, raw = self._post(f"{self.cluster}/v1/rest/query", payload,
                            {"x-ms-client-request-id": f"cindertrace;{uuid.uuid4()}", "x-ms-app": "cindertrace"})
        return parse_kusto_v1_response(json.loads(raw.decode("utf-8")))


def parse_kusto_v1_response(data: dict[str, Any]) -> ResultSet:
    """The first table of a v1 response is the query's primary result."""
    tables = data.get("Tables") or []
    if not tables:
        return ResultSet({}, [], source="kusto")
    table = tables[0]
    columns = {c["ColumnName"]: _safe_type(c.get("ColumnType") or c.get("DataType")) for c in table.get("Columns", [])}
    names = list(columns)
    rows = []
    for row in table.get("Rows", []):
        rows.append({n: _kusto_value(v, columns[n]) for n, v in zip(names, row)})
    return ResultSet(columns, rows, source="kusto")


def _kusto_value(value: Any, kql_type: KqlType | None) -> Any:
    if kql_type is KqlType.dynamic and isinstance(value, str):
        try:
            return json.loads(value)  # v1 serializes dynamic values as JSON text
        except json.JSONDecodeError:
            return value
    if kql_type is KqlType.string and value is None:
        return ""
    return coerce_value(value, kql_type)
