"""Microsoft Defender XDR advanced hunting through Microsoft Graph.

Endpoint: ``POST https://graph.microsoft.com/v1.0/security/runHuntingQuery``
Permission: ``ThreatHunting.Read.All`` (delegated or application).

    from cindertrace.auth import BrowserCredential
    engine = DefenderEngine(BrowserCredential(tenant_id="...", client_id="..."))
    rs = hunt.run(engine, timespan="7d")

Without a credential it uses ``credential_from_env()`` (CINDERTRACE_TENANT_ID / _CLIENT_ID /
_CLIENT_SECRET). Sign-in and HTTP use the standard library only.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from ..errors import EngineError, EngineUnavailableError, ThrottledError, error_from_response
from ..kqltypes import KqlType
from ..results import ResultSet, coerce_value
from .base import Engine, iso8601_timespan

GRAPH_URL = "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"

# (status, headers, body_bytes)
Transport = Callable[[str, dict[str, str], bytes, float], tuple[int, dict[str, str], bytes]]


def _urllib_transport(url: str, headers: dict[str, str], body: bytes, timeout: float) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https endpoint
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        reason = getattr(e, "reason", e)
        raise EngineUnavailableError(f"Couldn't reach {urllib.parse.urlsplit(url).netloc}: {reason}",
                                     url=url) from e


class DefenderEngine(Engine):
    name = "defender"

    def __init__(self, credential: Any = None, *, tenant_id: str | None = None, client_id: str | None = None,
                 client_secret: str | None = None, url: str = GRAPH_URL, scope: str = GRAPH_SCOPE,
                 timeout: float = 300, max_retries: int = 3, validate: bool = True, registry: Any = None,
                 transport: Transport | None = None):
        if registry is None:
            from ..schema import defender_registry

            registry = defender_registry()
        super().__init__(validate=validate, registry=registry)
        self.credential = credential or _default_credential(tenant_id, client_id, client_secret)
        self.url = url
        self.scope = scope
        self.timeout = timeout
        self.max_retries = max_retries
        self.transport = transport or _urllib_transport

    def _run(self, text: str, timespan: Any, **_: Any) -> ResultSet:
        body: dict[str, Any] = {"Query": text}
        ts = iso8601_timespan(timespan)
        if ts:
            body["Timespan"] = ts
        payload = json.dumps(body).encode("utf-8")
        for attempt in range(self.max_retries + 1):
            token = self.credential.get_token(self.scope).token
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json; charset=utf-8",
                       "Accept": "application/json"}
            status, resp_headers, raw = self.transport(self.url, headers, payload, self.timeout)
            error = error_from_response(status, raw, engine=self.name, query=text,
                                        label="Defender advanced hunting", headers=resp_headers) if status >= 400 else None
            if isinstance(error, ThrottledError) and attempt < self.max_retries:
                time.sleep(_retry_wait(error, attempt))
                continue
            if isinstance(error, ThrottledError):
                error.details["retry_after"] = _retry_wait(error, attempt)
                error.message = f"Defender advanced hunting kept throttling (429) after {attempt + 1} tries"
            if error is not None:
                raise error
            return parse_hunting_response(json.loads(raw.decode("utf-8")))
        raise EngineError("unreachable")  # pragma: no cover - the loop always returns or raises


def parse_hunting_response(data: dict[str, Any]) -> ResultSet:
    """``{"schema": [{"name","type"}], "results": [{...}]}`` -> ResultSet."""
    schema = data.get("schema") or data.get("Schema") or []
    columns: dict[str, KqlType | None] = {}
    for col in schema:
        name = col.get("name") or col.get("Name")
        ctype = col.get("type") or col.get("Type")
        try:
            columns[name] = KqlType.parse(ctype) if ctype else None
        except ValueError:
            columns[name] = None
    rows = []
    for raw_row in data.get("results") or data.get("Results") or []:
        # Some responses lower-case the first letter of keys; match case-insensitively.
        lookup = {k.lower(): v for k, v in raw_row.items()}
        rows.append({c: _without_annotations(coerce_value(raw_row.get(c, lookup.get(c.lower())), t))
                     for c, t in columns.items()})
    return ResultSet(columns, rows, source="defender")


def _without_annotations(value: Any) -> Any:
    """Remove Graph's ``@odata.*`` keys from dynamic values, at any depth.

    Graph labels each dynamic value with ``"@odata.type": "#microsoft.graph.security.dynamicColumnValue"``,
    so an empty bag ``{}`` would otherwise arrive as a one-key dict that no other engine returns."""
    if isinstance(value, dict):
        return {k: _without_annotations(v) for k, v in value.items() if not k.startswith("@odata.")}
    if isinstance(value, list):
        return [_without_annotations(v) for v in value]
    return value


def _retry_wait(error: ThrottledError, attempt: int) -> float:
    """Seconds to wait before trying again: what the engine asked for, or longer after each attempt."""
    if error.retry_after is not None:
        return min(error.retry_after, 120.0)
    return min(2 ** attempt * 5, 60)


def _default_credential(tenant_id: str | None, client_id: str | None, client_secret: str | None) -> Any:
    from ..auth import BrowserCredential, SecretCredential, credential_from_env

    if tenant_id and client_id and client_secret:
        return SecretCredential(tenant_id, client_id, client_secret)
    if tenant_id and client_id:
        return BrowserCredential(tenant_id, client_id)
    return credential_from_env()
