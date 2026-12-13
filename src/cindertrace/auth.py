"""Microsoft Entra ID sign-in, built on the standard library.

Three ways to get a token, all against your own app registration:

* ``SecretCredential``   an app's client secret (unattended scripts, scheduled jobs)
* ``DeviceCodeCredential`` print a code, sign in on any device (headless machines, SSH)
* ``BrowserCredential``  open the browser, sign in, come back to a page on localhost (PKCE)

``credential_from_env()`` picks one from ``CINDERTRACE_TENANT_ID`` / ``CINDERTRACE_CLIENT_ID`` /
``CINDERTRACE_CLIENT_SECRET``. Engines call ``credential.get_token(scope)`` and use ``.token``.

Tokens are cached in memory, and refresh tokens in ``~/.cindertrace/tokens.json`` (readable only by
you) so you don't sign in on every run. ``cindertrace logout`` deletes it; pass ``cache=None`` or set
``CINDERTRACE_TOKEN_CACHE=off`` to never write it.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass
from typing import Any, Callable

from .errors import EngineError

AUTHORITY = "https://login.microsoftonline.com"
DEFAULT_CACHE = pathlib.Path.home() / ".cindertrace" / "tokens.json"

# Token scopes for the services cindertrace talks to.
SCOPE_DEFENDER = "https://graph.microsoft.com/.default"
SCOPE_LOG_ANALYTICS = "https://api.loganalytics.io/.default"


def kusto_scope(cluster: str) -> str:
    """The token scope for a Kusto cluster: ``<cluster>/.default``."""
    return cluster.rstrip("/") + "/.default"


class AuthError(EngineError):
    """Sign-in failed; the message carries Entra ID's explanation."""


@dataclass
class AccessToken:
    token: str
    expires_on: float  # unix seconds


# (url, form fields, timeout) -> (status, json body)
Poster = Callable[[str, dict[str, str], float], tuple[int, dict[str, Any]]]


def _post_form(url: str, fields: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
    body = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https authority
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return e.code, {"error": "http_error", "error_description": raw[:300].decode("utf-8", "replace")}


# ---------------------------------------------------------------------------
# Token cache
# ---------------------------------------------------------------------------
class TokenCache:
    """Refresh tokens (and unexpired access tokens) on disk, file mode 0600."""

    def __init__(self, path: str | pathlib.Path = DEFAULT_CACHE):
        self.path = pathlib.Path(path)

    def _load(self) -> dict[str, Any]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def get(self, key: str) -> dict[str, Any] | None:
        """The cached entry for a key, or None."""
        return self._load().get(key)

    def put(self, key: str, entry: dict[str, Any]) -> None:
        """Store an entry (the file is kept readable by you only)."""
        data = self._load()
        data[key] = entry
        self._write(data)

    def remove(self, key: str | None = None) -> None:
        """Forget one key, or everything when key is None."""
        if key is None:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            return
        data = self._load()
        if data.pop(key, None) is not None:
            self._write(data)

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.path)


def _default_cache() -> TokenCache | None:
    return None if os.environ.get("CINDERTRACE_TOKEN_CACHE", "").lower() in ("off", "0", "no") else TokenCache()


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------
class _Credential:
    """Shared logic: memory cache -> refresh token -> new sign-in."""

    kind = "credential"

    def __init__(self, tenant_id: str, client_id: str, *, authority: str = AUTHORITY,
                 cache: TokenCache | None | str = "default", poster: Poster | None = None, timeout: float = 60):
        if not tenant_id or not client_id:
            raise AuthError("tenant_id and client_id are required (your app registration's IDs)")
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.authority = authority.rstrip("/")
        self.cache = _default_cache() if cache == "default" else cache
        self.post = poster or _post_form
        self.timeout = timeout
        self._memory: dict[str, AccessToken] = {}

    @property
    def token_url(self) -> str:
        return f"{self.authority}/{self.tenant_id}/oauth2/v2.0/token"

    def _key(self, scope: str) -> str:
        return f"{self.kind}|{self.tenant_id}|{self.client_id}|{scope}"

    def get_token(self, *scopes: str) -> AccessToken:
        scope = " ".join(scopes)
        now = time.time()
        held = self._memory.get(scope)
        if held and held.expires_on - now > 300:
            return held
        key = self._key(scope)
        entry = self.cache.get(key) if self.cache else None
        if entry and entry.get("access_token") and entry.get("expires_on", 0) - now > 300:
            token = AccessToken(entry["access_token"], entry["expires_on"])
            self._memory[scope] = token
            return token
        if entry and entry.get("refresh_token"):
            try:
                return self._store(scope, self._request({
                    "grant_type": "refresh_token", "refresh_token": entry["refresh_token"],
                    "client_id": self.client_id, "scope": self._scope_with_offline(scope),
                    **self._client_auth(),
                }))
            except AuthError:
                if self.cache:
                    self.cache.remove(key)  # expired or revoked: sign in again
        return self._store(scope, self._acquire(scope))

    def _client_auth(self) -> dict[str, str]:
        return {}

    def _scope_with_offline(self, scope: str) -> str:
        return scope + " offline_access"

    def _acquire(self, scope: str) -> dict[str, Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    def _request(self, fields: dict[str, str]) -> dict[str, Any]:
        status, body = self.post(self.token_url, fields, self.timeout)
        if status >= 400 or "access_token" not in body:
            raise AuthError(_describe(body, status))
        return body

    def _store(self, scope: str, body: dict[str, Any]) -> AccessToken:
        expires_on = time.time() + float(body.get("expires_in", 3600))
        token = AccessToken(body["access_token"], expires_on)
        self._memory[scope] = token
        if self.cache:
            entry = {"access_token": token.token, "expires_on": expires_on}
            if body.get("refresh_token"):
                entry["refresh_token"] = body["refresh_token"]
            self.cache.put(self._key(scope), entry)
        return token

    def sign_out(self) -> None:
        self._memory.clear()
        if self.cache:
            data = self.cache._load()
            for key in [k for k in data if k.startswith(f"{self.kind}|{self.tenant_id}|{self.client_id}|")]:
                self.cache.remove(key)


class SecretCredential(_Credential):
    """App-only sign-in with a client secret (application permissions)."""

    kind = "secret"

    def __init__(self, tenant_id: str, client_id: str, client_secret: str, **kwargs: Any):
        if not client_secret:
            raise AuthError("client_secret is empty")
        kwargs.setdefault("cache", None)  # app tokens are cheap to get again; don't write the secret's tokens
        super().__init__(tenant_id, client_id, **kwargs)
        self._secret = client_secret

    def _client_auth(self) -> dict[str, str]:
        return {"client_secret": self._secret}

    def _scope_with_offline(self, scope: str) -> str:
        return scope

    def _acquire(self, scope: str) -> dict[str, Any]:
        return self._request({"grant_type": "client_credentials", "client_id": self.client_id,
                              "client_secret": self._secret, "scope": scope})

    def __repr__(self) -> str:
        return f"SecretCredential(tenant_id={self.tenant_id!r}, client_id={self.client_id!r}, client_secret=***)"


class DeviceCodeCredential(_Credential):
    """Sign in on another device: shows a code and a URL, waits for you to finish."""

    kind = "user"

    def __init__(self, tenant_id: str, client_id: str, *, prompt: Callable[[str], None] | None = None,
                 sleep: Callable[[float], None] = time.sleep, **kwargs: Any):
        super().__init__(tenant_id, client_id, **kwargs)
        self.prompt = prompt or (lambda message: print(message, file=sys.stderr, flush=True))
        self.sleep = sleep

    def _acquire(self, scope: str) -> dict[str, Any]:
        status, start = self.post(f"{self.authority}/{self.tenant_id}/oauth2/v2.0/devicecode",
                                  {"client_id": self.client_id, "scope": self._scope_with_offline(scope)}, self.timeout)
        if status >= 400 or "device_code" not in start:
            raise AuthError(_describe(start, status))
        self.prompt(start.get("message") or
                    f"To sign in, open {start['verification_uri']} and enter the code {start['user_code']}")
        interval = float(start.get("interval", 5))
        deadline = time.time() + float(start.get("expires_in", 900))
        while time.time() < deadline:
            self.sleep(interval)
            status, body = self.post(self.token_url, {
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": self.client_id, "device_code": start["device_code"]}, self.timeout)
            if "access_token" in body:
                return body
            error = body.get("error")
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                interval += 5
                continue
            raise AuthError(_describe(body, status))
        raise AuthError("The device code expired before sign-in finished")


class BrowserCredential(_Credential):
    """Sign in through the browser; Entra ID sends the code back to http://localhost:<port>.

    Your app registration needs the "Mobile and desktop applications" platform with the
    redirect URI ``http://localhost``. The code is protected with PKCE and a random state.
    """

    kind = "user"

    def __init__(self, tenant_id: str, client_id: str, *, port: int = 0, open_browser: bool = True,
                 on_url: Callable[[str], None] | None = None, wait: float = 300, **kwargs: Any):
        super().__init__(tenant_id, client_id, **kwargs)
        self.port = port
        self.open_browser = open_browser
        self.on_url = on_url
        self.wait = wait

    def _acquire(self, scope: str) -> dict[str, Any]:
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = secrets.token_urlsafe(24)
        result: dict[str, str] = {}
        done = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                params = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
                if params.get("state") != state:
                    self.send_response(400)
                    self.end_headers()
                    self.wfile.write(b"Unexpected request.")
                    return
                result.update(params)
                ok = "code" in params
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                message = ("Signed in. You can close this tab and return to cindertrace." if ok
                           else "Sign-in failed: " + params.get("error_description", params.get("error", "unknown")))
                self.wfile.write(f"<html><body><p>{_html_escape(message)}</p></body></html>".encode())
                done.set()

            def log_message(self, *args: Any) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", self.port), Handler)
        redirect = f"http://localhost:{server.server_address[1]}"
        query = urllib.parse.urlencode({
            "client_id": self.client_id, "response_type": "code", "redirect_uri": redirect,
            "scope": self._scope_with_offline(scope), "state": state, "code_challenge": challenge,
            "code_challenge_method": "S256", "prompt": "select_account",
        })
        url = f"{self.authority}/{self.tenant_id}/oauth2/v2.0/authorize?{query}"
        thread = threading.Thread(target=_serve_until, args=(server, done, self.wait), daemon=True)
        thread.start()
        try:
            if self.on_url:
                self.on_url(url)
            if self.open_browser:
                print(f"Opening the browser to sign in. If it doesn't open, visit:\n{url}", file=sys.stderr)
                webbrowser.open(url)
            if not done.wait(self.wait):
                raise AuthError("Timed out waiting for the browser sign-in")
        finally:
            done.set()
            thread.join(timeout=5)
            server.server_close()
        if "code" not in result:
            raise AuthError(_describe(result, 400))
        return self._request({"grant_type": "authorization_code", "client_id": self.client_id,
                              "code": result["code"], "redirect_uri": redirect, "code_verifier": verifier,
                              "scope": self._scope_with_offline(scope)})


class StaticTokenCredential:
    """A token you already have (from a portal or another tool). Useful for one-off tests."""

    def __init__(self, token: str, expires_on: float | None = None):
        self._token = AccessToken(token, expires_on or time.time() + 3600)

    def get_token(self, *scopes: str) -> AccessToken:
        """Return the fixed token, whatever the scope."""
        return self._token


def credential_from_env(*, interactive: str = "auto", **kwargs: Any) -> Any:
    """Pick a credential from CINDERTRACE_TENANT_ID / _CLIENT_ID / _CLIENT_SECRET (or AZURE_* equivalents).

    With a secret: SecretCredential. Otherwise ``interactive``: "browser", "device", or "auto"
    (browser when a desktop session is likely, device code otherwise).
    """
    env = os.environ
    tenant = env.get("CINDERTRACE_TENANT_ID") or env.get("AZURE_TENANT_ID")
    client = env.get("CINDERTRACE_CLIENT_ID") or env.get("AZURE_CLIENT_ID")
    secret = env.get("CINDERTRACE_CLIENT_SECRET") or env.get("AZURE_CLIENT_SECRET")
    if not tenant or not client:
        raise AuthError("Set CINDERTRACE_TENANT_ID and CINDERTRACE_CLIENT_ID (your app registration). "
                        "See docs/TESTING.md for setting one up.")
    if secret:
        return SecretCredential(tenant, client, secret, **kwargs)
    mode = interactive
    if mode == "auto":
        headless = sys.platform.startswith("linux") and not env.get("DISPLAY") and not env.get("WAYLAND_DISPLAY")
        mode = "device" if headless or env.get("SSH_CONNECTION") else "browser"
    if mode == "device":
        return DeviceCodeCredential(tenant, client, **kwargs)
    return BrowserCredential(tenant, client, **kwargs)


def _serve_until(server: http.server.HTTPServer, done: threading.Event, wait: float) -> None:
    server.timeout = 0.5
    deadline = time.time() + wait
    while not done.is_set() and time.time() < deadline:
        try:
            server.handle_request()
        except (OSError, socket.error):
            break


def _describe(body: dict[str, Any], status: int) -> str:
    error = body.get("error", f"HTTP {status}")
    desc = (body.get("error_description") or "").split("\r\n")[0].split(" Trace ID:")[0]
    return f"{error}: {desc}" if desc else str(error)


def _html_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
