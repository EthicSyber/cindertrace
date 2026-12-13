"""Built-in sign-in flows and the REST engines, against fake servers (no network)."""
import json
import os
import stat
import threading
import time
import urllib.parse
import urllib.request

import pytest

from cindertrace import F, take, where
from cindertrace.auth import (
    AuthError, BrowserCredential, DeviceCodeCredential, SecretCredential, StaticTokenCredential, TokenCache,
    credential_from_env, kusto_scope,
)
from cindertrace.engine.azure import KustoEngine, LogAnalyticsEngine
from cindertrace.errors import EngineError
from cindertrace.schema.defender import DeviceInfo


class FakeEntra:
    """Records token-endpoint calls and answers from a script."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, url, fields, timeout):
        self.calls.append((url, dict(fields)))
        status, body = self.answers.pop(0)
        return status, body


def token_body(name="tok", refresh=None, expires_in=3600):
    body = {"access_token": name, "expires_in": expires_in, "token_type": "Bearer"}
    if refresh:
        body["refresh_token"] = refresh
    return body


def test_secret_credential_and_memory_cache():
    entra = FakeEntra((200, token_body("app-token")))
    cred = SecretCredential("tenant", "client", "s3cret", poster=entra)
    assert cred.get_token("https://graph.microsoft.com/.default").token == "app-token"
    assert cred.get_token("https://graph.microsoft.com/.default").token == "app-token"  # cached, no 2nd call
    url, fields = entra.calls[0]
    assert url == "https://login.microsoftonline.com/tenant/oauth2/v2.0/token"
    assert fields == {"grant_type": "client_credentials", "client_id": "client", "client_secret": "s3cret",
                      "scope": "https://graph.microsoft.com/.default"}
    assert "s3cret" not in repr(cred)


def test_errors_are_explained():
    entra = FakeEntra((401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret.\r\nTrace ID: x"}))
    with pytest.raises(AuthError, match="invalid_client: AADSTS7000215: Invalid client secret."):
        SecretCredential("t", "c", "bad", poster=entra).get_token("scope")


def test_device_code_flow_with_pending_and_slow_down(tmp_path):
    entra = FakeEntra(
        (200, {"device_code": "dc", "user_code": "ABCD", "verification_uri": "https://microsoft.com/devicelogin",
               "expires_in": 900, "interval": 1, "message": "go sign in"}),
        (400, {"error": "authorization_pending"}),
        (400, {"error": "slow_down"}),
        (200, token_body("user-token", refresh="r1")),
    )
    shown, sleeps = [], []
    cred = DeviceCodeCredential("t", "c", poster=entra, prompt=shown.append, sleep=sleeps.append,
                                cache=TokenCache(tmp_path / "tokens.json"))
    assert cred.get_token("https://x/.default").token == "user-token"
    assert shown == ["go sign in"] and sleeps == [1.0, 1.0, 6.0]
    assert entra.calls[0][1]["scope"] == "https://x/.default offline_access"
    assert entra.calls[-1][1]["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"


def test_device_code_declined():
    entra = FakeEntra((200, {"device_code": "dc", "user_code": "A", "verification_uri": "u", "interval": 0}),
                      (400, {"error": "authorization_declined", "error_description": "The user declined."}))
    with pytest.raises(AuthError, match="declined"):
        DeviceCodeCredential("t", "c", poster=entra, prompt=lambda m: None, sleep=lambda s: None, cache=None).get_token("s")


def test_cache_file_is_private_and_refresh_is_used(tmp_path):
    cache = TokenCache(tmp_path / "sub" / "tokens.json")
    entra = FakeEntra((200, {"device_code": "dc", "user_code": "A", "verification_uri": "u", "interval": 0}),
                      (200, token_body("first", refresh="r1", expires_in=10)))
    cred = DeviceCodeCredential("t", "c", poster=entra, prompt=lambda m: None, sleep=lambda s: None, cache=cache)
    cred.get_token("s")
    mode = stat.S_IMODE(os.stat(cache.path).st_mode)
    assert mode == 0o600
    # A new process (new credential) with an expired access token uses the refresh token, no prompt.
    entra2 = FakeEntra((200, token_body("second", refresh="r2")))
    cred2 = DeviceCodeCredential("t", "c", poster=entra2, prompt=lambda m: pytest.fail("prompted"), cache=cache)
    assert cred2.get_token("s").token == "second"
    assert entra2.calls[0][1]["grant_type"] == "refresh_token" and entra2.calls[0][1]["refresh_token"] == "r1"
    assert cache.get("user|t|c|s")["refresh_token"] == "r2"
    # A third credential within the token's lifetime needs no network at all.
    cred3 = DeviceCodeCredential("t", "c", poster=FakeEntra(), prompt=lambda m: pytest.fail("prompted"), cache=cache)
    assert cred3.get_token("s").token == "second"
    cred3.sign_out()
    assert cache.get("user|t|c|s") is None


def test_revoked_refresh_token_falls_back_to_sign_in(tmp_path):
    cache = TokenCache(tmp_path / "tokens.json")
    cache.put("user|t|c|s", {"refresh_token": "old", "expires_on": 0})
    entra = FakeEntra((400, {"error": "invalid_grant"}),
                      (200, {"device_code": "dc", "user_code": "A", "verification_uri": "u", "interval": 0}),
                      (200, token_body("fresh")))
    cred = DeviceCodeCredential("t", "c", poster=entra, prompt=lambda m: None, sleep=lambda s: None, cache=cache)
    assert cred.get_token("s").token == "fresh"


def test_browser_flow_with_pkce_and_state():
    seen = {}

    def fake_browser(url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
        seen.update(q)

        def visit():
            time.sleep(0.05)
            back = q["redirect_uri"] + "/?" + urllib.parse.urlencode({"code": "auth-code", "state": q["state"]})
            with urllib.request.urlopen(back, timeout=5) as resp:
                seen["page"] = resp.read().decode()

        seen["thread"] = threading.Thread(target=visit, daemon=True)
        seen["thread"].start()

    entra = FakeEntra((200, token_body("browser-token")))
    cred = BrowserCredential("t", "c", open_browser=False, on_url=fake_browser, poster=entra, cache=None, wait=10)
    assert cred.get_token("https://x/.default").token == "browser-token"
    assert seen["code_challenge_method"] == "S256" and seen["redirect_uri"].startswith("http://localhost:")
    fields = entra.calls[0][1]
    assert fields["grant_type"] == "authorization_code" and fields["code"] == "auth-code"
    import base64
    import hashlib

    expected = base64.urlsafe_b64encode(hashlib.sha256(fields["code_verifier"].encode()).digest()).rstrip(b"=").decode()
    assert expected == seen["code_challenge"]  # the verifier matches the challenge sent to Entra
    seen["thread"].join(5)  # sign-in can finish before the fake browser has read the page
    assert "Signed in" in seen["page"]


def test_browser_flow_rejects_wrong_state():
    def attacker(url):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))

        def visit():
            time.sleep(0.05)
            try:
                urllib.request.urlopen(q["redirect_uri"] + "/?code=evil&state=wrong", timeout=5)
            except Exception:  # noqa: BLE001 - a 400 is expected
                pass

        threading.Thread(target=visit, daemon=True).start()

    cred = BrowserCredential("t", "c", open_browser=False, on_url=attacker, poster=FakeEntra(), cache=None, wait=1)
    with pytest.raises(AuthError, match="Timed out"):
        cred.get_token("s")


def test_credential_from_env(monkeypatch):
    for k in ("CINDERTRACE_TENANT_ID", "CINDERTRACE_CLIENT_ID", "CINDERTRACE_CLIENT_SECRET",
              "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(AuthError, match="CINDERTRACE_TENANT_ID"):
        credential_from_env()
    monkeypatch.setenv("CINDERTRACE_TENANT_ID", "t")
    monkeypatch.setenv("CINDERTRACE_CLIENT_ID", "c")
    assert isinstance(credential_from_env(interactive="device", cache=None), DeviceCodeCredential)
    assert isinstance(credential_from_env(interactive="browser", cache=None), BrowserCredential)
    monkeypatch.setenv("CINDERTRACE_CLIENT_SECRET", "s")
    assert isinstance(credential_from_env(), SecretCredential)


# -- REST engines ----------------------------------------------------------------
class FakeHttp:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, url, headers, body, timeout):
        self.calls.append((url, headers, json.loads(body)))
        status, payload = self.answers.pop(0)
        return status, {}, (json.dumps(payload).encode() if payload is not None else b"")


def test_kusto_engine_v1(monkeypatch):
    http = FakeHttp((200, {"Tables": [
        {"TableName": "Table_0", "Columns": [
            {"ColumnName": "Timestamp", "DataType": "DateTime", "ColumnType": "datetime"},
            {"ColumnName": "Bag", "DataType": "Object", "ColumnType": "dynamic"},
            {"ColumnName": "Gap", "DataType": "TimeSpan", "ColumnType": "timespan"},
            {"ColumnName": "N", "DataType": "Int64", "ColumnType": "long"}],
         "Rows": [["2026-06-01T10:00:00.1234567Z", '{"a": 1}', "01:30:00", 5]]},
        {"TableName": "Table_1", "Columns": [], "Rows": []}]}))
    engine = KustoEngine("https://mine.westus.kusto.windows.net/", "MyDatabase",
                         StaticTokenCredential("tok"), transport=http)
    rs = engine.execute(DeviceInfo | where(DeviceInfo.Timestamp > F.ago("1d")) | take(1))
    url, headers, body = http.calls[0]
    assert url == "https://mine.westus.kusto.windows.net/v1/rest/query"
    assert headers["Authorization"] == "Bearer tok" and body["db"] == "MyDatabase" and "DeviceInfo" in body["csl"]
    row = rs.first()
    assert row["Bag"] == {"a": 1} and row["Gap"].total_seconds() == 5400 and row["N"] == 5
    assert row["Timestamp"].microsecond == 123456
    assert kusto_scope("https://c.kusto.windows.net/") == "https://c.kusto.windows.net/.default"


def test_kusto_engine_errors_and_read_only():
    http = FakeHttp((400, {"error": {"code": "BadRequest", "message": "Semantic error: 'Nope' not found"}}))
    engine = KustoEngine("https://c", "db", StaticTokenCredential("t"), transport=http, validate=False)
    with pytest.raises(EngineError, match="Semantic error"):
        engine.execute("Nope | take 1")
    with pytest.raises(EngineError, match="Control commands"):
        engine.execute(".drop table X")


def test_log_analytics_engine(monkeypatch):
    http = FakeHttp((200, {"tables": [{"name": "PrimaryResult", "columns": [
        {"name": "TimeGenerated", "type": "datetime"}, {"name": "Props", "type": "dynamic"}, {"name": "Ok", "type": "bool"}],
        "rows": [["2026-06-01T10:00:00Z", '["x"]', True]]}]}), (204, None))
    engine = LogAnalyticsEngine("ws-id", StaticTokenCredential("t"), transport=http, validate=False)
    rs = engine.execute("SigninLogs | take 1", timespan="7d")
    url, headers, body = http.calls[0]
    assert url == "https://api.loganalytics.azure.com/v1/workspaces/ws-id/query"
    assert body == {"query": "SigninLogs | take 1", "timespan": "P7D"} and headers["Prefer"] == "wait=180"
    assert rs.first()["Props"] == ["x"] and rs.first()["Ok"] is True
    assert len(engine.execute("Empty | take 1")) == 0  # 204 No Content from an empty workspace
