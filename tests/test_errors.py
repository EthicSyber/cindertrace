"""The CinderException tree: shared fields, old names, and engine responses turned into specific errors.

The response bodies follow the error shapes Microsoft Graph, Log Analytics and Data Explorer document.
They are not recorded from a live service; tests/integration checks real answers when it runs."""
import json
import warnings

import pytest

import cindertrace
from cindertrace import F, take, where
from cindertrace.engine.azure import KustoEngine, LogAnalyticsEngine
from cindertrace.engine.defender import DefenderEngine
from cindertrace.errors import (
    AuthError, CinderException, ControlCommandRefusedError, EngineError, EngineUnavailableError, EnvFileError,
    LabUnsupportedError, LengthMismatchError, LimitExceededError, PermissionDeniedError, QueryBuildError,
    QueryRejectedError, QueryValidationError, SecretInEnvFileError, ThrottledError, UnevenArgumentsError,
    error_from_response,
)
from cindertrace.schema.defender import DeviceLogonEvents


class Cred:
    def get_token(self, scope):
        return type("T", (), {"token": "t"})()


def answers(*replies):
    """A transport that answers from a script: (status, body dict or bytes, headers)."""
    queue = list(replies)

    def transport(url, headers, body, timeout):
        status, payload, *rest = queue.pop(0)
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return status, (rest[0] if rest else {}), raw
    return transport


# --- the tree -------------------------------------------------------------------------------------

@pytest.mark.parametrize("cls", [
    QueryBuildError, LengthMismatchError, UnevenArgumentsError, QueryValidationError, LabUnsupportedError,
    EngineError, AuthError, PermissionDeniedError, QueryRejectedError, ThrottledError, LimitExceededError,
    ControlCommandRefusedError, EngineUnavailableError, EnvFileError, SecretInEnvFileError])
def test_every_error_is_a_cinder_exception_with_a_code(cls):
    assert issubclass(cls, CinderException)
    assert cls.code and cls.code != CinderException.code
    assert cls.__doc__


def test_python_base_classes_are_kept():
    assert issubclass(QueryBuildError, ValueError)  # existing `except ValueError` still works
    assert issubclass(LabUnsupportedError, NotImplementedError)
    assert issubclass(AuthError, EngineError)


def test_fields_str_and_to_dict():
    e = QueryRejectedError("bad", query="T\n| where X > 1", line=2, position=9, status=400, engine="kusto")
    assert e.message == "bad" and e.line == 2 and e.position == 9 and e.status == 400 and e.engine == "kusto"
    text = str(e)
    assert "  2 | | where X > 1" in text and text.splitlines()[2].index("^") == len("  2 | ") + 8
    assert text.endswith("Hint: " + QueryRejectedError.default_hint)
    d = e.to_dict()
    assert d["error"] == "QueryRejectedError" and d["code"] == "query_rejected"
    assert d["details"] == {"line": 2, "position": 9, "status": 400, "engine": "kusto"}
    assert json.dumps(d)  # plain data, ready for a log


def test_hint_and_code_can_be_overridden_and_none_details_dropped():
    e = EngineError("x", hint="", code="custom", status=None)
    assert str(e) == "x" and e.code == "custom" and e.details == {}


def test_caret_is_skipped_when_the_position_is_outside_the_query():
    assert "^" not in str(QueryRejectedError("bad", query="T", line=5, position=1))
    assert "^" not in str(QueryRejectedError("bad", line=1, position=1))


@pytest.mark.parametrize("old,new", [
    ("KqlError", CinderException), ("KqlValueError", QueryBuildError), ("KqlSchemaError", QueryValidationError),
    ("KqlLengthMismatchError", LengthMismatchError), ("KqlUnevenArgumentError", UnevenArgumentsError)])
def test_old_names_still_import_with_a_warning(old, new):
    from cindertrace import errors

    for module in (errors, cindertrace):
        with pytest.warns(DeprecationWarning, match=f"{old} is now {new.__name__}"):
            assert getattr(module, old) is new


def test_unknown_names_still_raise_attribute_error():
    with pytest.raises(AttributeError):
        cindertrace.NoSuchThing  # noqa: B018
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        from cindertrace import CinderException as Base  # the new names never warn
    assert Base is CinderException


# --- validation -------------------------------------------------------------------------------------

def test_validation_error_carries_the_issues_and_query():
    engine = DefenderEngine(Cred(), transport=answers())
    q = DeviceLogonEvents | where(F.col("NoSuchColumn") == "x") | take(5)
    with pytest.raises(QueryValidationError) as info:
        engine.execute(q)
    e = info.value
    assert e.issues and e.issues[0].step == 1 and "NoSuchColumn" in e.issues[0].message
    assert "NoSuchColumn" in e.query
    assert e.to_dict()["issues"][0]["operator"] == "where"


def test_control_commands_are_refused_with_their_own_error():
    engine = KustoEngine("https://c", "db", Cred(), transport=answers(), validate=False)
    with pytest.raises(ControlCommandRefusedError) as info:
        engine.execute("print 1;\n.drop table X")
    assert info.value.details["command"] == ".drop" and isinstance(info.value, EngineError)


# --- engine responses ---------------------------------------------------------------------------------

LOG_ANALYTICS_SYNTAX = {"error": {
    "message": "The request had some invalid properties", "code": "BadArgumentError",
    "innererror": {"code": "SyntaxError", "message": "A recognition error occurred in the query.",
                   "innererror": {"code": "SYN0002", "message": "Query could not be parsed at 'whre' on line [2,3]",
                                  "line": 2, "pos": 3, "token": "whre"}}}}
KUSTO_SEMANTIC = {"error": {
    "code": "General_BadRequest", "message": "Request is invalid and cannot be executed.",
    "@type": "Kusto.Data.Exceptions.SemanticException",
    "@message": "Semantic error: 'where' operator: Failed to resolve column or scalar expression named 'Nope'",
    "@permanent": True}}
GRAPH_PARSE = {"error": {"code": "BadRequest", "message": "Query could not be parsed at 'whre' on line [2,3]",
                         "innerError": {"date": "2026-12-21T07:00:00", "request-id": "r"}}}


def test_log_analytics_syntax_error_points_at_the_line():
    engine = LogAnalyticsEngine("ws", Cred(), transport=answers((400, LOG_ANALYTICS_SYNTAX)), validate=False)
    with pytest.raises(QueryRejectedError) as info:
        engine.execute("SigninLogs\n| whre ResultType != 0")
    e = info.value
    assert (e.line, e.position, e.status, e.engine) == (2, 3, 400, "loganalytics")
    assert e.details["server_code"] == "SYN0002"
    assert "invalid properties" in e.message and "could not be parsed" in e.message
    assert "  2 | | whre ResultType != 0\n" + " " * 8 + "^" in str(e)


def test_kusto_semantic_error_keeps_the_real_reason():
    engine = KustoEngine("https://c", "db", Cred(), transport=answers((400, KUSTO_SEMANTIC)), validate=False)
    with pytest.raises(QueryRejectedError, match="Failed to resolve column or scalar expression named 'Nope'"):
        engine.execute("T | where Nope > 1")


def test_defender_parse_error_reads_the_position_from_the_message():
    engine = DefenderEngine(Cred(), transport=answers((400, GRAPH_PARSE)), validate=False)
    with pytest.raises(QueryRejectedError) as info:
        engine.execute("DeviceLogonEvents\n| whre ActionType == 'LogonFailed'")
    assert (info.value.line, info.value.position) == (2, 3) and info.value.engine == "defender"
    assert info.value.query.startswith("DeviceLogonEvents")


@pytest.mark.parametrize("status,body,cls,limit", [
    (403, {"error": {"code": "Forbidden", "message": "Missing role permissions"}}, PermissionDeniedError, None),
    (401, b"", PermissionDeniedError, None),
    (400, {"error": {"code": "BadRequest", "message": "Query result set has exceeded the internal record count limit"}},
     LimitExceededError, "result_size"),
    (400, {"error": {"message": "x", "@type": "Kusto.Data.Exceptions.KustoServicePartialQueryFailureLowMemoryConditionException",
                     "@message": "E_LOW_MEMORY_CONDITION"}}, LimitExceededError, "memory"),
    (429, {"error": {"code": "TooManyRequests", "message": "Tenant quota exceeded for this hour"}},
     LimitExceededError, "quota"),
    (400, {"error": {"message": "Query execution has exceeded the allowed limits"}}, LimitExceededError, "service_limit"),
    (413, b"too big", LimitExceededError, "request_size"),
    (503, b"<html>Service Unavailable</html>", EngineUnavailableError, None),
    (400, {"error": {"code": "BadRequest", "message": "Failed to resolve column named 'timeout'"}},
     QueryRejectedError, None),
    (404, {"error": {"code": "NotFound", "message": "Workspace not found"}}, EngineError, None),
])
def test_status_and_body_pick_the_error(status, body, cls, limit):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    e = error_from_response(status, raw, engine="kusto")
    assert type(e) is cls and e.status == status
    assert e.details.get("limit") == limit


def test_throttling_retries_then_raises_throttled_with_retry_after(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    busy = (429, {"error": {"code": "TooManyRequests", "message": "Rate limit"}}, {"Retry-After": "7"})
    engine = DefenderEngine(Cred(), transport=answers(busy, busy, busy), validate=False, max_retries=2)
    with pytest.raises(ThrottledError) as info:
        engine.execute("DeviceInfo | take 1")
    assert info.value.retry_after == 7 and "after 3 tries" in info.value.message


# The answer a live Defender tenant gives past 45 calls a minute (without a Retry-After header here).
CALL_QUOTA = (429, {"error": {"code": "TooManyRequests", "message":
                              "API calls quota exceeded! Maximum allowed 45 per 00:01:00 for the key "
                              "Destination+TenantOD. You can request again in 21 seconds"}})


@pytest.mark.parametrize("make", [
    lambda t: DefenderEngine(Cred(), transport=t, validate=False),
    lambda t: LogAnalyticsEngine("ws", Cred(), transport=t, validate=False),
    lambda t: KustoEngine("https://c", "db", Cred(), transport=t, validate=False),
], ids=["defender", "loganalytics", "kusto"])
def test_a_call_quota_waits_as_long_as_the_message_says(make, monkeypatch):
    waits = []
    monkeypatch.setattr("time.sleep", waits.append)
    done = (400, {"error": {"code": "BadRequest", "message": "the next try got through"}})
    with pytest.raises(QueryRejectedError, match="the next try got through"):
        make(answers(CALL_QUOTA, done)).execute("DeviceInfo | take 1")
    assert waits == [21]


@pytest.mark.parametrize("message,headers,cls,wait", [
    ("Quota exceeded. You can request again in 1 minute", {}, ThrottledError, 60),
    ("Quota exceeded. You can request again in 0 seconds", {}, ThrottledError, 1),
    ("Quota exceeded", {"retry-after": "30"}, ThrottledError, 30),
    ("Quota exceeded. You can request again in 21 seconds", {"Retry-After": "25"}, ThrottledError, 25),
    ("Quota exceeded. You can request again in 15 minutes", {}, LimitExceededError, None),
    ("Quota exceeded", {"Retry-After": "900"}, LimitExceededError, None),
    ("Too many requests", {}, ThrottledError, None),
])
def test_a_429_is_retried_only_when_the_wait_is_short(message, headers, cls, wait):
    e = error_from_response(429, json.dumps({"error": {"message": message}}).encode(), engine="defender", headers=headers)
    assert type(e) is cls and e.details.get("retry_after") == wait


def test_network_failure_is_engine_unavailable(monkeypatch):
    import urllib.error
    import urllib.request

    from cindertrace.engine.defender import _urllib_transport

    def refuse(*a, **k):
        raise urllib.error.URLError("connection refused")
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    with pytest.raises(EngineUnavailableError, match="Couldn't reach graph.example: connection refused"):
        _urllib_transport("https://graph.example/q", {}, b"{}", 1)


def test_non_json_bodies_and_odd_shapes_still_give_a_message():
    assert "plain words" in error_from_response(400, b"plain words", engine="x").message
    assert "[1, 2]" in error_from_response(400, b"[1, 2]", engine="x").message
    assert error_from_response(500, b"", engine="x").message.endswith("(no details)")


# --- the command line -------------------------------------------------------------------------------

def test_run_prints_message_and_hint_instead_of_a_traceback(monkeypatch, capsys):
    from cindertrace import cli

    def boom():
        raise QueryValidationError("Column 'Nope' doesn't exist")
    monkeypatch.setattr(cli, "main", boom)
    monkeypatch.setenv("NO_COLOR", "1")
    assert cli.run() == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: Column 'Nope' doesn't exist\nHint:  Fix each step listed above")
    assert err.splitlines()[-1] == "       [query_validation]"
    assert "Traceback" not in err


def test_summary_line_and_cli_layout(capsys, monkeypatch):
    from cindertrace import cli

    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("CINDERTRACE_ERROR_LOG", raising=False)
    e = error_from_response(400, json.dumps(LOG_ANALYTICS_SYNTAX).encode(), engine="loganalytics",
                            query="SigninLogs\n| whre ResultType != 0", label="LogAnalyticsEngine")
    assert e.summary() == "query_rejected engine=loganalytics status=400 server_code=SYN0002 line=2 position=3"
    assert e.message == ("LogAnalyticsEngine returned 400: The request had some invalid properties: "
                         "Query could not be parsed at 'whre' on line [2,3]")
    cli.report_error(e)
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("Error: LogAnalyticsEngine returned 400")
    assert lines[1] == "  2 | | whre ResultType != 0" and lines[2].endswith("^")
    assert lines[3].startswith("Hint:  Fix the query")
    assert lines[4] == "       [" + e.summary() + "]"


def test_error_log_keeps_one_json_line_per_error(tmp_path, monkeypatch, capsys):
    from cindertrace import cli

    log = tmp_path / "errors.jsonl"
    monkeypatch.setenv("CINDERTRACE_ERROR_LOG", str(log))
    cli.report_error(ThrottledError("busy", engine="defender", retry_after=7))
    cli.report_error(QueryValidationError("bad", query="T | take 1"))
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [r["code"] for r in records] == ["throttled", "query_validation"]
    assert records[0]["details"] == {"engine": "defender", "retry_after": 7}
    assert records[0]["version"] == cindertrace.__version__ and records[0]["time"].endswith("Z")
    assert records[1]["query"] == "T | take 1"


def test_error_log_that_cant_be_written_doesnt_hide_the_error(tmp_path, monkeypatch, capsys):
    from cindertrace import cli

    monkeypatch.setenv("CINDERTRACE_ERROR_LOG", str(tmp_path / "missing-folder" / "errors.jsonl"))
    cli.report_error(EngineError("boom"))
    err = capsys.readouterr().err
    assert "Error: boom" in err and "couldn't write the error log" in err
