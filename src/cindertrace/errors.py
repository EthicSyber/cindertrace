"""Exceptions raised by cindertrace.

Every error is a :class:`CinderException`. Catch the base class to handle anything cindertrace raises,
or a branch to handle one kind of failure::

    CinderException
    ├── QueryBuildError           a value or argument doesn't fit where it was used
    │   ├── LengthMismatchError
    │   └── UnevenArgumentsError
    ├── QueryValidationError      the validator found errors; the query was not sent
    ├── LabUnsupportedError       the lab doesn't run this operator or function yet
    ├── EngineError               a real engine refused or failed a query
    │   ├── AuthError
    │   ├── PermissionDeniedError
    │   ├── QueryRejectedError
    │   ├── ThrottledError
    │   ├── LimitExceededError
    │   ├── ControlCommandRefusedError
    │   └── EngineUnavailableError
    ├── EnvFileError              a settings file can't be read
    │   └── SecretInEnvFileError
    └── CollectError              collecting host logs failed
        ├── CollectorUnavailableError
        ├── CollectorBlockedError
        ├── CollectTimeoutError
        ├── CollectorOutputError
        ├── ChannelReadError
        ├── RemoteConnectError
        └── SourceReadError

Each error has the same fields: ``message``, ``code`` (a short, stable name to match on), ``hint`` (what
to try next, or ``""``), ``query`` (the KQL text, when there is one) and ``details`` (extra facts such as
the HTTP status). ``to_dict()`` gives all of them for logs. None of them hold result rows or secrets.

The 0.1 names (``KqlError``, ``KqlValueError``, ``KqlSchemaError``, ``KqlLengthMismatchError``,
``KqlUnevenArgumentError``) still import, with a ``DeprecationWarning``, and are removed in 0.3.
"""
from __future__ import annotations

import re
import warnings
from typing import Any

__all__ = [
    "CinderException", "QueryBuildError", "LengthMismatchError", "UnevenArgumentsError",
    "QueryValidationError", "LabUnsupportedError", "EngineError", "AuthError", "PermissionDeniedError",
    "QueryRejectedError", "ThrottledError", "LimitExceededError", "ControlCommandRefusedError",
    "EngineUnavailableError", "EnvFileError", "SecretInEnvFileError", "CollectError", "CollectorUnavailableError",
    "CollectorBlockedError", "CollectTimeoutError", "CollectorOutputError", "ChannelReadError", "RemoteConnectError",
    "SourceReadError",
    "error_from_response",
]


class CinderException(Exception):
    """Base class for every cindertrace error.

    ``message`` says what went wrong, ``hint`` what to try next, ``code`` is a short stable name for
    matching, ``query`` is the KQL text involved (if any) and ``details`` holds extra facts."""

    code = "cindertrace_error"
    default_hint = ""

    def __init__(self, message: str = "", *, hint: str | None = None, code: str | None = None,
                 query: str | None = None, **details: Any):
        super().__init__(message)
        self.message = message
        self.hint = self.default_hint if hint is None else hint
        if code is not None:
            self.code = code
        self.query = query
        self.details: dict[str, Any] = {k: v for k, v in details.items() if v is not None}

    def __str__(self) -> str:
        return f"{self.message}\nHint: {self.hint}" if self.hint else self.message

    def to_dict(self) -> dict[str, Any]:
        """The error as plain data: type, code, message, hint, query and details."""
        out: dict[str, Any] = {"error": type(self).__name__, "code": self.code, "message": self.message}
        if self.hint:
            out["hint"] = self.hint
        if self.query:
            out["query"] = self.query
        if self.details:
            out["details"] = dict(self.details)
        return out

    def summary(self) -> str:
        """One line to search logs by: the code, then the details that say where it failed."""
        parts = [self.code] + [f"{k}={self.details[k]}" for k in _SUMMARY_KEYS
                               if self.details.get(k) not in ("", None)]
        return " ".join(parts)


_SUMMARY_KEYS = ("engine", "status", "server_code", "limit", "retry_after", "line", "position", "path", "name",
                 "command", "url", "collector", "reason", "computers", "channels", "timeout", "exit_code")


# --- building a query -------------------------------------------------------------------------------

class QueryBuildError(CinderException, ValueError):
    """A value can't be rendered, or doesn't fit where it was used, while building a query."""

    code = "query_build"


class LengthMismatchError(QueryBuildError):
    """Columns and values don't line up (for example in ``datatable`` rows)."""

    code = "length_mismatch"

    def __init__(self, columns: int, arguments: int):
        super().__init__(f"Length mismatch: expected {columns} value(s) but got {arguments}.",
                         columns=columns, arguments=arguments)


class UnevenArgumentsError(QueryBuildError):
    """Arguments must come in pairs, but an odd number was passed."""

    code = "uneven_arguments"

    def __init__(self, arguments_passed: int):
        super().__init__(f"Received {arguments_passed} argument(s); arguments must be passed in pairs.",
                         arguments=arguments_passed)


# --- validation and the lab -------------------------------------------------------------------------

class QueryValidationError(CinderException):
    """The validator found errors (or a table or column isn't in the schema); nothing was sent.

    ``issues`` lists the validator's findings, each with its step number and operator."""

    code = "query_validation"
    default_hint = "Fix each step listed above; `cindertrace check` shows the same list without sending anything."

    def __init__(self, message: str = "", *, issues: list[Any] | None = None, **kwargs: Any):
        super().__init__(message, **kwargs)
        self.issues = list(issues or [])

    def to_dict(self) -> dict[str, Any]:
        """As for every error, plus ``issues`` (level, step, operator, message)."""
        out = super().to_dict()
        if self.issues:
            out["issues"] = [{"level": getattr(i, "level", "error"), "step": getattr(i, "step", None),
                              "operator": getattr(i, "operator", ""), "message": getattr(i, "message", str(i))}
                             for i in self.issues]
        return out


class LabUnsupportedError(CinderException, NotImplementedError):
    """The local lab doesn't implement this operator or function yet. Real engines may still run it."""

    code = "lab_unsupported"
    default_hint = "Run it on a real engine (ADX, Defender or Sentinel), or rewrite that step with supported operators."


# --- engines ------------------------------------------------------------------------------------------

class EngineError(CinderException):
    """A real engine (Defender, Log Analytics, Data Explorer) refused or failed a query.

    ``details`` may hold ``engine``, ``status`` (HTTP), ``server_code`` (the service's own error code),
    ``line`` and ``position`` (where in the query), ``retry_after`` (seconds) and ``limit``."""

    code = "engine_error"

    @property
    def engine(self) -> str | None:
        """The engine's name, such as ``"defender"`` or ``"kusto"``."""
        return self.details.get("engine")

    @property
    def status(self) -> int | None:
        """The HTTP status, when the error came from a response."""
        return self.details.get("status")


class AuthError(EngineError):
    """Sign-in failed; the message carries Entra ID's explanation."""

    code = "auth"
    default_hint = "Run `cindertrace login` again; the troubleshooting table in docs/SETUP.md covers the common sign-in errors."


class PermissionDeniedError(EngineError):
    """Signed in, but the account or app isn't allowed to run this query or read this table (401 or 403)."""

    code = "permission_denied"
    default_hint = ("Check the app's API permission (ThreatHunting.Read.All for Defender, Data.Read for "
                    "Log Analytics, a viewer role on the Data Explorer database) and that admin consent "
                    "was granted. docs/SETUP.md has the steps.")


class QueryRejectedError(EngineError):
    """The engine couldn't parse or resolve the query (a syntax or semantic error). ``line`` and
    ``position`` say where, when the engine reports it; ``str()`` shows the line with a caret under it."""

    code = "query_rejected"
    default_hint = "Fix the query at the marked spot; `cindertrace check` catches most of these before sending."

    @property
    def line(self) -> int | None:
        """1-based line in the query text, when the engine reported it."""
        return self.details.get("line")

    @property
    def position(self) -> int | None:
        """1-based column in that line, when the engine reported it."""
        return self.details.get("position")

    def __str__(self) -> str:
        text = self.message
        pointer = _caret(self.query, self.line, self.position)
        if pointer:
            text += "\n" + pointer
        return f"{text}\nHint: {self.hint}" if self.hint else text


class ThrottledError(EngineError):
    """The engine kept answering 429 (too many requests) after every retry. ``retry_after`` is in seconds."""

    code = "throttled"
    default_hint = "Wait and try again; run fewer queries at once, or raise max_retries on the engine."

    @property
    def retry_after(self) -> float | None:
        """Seconds the engine asked to wait, when it said."""
        return self.details.get("retry_after")


class LimitExceededError(EngineError):
    """The query hit a service limit: result size, memory, run time or quota. ``limit`` names it."""

    code = "limit_exceeded"
    default_hint = "Narrow the query: a shorter time range, an earlier where, fewer columns, or summarize before returning rows."

    @property
    def limit(self) -> str | None:
        """Which limit: ``"result_size"``, ``"memory"``, ``"timeout"``, ``"quota"``, ``"request_size"``
        or ``"service_limit"`` (the engine said a limit was hit without saying which)."""
        return self.details.get("limit")


class ControlCommandRefusedError(EngineError):
    """cindertrace refused to send a control command (text starting with ``.``, such as ``.drop``)."""

    code = "control_command_refused"
    default_hint = "Engines only run read queries. Remove the command; to load lab data into ADX use `cindertrace adx upload`."


class EngineUnavailableError(EngineError):
    """The engine couldn't be reached or failed on its side (network error, timeout, 5xx)."""

    code = "engine_unavailable"
    default_hint = "Check the network and the engine's URL, then try again; a 5xx usually passes in a few minutes."


# --- settings files -----------------------------------------------------------------------------------

class EnvFileError(CinderException):
    """A settings (``.env``) file couldn't be read. ``path`` and ``line`` say where; values are never shown."""

    code = "env_file"
    default_hint = "Each line is NAME=value. Blank lines and lines starting with # are skipped."


class SecretInEnvFileError(EnvFileError):
    """A settings file holds a client secret. Secrets only ever come from the environment itself."""

    code = "secret_in_env_file"
    default_hint = ("Remove the secret from the file and set it in the shell for this session only, "
                    "or use delegated sign-in, which needs no secret.")


# --- collecting host logs ------------------------------------------------------------------------------

class CollectError(CinderException):
    """Collecting logs from a computer failed. ``collector`` names the collector (``"windows"``, ``"linux"``
    or ``"macos"``); nothing was stored unless the message says so. Details never carry event contents."""

    code = "collect"
    default_hint = "Check the arguments with `cindertrace collect <system> --dry-run`, which shows what would run."


class CollectorUnavailableError(CollectError):
    """The collector can't run here: the wrong operating system, or the shell, PowerShell or the script is
    missing."""

    code = "collector_unavailable"
    default_hint = ("`collect windows` reads the event logs of the Windows computer it runs on. Run it there, "
                    "or load a file the script wrote with --from-file.")


class CollectorBlockedError(CollectError):
    """Windows refused to run the collector script, usually because of the PowerShell execution policy.
    cindertrace never bypasses that policy."""

    code = "collector_blocked"
    default_hint = ("Run `Get-ExecutionPolicy -List` to see which scope blocks scripts. If a policy set by your "
                    "organisation blocks it, ask its owner; cindertrace won't work around it.")


class CollectTimeoutError(CollectError):
    """The collector ran past its time limit and was stopped; nothing from that run was stored."""

    code = "collect_timeout"
    default_hint = "Collect less at once: a shorter --since, fewer channels, --event-id, or a lower --max-events. Or raise --timeout."


class CollectorOutputError(CollectError):
    """The collector's output was cut short or isn't in the expected format; nothing was stored."""

    code = "collector_output"
    default_hint = ("Run the script by hand (`--dry-run` prints the command) and look at its output; if it came "
                    "from a file, write that file again with the script that ships with this version.")


class ChannelReadError(CollectError):
    """One or more channels couldn't be read (not found, access denied, turned off). Events from the
    other channels were stored. ``channels`` maps each failed channel to its status."""

    code = "channel_read"
    default_hint = ("Channel names are exact (`Get-WinEvent -ListLog *` lists them). The Security channel needs "
                    "a terminal run as administrator, or an account in the local Event Log Readers group.")


class RemoteConnectError(CollectError):
    """Another computer couldn't be read: the connection, the sign-in or the session failed, and nothing from
    it was stored. ``reason`` is the short name PowerShell gives the failure, such as ``ServerNotTrusted``."""

    code = "remote_connect"
    default_hint = ("`Test-WSMan NAME` shows whether the computer answers at all. docs/COLLECT.md lists what both "
                    "computers need.")


class SourceReadError(CollectError):
    """One or more sources on a Linux or macOS computer couldn't be read (the journal, a log file, the
    unified log or the process list). Rows from the other sources were stored. ``sources`` maps each
    failed source to its status."""

    code = "source_read"
    default_hint = ("A log file may need `sudo` to read (auth.log, secure). `journalctl` must be on the "
                    "computer for the journal, and `log` for the macOS unified log.")


# --- reading engine error responses -------------------------------------------------------------------

_LINE_POS = (
    re.compile(r"line\s*\[\s*(\d+)\s*,\s*(\d+)\s*\]", re.I),                          # line [2,5]
    re.compile(r"line\s*[:=]?\s*(\d+)\s*,\s*(?:pos(?:ition)?)\s*[:=]?\s*(\d+)", re.I),  # line:2, position:5
)
_LIMITS = (  # (limit, phrases in the error text); specific phrases only, so a column name can't match
    ("result_size", ("e_query_result_set_too_large", "result set too large", "result set has exceeded",
                     "exceeded the allowed result size")),
    ("memory", ("e_low_memory_condition", "e_runaway_query", "low memory condition", "exceeded the memory")),
    ("timeout", ("e_query_timeout", "execution timeout", "query execution time exceeded",
                 "exceeded the allowed execution time", "request execution timeout")),
    ("quota", ("quota", "cpu resources")),
    ("service_limit", ("exceeded the allowed limits",)),
)
_WAIT = re.compile(r"\bagain in (\d+) ?(second|minute|hour)", re.I)  # You can request again in 21 seconds
_UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600}
_LONGEST_WAIT = 120.0  # seconds; a quota that resets later than this is a limit, not a pause


def error_from_response(status: int, raw: bytes, *, engine: str, query: str | None = None,
                        label: str | None = None, headers: dict[str, str] | None = None) -> EngineError:
    """Turn an engine's HTTP error response into the most specific :class:`EngineError`.

    Reads the JSON error shapes used by Microsoft Graph, Log Analytics and Data Explorer, including
    nested ``innererror`` objects, and picks out the most specific code, message and position.

    A 429 is a :class:`ThrottledError` unless it names a quota that takes more than two minutes to
    reset, or doesn't say when it does. The wait comes from the ``Retry-After`` header, or else from the
    message ("You can request again in 21 seconds")."""
    message, server_code, line, pos, chain = _read_error_body(raw)
    who = label or engine
    text = f"{who} returned {status}: {message}"
    common = dict(engine=engine, status=status, server_code=server_code, query=query)
    blob = " ".join([message, *chain, server_code or ""]).lower()
    limit = _which_limit(status, blob)
    if status in (401, 403):
        return PermissionDeniedError(text, **common)
    if status == 429:
        wait = _stated_wait(message, headers or {})
        if limit is None or (limit == "quota" and wait is not None and wait <= _LONGEST_WAIT):
            return ThrottledError(text, retry_after=wait, **common)
    if limit:
        return LimitExceededError(text, limit=limit, **common)
    if status in (408, 504) or status >= 500:
        return EngineUnavailableError(text, **common)
    if status == 400:
        return QueryRejectedError(text, line=line, position=pos, **common)
    return EngineError(text, **common)


def _stated_wait(message: str, headers: dict[str, str]) -> float | None:
    """Seconds the engine asked to wait, from the ``Retry-After`` header or the message."""
    for name, value in headers.items():
        if name.lower() == "retry-after":
            try:
                return float(value)
            except ValueError:
                break
    m = _WAIT.search(message)
    return float(max(int(m.group(1)), 1) * _UNIT_SECONDS[m.group(2).lower()]) if m else None


def _which_limit(status: int, blob: str) -> str | None:
    if status == 413:
        return "request_size"
    for name, phrases in _LIMITS:
        if any(p in blob for p in phrases):
            return name
    return None


def _read_error_body(raw: bytes) -> tuple[str, str | None, int | None, int | None, list[str]]:
    """(message, most specific code, line, position, every message seen)."""
    import json

    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return raw[:500].decode("utf-8", errors="replace").strip() or "(no details)", None, None, None, []
    if not isinstance(data, dict):
        return str(data)[:500], None, None, None, []
    messages: list[str] = []
    codes: list[str] = []
    line = pos = None
    node: Any = data.get("error", data)
    seen = 0
    while isinstance(node, dict) and seen < 10:
        seen += 1
        for key in ("message", "@message"):
            if isinstance(node.get(key), str) and node[key].strip() and node[key].strip() not in messages:
                messages.append(node[key].strip())
        for key in ("code", "@errorCode"):
            if isinstance(node.get(key), str) and node[key]:
                codes.append(node[key])
        if line is None and isinstance(node.get("line"), int):
            line, pos = node["line"], node.get("pos") if isinstance(node.get("pos"), int) else None
        node = node.get("innererror") or node.get("innerError")
    if not messages:
        messages = [json.dumps(data)[:500]]
    if line is None:
        for msg in messages:
            for pattern in _LINE_POS:
                m = pattern.search(msg)
                if m:
                    line, pos = int(m.group(1)), int(m.group(2))
                    break
            if line is not None:
                break
    # The outer message is often generic ("Bad request"); join it with the most specific one.
    message = messages[0] if len(messages) == 1 else f"{messages[0].rstrip('.')}: {messages[-1]}"
    return message, (codes[-1] if codes else None), line, pos, messages


def _caret(query: str | None, line: int | None, position: int | None) -> str:
    if not query or not line:
        return ""
    lines = query.splitlines()
    if not 1 <= line <= len(lines):
        return ""
    text = lines[line - 1]
    out = f"  {line} | {text}"
    if position and 1 <= position <= len(text) + 1:
        out += "\n" + " " * (len(f"  {line} | ") + position - 1) + "^"
    return out


# --- 0.1 names, kept for one release --------------------------------------------------------------------

_OLD_NAMES = {
    "KqlError": "CinderException",
    "KqlValueError": "QueryBuildError",
    "KqlSchemaError": "QueryValidationError",
    "KqlLengthMismatchError": "LengthMismatchError",
    "KqlUnevenArgumentError": "UnevenArgumentsError",
}


def __getattr__(name: str) -> Any:
    if name in _OLD_NAMES:
        new = _OLD_NAMES[name]
        warnings.warn(f"{name} is now {new}; the old name is removed in cindertrace 0.3.",
                      DeprecationWarning, stacklevel=2)
        return globals()[new]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
