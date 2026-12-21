"""Collect Windows event logs from this computer into a lab store, as ``WindowsEvent`` rows.

Nothing is installed and nothing on the computer changes. cindertrace runs the PowerShell script that
ships next to this module (``collect_windows.ps1``), which reads the requested channels with
``Get-WinEvent`` and prints one JSON line per event. This module checks the arguments before anything
runs, starts PowerShell without a shell and with a time limit, reads the lines as they arrive, turns each
event's XML into a row, and stores the rows::

    from cindertrace.collect import collect_windows
    from cindertrace.lab import SqliteStore

    with SqliteStore("collected.db") as store:
        report = collect_windows(store, ["Security", "System"], since="1d", event_ids=[4624, 4625])
    print(report.summary())

Collected events are work data: they stay in the local store (``*.db`` and lab folders are git-ignored).
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
from typing import Any, Iterable, Iterator

from ..errors import (
    ChannelReadError, CollectError, CollectorBlockedError, CollectorOutputError, CollectorUnavailableError,
    CollectTimeoutError,
)

__all__ = [
    "SCRIPT", "CollectRequest", "ChannelResult", "CollectResult", "parse_since", "find_powershell",
    "build_command", "run_collector", "read_output", "read_output_file", "event_to_row", "store_events",
    "collect_windows", "raise_for_channels",
]

PROTOCOL = 1
SCRIPT = pathlib.Path(__file__).with_name("collect_windows.ps1")
CHANNEL_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,254}\Z")
MAX_CHANNELS = 16
MAX_EVENT_IDS = 20
MAX_EVENTS_LIMIT = 200_000
DEFAULT_MAX_EVENTS = 5_000
DEFAULT_TIMEOUT = 300.0
MAX_LINE_BYTES = 16 * 1024 * 1024   # one event's XML is a few KB; anything this long is not an event
MAX_STDERR_BYTES = 64 * 1024
TABLE = "WindowsEvent"
STATUSES = ("ok", "not_found", "access_denied", "disabled", "failed")
LEVEL_NAMES = {0: "Information", 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose"}

_UTC = _dt.timezone.utc
_SINCE = re.compile(r"(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?\Z")
_UNSAFE_XML = re.compile(r"<!(?:DOCTYPE|ENTITY)", re.I)
_POLICY_TEXT = ("about_execution_policies", "running scripts is disabled", "is not digitally signed",
                "execution policy")


def _bad_request(message: str, **details: Any) -> CollectError:
    return CollectError(message, code="collect_bad_request", collector="windows",
                        hint="`cindertrace collect windows --help` lists the options and their limits.", **details)


# ---------------------------------------------------------------------------------------------------------
# The request: checked here first, and again by the script
# ---------------------------------------------------------------------------------------------------------

def parse_since(text: str, now: _dt.datetime | None = None) -> _dt.datetime:
    """The start of the collection window, in UTC to the second.

    ``text`` is a length of time back from ``now`` (``30m``, ``12h``, ``7d``, ``1d12h``) or a point in time
    in ISO 8601 (``2026-12-20T08:00:00Z``; without an offset it is read as UTC)."""
    now = (now or _dt.datetime.now(_UTC)).astimezone(_UTC)
    value = (text or "").strip()
    match = _SINCE.match(value)
    if value and match and any(match.groups()):
        d, h, m, s = (int(g or 0) for g in match.groups())
        start = now - _dt.timedelta(days=d, hours=h, minutes=m, seconds=s)
    else:
        from ..results import parse_datetime

        try:
            start = parse_datetime(value).astimezone(_UTC)
        except (ValueError, IndexError):
            raise _bad_request(f"--since takes a length of time like 30m, 12h or 7d, or an ISO 8601 time; "
                               f"got {text!r}.") from None
    start = start.replace(microsecond=0)
    if start > now + _dt.timedelta(minutes=5):
        raise _bad_request(f"--since {text!r} is in the future.")
    if start.year < 1970:
        raise _bad_request(f"--since {text!r} is too far back.")
    return start


@dataclasses.dataclass(frozen=True)
class CollectRequest:
    """What to read: channels, the window's start (UTC), the most events per channel and optional event IDs.
    Creating one checks every value, with the same limits the script applies."""

    channels: tuple[str, ...]
    start: _dt.datetime
    max_events: int = DEFAULT_MAX_EVENTS
    event_ids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        channels = tuple(dict.fromkeys(c.strip() for c in self.channels if c and c.strip()))
        if not channels:
            raise _bad_request("Name at least one channel with --channel, such as --channel System.")
        if len(channels) > MAX_CHANNELS:
            raise _bad_request(f"At most {MAX_CHANNELS} channels per run; got {len(channels)}.")
        for name in channels:
            if not CHANNEL_PATTERN.match(name):
                raise _bad_request(f"Not a channel name: {name!r}. Channel names use letters, digits, space "
                                   "and . _ / - (for example Microsoft-Windows-Sysmon/Operational).")
        if isinstance(self.max_events, bool) or not isinstance(self.max_events, int) \
                or not 1 <= self.max_events <= MAX_EVENTS_LIMIT:
            raise _bad_request(f"--max-events must be from 1 to {MAX_EVENTS_LIMIT}; got {self.max_events!r}.")
        ids = tuple(dict.fromkeys(self.event_ids))
        if len(ids) > MAX_EVENT_IDS:
            raise _bad_request(f"At most {MAX_EVENT_IDS} event IDs per run; got {len(ids)}.")
        for i in ids:
            if isinstance(i, bool) or not isinstance(i, int) or not 0 <= i <= 65535:
                raise _bad_request(f"Event IDs are whole numbers from 0 to 65535; got {i!r}.")
        if not isinstance(self.start, _dt.datetime):
            raise _bad_request("start must be a datetime.")
        start = self.start if self.start.tzinfo else self.start.replace(tzinfo=_UTC)
        object.__setattr__(self, "channels", channels)
        object.__setattr__(self, "event_ids", ids)
        object.__setattr__(self, "start", start.astimezone(_UTC).replace(microsecond=0))

    @property
    def start_text(self) -> str:
        """The start as the script takes it: ``yyyy-MM-ddTHH:mm:ssZ``."""
        return self.start.strftime("%Y-%m-%dT%H:%M:%SZ")

    def script_arguments(self) -> list[str]:
        """The script's arguments, one list item each (several channels or IDs are joined with commas)."""
        args = ["-Channel", ",".join(self.channels), "-StartUtc", self.start_text,
                "-MaxEvents", str(self.max_events)]
        if self.event_ids:
            args += ["-EventId", ",".join(str(i) for i in self.event_ids)]
        return args


def find_powershell(explicit: str | os.PathLike[str] | None = None) -> str:
    """The PowerShell to run: ``explicit`` (an absolute path) if given, else Windows PowerShell at its fixed
    place under ``%SystemRoot%``. PATH is never searched, so another program named powershell can't stand in."""
    if explicit:
        path = pathlib.Path(explicit)
        if not path.is_absolute():
            raise CollectorUnavailableError(f"--powershell must be an absolute path; got {str(explicit)!r}.",
                                            collector="windows")
        if not path.is_file():
            raise CollectorUnavailableError(f"No PowerShell at {str(path)!r}.", collector="windows")
        return str(path)
    if sys.platform != "win32":
        raise CollectorUnavailableError(
            f"`collect windows` reads this computer's Windows event logs, and this computer runs {sys.platform}.",
            collector="windows")
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    path = pathlib.Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not path.is_file():
        raise CollectorUnavailableError(f"Windows PowerShell isn't at {str(path)!r}.", collector="windows",
                                        hint="Pass the full path of PowerShell 7 with --powershell, such as "
                                             r"C:\Program Files\PowerShell\7\pwsh.exe.")
    return str(path)


def build_command(request: CollectRequest, powershell: str, script: str | os.PathLike[str] | None = None) -> list[str]:
    """The command as a list (program, then each argument): it runs without a shell, so nothing in it is
    ever read as code. No profile is loaded, nothing waits for input, and the execution policy is left as it is.
    ``script`` defaults to the collector that ships with cindertrace (``SCRIPT``)."""
    return [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script or SCRIPT),
            *request.script_arguments()]


# ---------------------------------------------------------------------------------------------------------
# Reading the script's output
# ---------------------------------------------------------------------------------------------------------

@dataclasses.dataclass
class ChannelResult:
    """How one channel went: ``status`` is ok, not_found, access_denied, disabled or failed; ``count`` is
    the events read; ``truncated`` means --max-events was reached, so older events in the window were not read."""

    name: str
    status: str = "ok"
    count: int = 0
    truncated: bool = False
    message: str = ""

    @property
    def ok(self) -> bool:
        """True when the channel was read to the end (possibly with no events)."""
        return self.status == "ok"


@dataclasses.dataclass
class CollectResult:
    """Everything one run produced: the computer, each channel's result and the ``WindowsEvent`` rows.
    After ``store_events``, ``added`` and ``duplicates`` say how many rows were new."""

    computer: str = ""
    start_utc: str = ""
    channels: list[ChannelResult] = dataclasses.field(default_factory=list)
    rows: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    unparsed: int = 0
    complete: bool = False
    added: int = 0
    duplicates: int = 0

    @property
    def failed(self) -> list[ChannelResult]:
        """The channels that couldn't be read."""
        return [c for c in self.channels if not c.ok]

    def summary(self) -> str:
        """One line per channel, then the totals."""
        width = max([len(c.name) for c in self.channels] + [7])
        lines = [f"{'CHANNEL'.ljust(width)}  {'STATUS':14}{'EVENTS':>8}  NOTE"]
        for c in self.channels:
            note = "hit --max-events; older events not read" if c.truncated else c.message
            lines.append(f"{c.name.ljust(width)}  {c.status:14}{c.count:>8}  {note}".rstrip())
        lines.append(f"{len(self.rows)} event(s) read from {self.computer or 'this computer'}; "
                     f"{self.added} new, {self.duplicates} already stored.")
        if self.unparsed:
            lines.append(f"{self.unparsed} event(s) couldn't be read into EventData; their XML is in RawEventData.")
        return "\n".join(lines)


class _OutputReader:
    """Checks the record sequence (start, then per channel: channel_start, events, channel_end, then end)
    and turns events into rows. Any record out of place is an error: a cut-short run never looks complete."""

    def __init__(self, source: str):
        self.source = source
        self.result = CollectResult()
        self.started = False
        self.expected: tuple[str, ...] = ()
        self.current: ChannelResult | None = None
        self.error: dict[str, Any] | None = None

    def fail(self, n: int, why: str) -> CollectorOutputError:
        return CollectorOutputError(f"{self.source}, line {n}: {why}", collector="windows", line=n)

    def feed(self, n: int, record: Any) -> None:
        if not isinstance(record, dict) or not isinstance(record.get("kind"), str):
            raise self.fail(n, "not a collector record.")
        kind = record["kind"]
        if self.result.complete:
            raise self.fail(n, "more output after the end line.")
        if kind == "error":
            self.error = record
            return
        if kind == "start":
            if self.started:
                raise self.fail(n, "a second start line.")
            if record.get("protocol") != PROTOCOL:
                raise self.fail(n, f"written by collector protocol {record.get('protocol')!r}; this version of "
                                   f"cindertrace reads protocol {PROTOCOL}.")
            self.started = True
            self.result.computer = str(record.get("computer") or "")
            self.result.start_utc = str(record.get("start_utc") or "")
            channels = record.get("channels")
            self.expected = tuple(str(c) for c in channels) if isinstance(channels, list) else ()
            return
        if not self.started:
            raise self.fail(n, f"{kind!r} before the start line.")
        if kind == "channel_start":
            name = record.get("channel")
            if self.current is not None:
                raise self.fail(n, f"channel {name!r} started before {self.current.name!r} ended.")
            if name not in self.expected or any(c.name == name for c in self.result.channels):
                raise self.fail(n, f"unexpected channel {name!r}.")
            self.current = ChannelResult(name)
            return
        if kind == "event":
            if self.current is None or record.get("channel") != self.current.name:
                raise self.fail(n, "an event outside its channel.")
            xml = record.get("xml")
            if not isinstance(xml, str):
                raise self.fail(n, "an event without its XML.")
            level = record.get("level")
            row = event_to_row(xml, self.current.name, level if isinstance(level, str) else "")
            if row["RawEventData"]:
                self.result.unparsed += 1
            self.result.rows.append(row)
            self.current.count += 1
            return
        if kind == "channel_end":
            current = self.current
            if current is None or record.get("channel") != current.name:
                raise self.fail(n, "a channel ended that hadn't started.")
            status, count = record.get("status"), record.get("count")
            if status not in STATUSES:
                raise self.fail(n, f"unknown channel status {status!r}.")
            if count != current.count:
                raise self.fail(n, f"channel {current.name!r} reports {count!r} events but {current.count} arrived.")
            current.status = status
            current.truncated = bool(record.get("truncated"))
            current.message = str(record.get("message") or "")
            self.result.channels.append(current)
            self.current = None
            return
        if kind == "end":
            if self.current is not None:
                raise self.fail(n, f"the end line arrived inside channel {self.current.name!r}.")
            if [c.name for c in self.result.channels] != list(self.expected):
                raise self.fail(n, "the end line arrived before every channel was read.")
            if record.get("count") != len(self.result.rows):
                raise self.fail(n, f"the end line reports {record.get('count')!r} events but "
                                   f"{len(self.result.rows)} arrived.")
            self.result.complete = True
            return
        raise self.fail(n, f"unknown record kind {kind!r}.")


def _records(lines: Iterable[bytes | str], source: str) -> Iterator[tuple[int, Any]]:
    for n, raw in enumerate(lines, 1):
        if isinstance(raw, bytes):
            if len(raw) > MAX_LINE_BYTES:
                raise CollectorOutputError(f"{source}, line {n}: longer than {MAX_LINE_BYTES} bytes.",
                                           collector="windows", line=n)
            raw = raw.decode("utf-8", errors="replace")
        text = raw.strip().lstrip("\ufeff")
        if not text:
            continue
        try:
            yield n, json.loads(text)
        except ValueError:
            raise CollectorOutputError(f"{source}, line {n}: not JSON.", collector="windows", line=n) from None


def _raise_script_error(error: dict[str, Any]) -> None:
    code, message = error.get("code"), str(error.get("message") or "(no message)")
    if code == "bad_request":
        raise _bad_request(f"The collector refused the request: {message}")
    if code == "unsupported":
        raise CollectorUnavailableError(message, collector="windows")
    raise CollectError(f"The collector failed: {message}", collector="windows")


def read_output(lines: Iterable[bytes | str], source: str = "collector output") -> CollectResult:
    """Read the script's JSON lines into a :class:`CollectResult`. Raises unless the output is complete."""
    reader = _OutputReader(source)
    for n, record in _records(lines, source):
        reader.feed(n, record)
        if reader.error:
            _raise_script_error(reader.error)
    if not reader.result.complete:
        raise CollectorOutputError(f"{source} stops before the end line, so it is incomplete; nothing was stored.",
                                   collector="windows")
    return reader.result


def read_output_file(path: str | os.PathLike[str]) -> CollectResult:
    """Read a file the script wrote (``collect_windows.ps1 ... > events.jsonl``)."""
    p = pathlib.Path(path)
    try:
        with p.open("rb") as fh:
            return read_output(iter(lambda: fh.readline(MAX_LINE_BYTES + 1), b""), source=p.name)
    except OSError as e:
        raise CollectError(f"Can't read {str(p)!r}: {e.strerror or e}", collector="windows", path=str(p)) from None


def run_collector(command: list[str], timeout: float = DEFAULT_TIMEOUT) -> CollectResult:
    """Run the collector and read its output as it arrives. The process is stopped once ``timeout`` seconds
    pass; standard input is closed, so it can never wait for a person."""
    if not command or not all(isinstance(part, str) for part in command):
        raise _bad_request("The command must be a list of strings.")
    if not 1 <= timeout <= 24 * 3600:
        raise _bad_request(f"--timeout must be from 1 to 86400 seconds; got {timeout!r}.")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False, creationflags=flags)
    except OSError as e:
        raise CollectorUnavailableError(f"Couldn't start {command[0]!r}: {e.strerror or e}",
                                        collector="windows") from None

    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        proc.kill()

    stderr = bytearray()

    def drain() -> None:  # read stderr all the time, so a full pipe can't stall the script
        assert proc.stderr is not None
        for chunk in iter(lambda: proc.stderr.read(8192), b""):
            if len(stderr) < MAX_STDERR_BYTES:
                stderr.extend(chunk[: MAX_STDERR_BYTES - len(stderr)])

    timer = threading.Timer(timeout, stop)
    timer.daemon = True
    reader_thread = threading.Thread(target=drain, daemon=True)
    timer.start()
    reader_thread.start()
    reader = _OutputReader("the collector's output")
    problem: CollectError | None = None
    try:
        assert proc.stdout is not None
        lines = iter(lambda: proc.stdout.readline(MAX_LINE_BYTES + 1), b"")
        for n, record in _records(lines, "the collector's output"):
            reader.feed(n, record)
            if reader.error:
                break
    except CollectError as e:
        problem = e
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
        exit_code = proc.wait()
        reader_thread.join(5)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()

    if timed_out.is_set():
        raise CollectTimeoutError(f"The collector didn't finish within {timeout:g} seconds and was stopped; "
                                  "nothing was stored.", collector="windows", timeout=timeout)
    if reader.error:
        _raise_script_error(reader.error)
    if problem is not None:
        raise problem
    if not reader.result.complete:
        text = stderr.decode("utf-8", errors="replace")
        if any(phrase in text.lower() for phrase in _POLICY_TEXT):
            raise CollectorBlockedError("Windows refused to run the collector script (execution policy).",
                                        collector="windows", exit_code=exit_code)
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        raise CollectorOutputError("The collector stopped before finishing (exit code "
                                   f"{exit_code}){': ' + first[:300] if first else ''}; nothing was stored.",
                                   collector="windows", exit_code=exit_code)
    return reader.result


# ---------------------------------------------------------------------------------------------------------
# Event XML to a WindowsEvent row
# ---------------------------------------------------------------------------------------------------------

def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(parent: ET.Element | None, name: str) -> ET.Element | None:
    if parent is None:
        return None
    return next((el for el in parent if _local(el.tag) == name), None)


def _text(parent: ET.Element | None, name: str) -> str:
    el = _child(parent, name)
    return (el.text or "").strip() if el is not None else ""


def _int(text: Any) -> int | None:
    try:
        return int(str(text).strip(), 0) if str(text).strip().lower().startswith("0x") else int(str(text).strip())
    except (TypeError, ValueError):
        return None


def _value(el: ET.Element) -> Any:
    """An element's text, or a bag of its children (a repeated name becomes a list)."""
    if len(el) == 0:
        return el.text or ""
    bag: dict[str, Any] = {}
    for child in el:
        name, value = _local(child.tag), _value(child)
        if name in bag:
            bag[name] = bag[name] if isinstance(bag[name], list) else [bag[name]]
            bag[name].append(value)
        else:
            bag[name] = value
    return bag


def _event_data(root: ET.Element) -> dict[str, Any]:
    data: dict[str, Any] = {}
    event_data = _child(root, "EventData")
    if event_data is not None:
        unnamed: list[str] = []
        for el in event_data:
            name = _local(el.tag)
            if name == "Data" and el.get("Name"):
                data[el.get("Name")] = el.text or ""
            elif name == "Data":
                unnamed.append(el.text or "")
            else:
                data[name] = _value(el)
        if unnamed:
            data["Data"] = unnamed
    user_data = _child(root, "UserData")
    if user_data is not None:
        for top in user_data:  # one provider-defined element holding the fields
            value = _value(top)
            if isinstance(value, dict):
                data.update(value)
            else:
                data[_local(top.tag)] = value
    return data


def event_to_row(xml: str, channel: str = "", level_name: str = "") -> dict[str, Any]:
    """One event's XML (as ``Get-WinEvent`` gives it) as a ``WindowsEvent`` row.

    ``EventData`` holds the named data fields as text. XML that can't be read (or that declares a DOCTYPE
    or entities, which event XML never does) is kept whole in ``RawEventData`` with ``EventData`` empty."""
    raw_row = {"Channel": channel, "EventLevelName": level_name, "EventData": None, "RawEventData": xml,
               "Type": TABLE}
    if _UNSAFE_XML.search(xml):
        return raw_row
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return raw_row
    system = _child(root, "System")
    if _local(root.tag) != "Event" or system is None:
        return raw_row
    provider = _child(system, "Provider")
    created = _child(system, "TimeCreated")
    correlation = _child(system, "Correlation")
    execution = _child(system, "Execution")
    security = _child(system, "Security")
    time_generated = None
    if created is not None and created.get("SystemTime"):
        from ..results import parse_datetime

        try:
            time_generated = parse_datetime(created.get("SystemTime", ""))
        except ValueError:
            time_generated = None
    level = _int(_text(system, "Level"))
    return {
        "TimeGenerated": time_generated,
        "Computer": _text(system, "Computer"),
        "Channel": _text(system, "Channel") or channel,
        "Provider": provider.get("Name", "") if provider is not None else "",
        "EventID": _int(_text(system, "EventID")),
        "Version": _int(_text(system, "Version")),
        "EventLevel": level,
        "EventLevelName": level_name or (LEVEL_NAMES.get(level, "") if level is not None else ""),
        "Task": _int(_text(system, "Task")),
        "Opcode": _text(system, "Opcode"),
        "Keywords": _text(system, "Keywords"),
        "EventRecordId": _text(system, "EventRecordID"),
        "Correlation": correlation.get("ActivityID", "") if correlation is not None else "",
        "SystemProcessId": _int(execution.get("ProcessID")) if execution is not None else None,
        "SystemThreadId": _int(execution.get("ThreadID")) if execution is not None else None,
        "SystemUserId": security.get("UserID", "") if security is not None else "",
        "EventData": _event_data(root),
        "RawEventData": "",
        "Type": TABLE,
    }


# ---------------------------------------------------------------------------------------------------------
# Storing, and the whole run
# ---------------------------------------------------------------------------------------------------------

def store_events(store: Any, result: CollectResult) -> CollectResult:
    """Add the result's rows to ``store``'s ``WindowsEvent`` table (created on first use). An event already
    stored (same computer, channel and record ID) is skipped, so collecting an overlapping window twice is
    safe. Sets ``added`` and ``duplicates`` on the result and returns it."""
    from ..schema.windows import WindowsEvent

    if TABLE not in store.names():
        store.add_table(TABLE, dict(WindowsEvent.schema()))
    seen = {(r.get("Computer"), r.get("Channel"), r.get("EventRecordId"))
            for r in store.rows(TABLE) if r.get("EventRecordId")}
    new = []
    for row in result.rows:
        key = (row.get("Computer"), row.get("Channel"), row.get("EventRecordId"))
        if row.get("EventRecordId") and key in seen:
            result.duplicates += 1
            continue
        seen.add(key)
        new.append(row)
    result.added = store.insert(TABLE, new) if new else 0
    return result


def collect_windows(store: Any, channels: Iterable[str], since: str | _dt.datetime = "1d", *,
                    max_events: int = DEFAULT_MAX_EVENTS, event_ids: Iterable[int] = (),
                    timeout: float = DEFAULT_TIMEOUT, powershell: str | None = None,
                    raise_on_channel_error: bool = False) -> CollectResult:
    """Read Windows event log channels on this computer into ``store`` as ``WindowsEvent`` rows.

    ``since`` is ``"12h"``-style or an ISO 8601 time (or a datetime). Every value is checked before anything
    runs. Channels that couldn't be read are listed in ``result.failed`` (or raise
    :class:`ChannelReadError` with ``raise_on_channel_error=True``, after the others are stored)."""
    start = since if isinstance(since, _dt.datetime) else parse_since(since)
    request = CollectRequest(tuple(channels), start, max_events, tuple(event_ids))
    command = build_command(request, find_powershell(powershell))
    result = store_events(store, run_collector(command, timeout))
    if raise_on_channel_error:
        raise_for_channels(result)
    return result


def raise_for_channels(result: CollectResult) -> None:
    """Raise :class:`ChannelReadError` if any channel in ``result`` couldn't be read."""
    if result.failed:
        names = ", ".join(f"{c.name} ({c.status})" for c in result.failed)
        raise ChannelReadError(f"Couldn't read {names}.", collector="windows",
                               channels={c.name: c.status for c in result.failed})
