"""Collect logs and running processes from this Linux or macOS computer into a lab store.

Nothing is installed and nothing on the computer changes. cindertrace runs the POSIX shell script that
ships next to this module (``collect_unix.sh``) with ``/bin/sh``, without a shell command line and with a
time limit. The script runs fixed reading commands (``journalctl``, ``tail``, ``log show``, ``ps``) and
prints their output as numbered, escaped JSON lines. This module checks the request before anything runs,
checks every line of the output, and turns it into rows:

- log entries become ``Syslog`` rows, in the shape of the Syslog table in Azure Monitor and Sentinel;
- running processes become ``DeviceProcessEvents`` rows, in the shape of the Defender table, one row per
  process running when the collector ran::

    from cindertrace.collect import collect_linux
    from cindertrace.lab import SqliteStore

    with SqliteStore("collected.db") as store:
        report = collect_linux(store, since="12h", identifiers=["sshd", "sudo"])
    print(report.summary())

Collected rows are work data: they stay in the local store (``*.db`` and lab folders are git-ignored).
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import hashlib
import json
import os
import pathlib
import posixpath
import re
import sys
from typing import Any, Iterable, Iterator

from ..errors import CollectError, CollectorOutputError, CollectorUnavailableError, SourceReadError
from ._runner import MAX_LINE_BYTES, records, run_streaming
from .windows import parse_since

__all__ = [
    "SCRIPT", "SHELL", "UnixCollectRequest", "SourceResult", "UnixCollectResult", "find_shell", "build_command",
    "run_collector", "read_output", "read_output_file", "journal_to_row", "syslog_line_to_row", "unified_to_row",
    "process_rows", "store_rows", "collect_linux", "collect_macos", "raise_for_sources", "window_start",
]

PROTOCOL = 1
SCRIPT = pathlib.Path(__file__).with_name("collect_unix.sh")
SHELL = "/bin/sh"
SAFE_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
SYSTEMS = ("linux", "macos")
SOURCES = {"linux": ("logs", "journal", "syslog_files", "processes"), "macos": ("logs", "unified_log", "processes")}
LINUX_LOGS = {"auto": "logs", "journal": "journal", "files": "syslog_files"}
MAX_LIST = 16
MAX_ENTRIES_LIMIT = 100_000
DEFAULT_MAX_ENTRIES = 5_000
DEFAULT_TIMEOUT = 300.0
DEFAULT_SINCE = {"linux": "1d", "macos": "1h"}
STATUSES = ("ok", "limited", "not_found", "access_denied", "failed")
PROCESS_SECTIONS = ("processes", "process_names", "process_users", "process_images")
SYSLOG = "Syslog"
PROCESSES = "DeviceProcessEvents"

FACILITIES = ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
              "ntp", "audit", "alert", "clock") + tuple(f"local{i}" for i in range(8))
SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
MACOS_LEVELS = {"Fault": "crit", "Error": "err", "Default": "notice", "Info": "info", "Debug": "debug"}
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}

_UTC = _dt.timezone.utc
_EPOCH = _dt.datetime(1970, 1, 1, tzinfo=_UTC)
_NAMES = {  # the same character sets the script allows
    "unit": re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}\Z"),
    "identifier": re.compile(r"[A-Za-z0-9][A-Za-z0-9@._:/-]{0,127}\Z"),
    "subsystem": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z"),
    "process": re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}\Z"),
}
_PATH = re.compile(r"/[A-Za-z0-9._/@+-]{0,254}\Z")
_RFC3164 = re.compile(r"(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<h>\d\d):(?P<m>\d\d):(?P<s>\d\d) "
                      r"(?P<host>\S+) (?P<rest>.*)\Z", re.S)
_ISO_LINE = re.compile(r"(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)) (?P<host>\S+) "
                       r"(?P<rest>.*)\Z", re.S)
_TAG = re.compile(r"(?P<name>[^\s\[\]:]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)\Z", re.S)
_MAC_TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6})\d*)?([+-])(\d\d):?(\d\d)\Z")
_PS = re.compile(r"\s*(\d+)\s+(\d+)\s+(\d+)\s+[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)"
                 r"\s+(\d{4})(?: (.*))?\Z", re.S)
_PID_TEXT = re.compile(r"\s*(\d+)(?: (.*))?\Z", re.S)
_OFFSET = re.compile(r"([+-])(\d\d)(\d\d)\Z")


def _bad_request(system: str, message: str) -> CollectError:
    return CollectError(message, code="collect_bad_request", collector=system,
                        hint=f"`cindertrace collect {system} --help` lists the options and their limits.")


# ---------------------------------------------------------------------------------------------------------
# The request: checked here first, and again by the script
# ---------------------------------------------------------------------------------------------------------

def _clean(values: Iterable[str], kind: str, system: str) -> tuple[str, ...]:
    if isinstance(values, str):
        values = [values]
    out = tuple(dict.fromkeys(v.strip() for v in values if isinstance(v, str) and v.strip()))
    if len(out) > MAX_LIST:
        raise _bad_request(system, f"At most {MAX_LIST} values for --{kind}; got {len(out)}.")
    for value in out:
        if kind == "file":
            parts = value.split("/")
            if not _PATH.match(value) or "." in parts or ".." in parts or "" in parts[1:]:
                raise _bad_request(system, f"Not a log file path: {value!r}. Give an absolute path such as "
                                           "/var/log/auth.log (letters, digits and . _ / @ + -).")
        elif not _NAMES[kind].match(value):
            raise _bad_request(system, f"Not a {kind} name: {value!r}.")
    return out


@dataclasses.dataclass(frozen=True)
class UnixCollectRequest:
    """What to read on a Linux or macOS computer. Creating one checks every value, with the same limits
    the script applies.

    ``system`` is ``"linux"`` or ``"macos"``. ``sources`` holds ``logs`` (Linux: the journal, or the syslog
    text files when there is no ``journalctl``; macOS: the unified log), ``journal``, ``syslog_files``,
    ``unified_log`` and ``processes``. The filters apply to their own source: ``units``, ``identifiers``
    and ``priority`` to the journal, ``files`` to the syslog files, ``subsystems``, ``processes`` and
    ``include_info``/``include_debug`` to the unified log."""

    system: str
    sources: tuple[str, ...]
    start: _dt.datetime
    max_entries: int = DEFAULT_MAX_ENTRIES
    units: tuple[str, ...] = ()
    identifiers: tuple[str, ...] = ()
    priority: int | None = None
    files: tuple[str, ...] = ()
    subsystems: tuple[str, ...] = ()
    process_names: tuple[str, ...] = ()
    include_info: bool = False
    include_debug: bool = False

    def __post_init__(self) -> None:
        system = self.system
        if system not in SYSTEMS:
            raise CollectError(f"system must be linux or macos; got {system!r}.", code="collect_bad_request",
                               collector=str(system))
        sources = tuple(dict.fromkeys(self.sources))
        if not sources:
            raise _bad_request(system, "Nothing to read: logs and processes are both turned off.")
        for source in sources:
            if source not in SOURCES[system]:
                raise _bad_request(system, f"Not a {system} source: {source!r} (one of {', '.join(SOURCES[system])}).")
        if isinstance(self.max_entries, bool) or not isinstance(self.max_entries, int) \
                or not 1 <= self.max_entries <= MAX_ENTRIES_LIMIT:
            raise _bad_request(system, f"--max-entries must be from 1 to {MAX_ENTRIES_LIMIT}; got {self.max_entries!r}.")
        if self.priority is not None and (isinstance(self.priority, bool) or not isinstance(self.priority, int)
                                          or not 0 <= self.priority <= 7):
            raise _bad_request(system, f"--priority must be from 0 (emerg) to 7 (debug); got {self.priority!r}.")
        if not isinstance(self.start, _dt.datetime):
            raise _bad_request(system, "start must be a datetime.")
        start = (self.start if self.start.tzinfo else self.start.replace(tzinfo=_UTC)).astimezone(_UTC)
        start = start.replace(microsecond=0)
        if start > _dt.datetime.now(_UTC):
            raise _bad_request(system, "The start of the window is in the future.")
        if start.year < 1970:
            raise _bad_request(system, "The start of the window is too far back.")
        fields = {"units": "unit", "identifiers": "identifier", "files": "file", "subsystems": "subsystem",
                  "process_names": "process"}
        for field, kind in fields.items():
            object.__setattr__(self, field, _clean(getattr(self, field), kind, system))
        journal = system == "linux" and ({"logs", "journal"} & set(sources))
        if (self.units or self.identifiers or self.priority is not None) and not journal:
            raise _bad_request(system, "--unit, --identifier and --priority filter the journal, which isn't read here.")
        if self.files and not (system == "linux" and ({"logs", "syslog_files"} & set(sources))):
            raise _bad_request(system, "--log-file names syslog text files, which aren't read here.")
        unified = system == "macos" and ({"logs", "unified_log"} & set(sources))
        if (self.subsystems or self.process_names or self.include_info or self.include_debug) and not unified:
            raise _bad_request(system, "--subsystem, --process, --info and --debug filter the unified log, "
                                       "which isn't read here.")
        object.__setattr__(self, "sources", sources)
        object.__setattr__(self, "start", start)

    @property
    def start_text(self) -> str:
        """The start as the script takes it: ``yyyy-mm-ddTHH:MM:SSZ``."""
        return self.start.strftime("%Y-%m-%dT%H:%M:%SZ")

    def script_arguments(self) -> list[str]:
        """The script's arguments, one list item each."""
        args = ["--os", self.system]
        for source in self.sources:
            args += ["--source", source]
        args += ["--start-utc", self.start_text, "--max-entries", str(self.max_entries)]
        for option, values in (("--unit", self.units), ("--identifier", self.identifiers), ("--file", self.files),
                               ("--subsystem", self.subsystems), ("--process", self.process_names)):
            for value in values:
                args += [option, value]
        if self.priority is not None:
            args += ["--priority", str(self.priority)]
        if self.include_info:
            args.append("--info")
        if self.include_debug:
            args.append("--debug")
        return args


def find_shell(system: str) -> str:
    """``/bin/sh``, after checking that this computer runs ``system``. PATH is never searched."""
    running = "linux" if sys.platform.startswith("linux") else "macos" if sys.platform == "darwin" else sys.platform
    if running != system:
        names = {"linux": "Linux", "macos": "macOS", "win32": "Windows"}
        raise CollectorUnavailableError(
            f"`collect {system}` reads this computer's logs and processes, and this computer runs "
            f"{names.get(running, running)}.", collector=system,
            hint=f"Run it on the {names[system]} computer, or run the script there by hand and load its output "
                 f"here with `cindertrace collect {system} --from-file`.")
    if not os.path.isfile(SHELL):
        raise CollectorUnavailableError(f"There is no {SHELL} on this computer.", collector=system,
                                        hint="The collector needs a POSIX shell at /bin/sh.")
    return SHELL


def build_command(request: UnixCollectRequest, shell: str = SHELL,
                  script: str | os.PathLike[str] | None = None) -> list[str]:
    """The command as a list (the shell, the script, then each argument): it runs without a shell command
    line, so nothing in it is ever read as code. ``script`` defaults to the one that ships with cindertrace."""
    return [str(shell), str(script or SCRIPT), *request.script_arguments()]


# ---------------------------------------------------------------------------------------------------------
# Reading the script's output
# ---------------------------------------------------------------------------------------------------------

@dataclasses.dataclass
class SourceResult:
    """How one source went: ``name`` is ``journal``, ``file:/var/log/auth.log``, ``unified_log`` or
    ``processes``; ``status`` is ok, limited, not_found, access_denied or failed; ``count`` is the rows
    it gave; ``truncated`` means --max-entries was reached, so older entries in the window were left out."""

    name: str
    status: str = "ok"
    count: int = 0
    truncated: bool = False
    message: str = ""

    @property
    def ok(self) -> bool:
        """True unless the source couldn't be read (``limited`` counts as read)."""
        return self.status in ("ok", "limited")


@dataclasses.dataclass
class UnixCollectResult:
    """Everything one run produced: the computer, each source's result, the ``Syslog`` rows and the
    ``DeviceProcessEvents`` rows. After ``store_rows``, ``added`` and ``duplicates`` count rows per table."""

    system: str = ""
    computer: str = ""
    kernel: str = ""
    start_utc: str = ""
    collected_utc: str = ""
    sources: list[SourceResult] = dataclasses.field(default_factory=list)
    syslog_rows: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    process_rows: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    unparsed: int = 0
    complete: bool = False
    added: dict[str, int] = dataclasses.field(default_factory=dict)
    duplicates: dict[str, int] = dataclasses.field(default_factory=dict)
    notes: list[str] = dataclasses.field(default_factory=list)

    @property
    def failed(self) -> list[SourceResult]:
        """The sources that couldn't be read."""
        return [s for s in self.sources if not s.ok]

    def summary(self) -> str:
        """One line per source, then notes and totals."""
        width = max([len(s.name) for s in self.sources] + [6])
        lines = [f"{'SOURCE'.ljust(width)}  {'STATUS':14}{'ROWS':>8}  NOTE"]
        for s in self.sources:
            note = "hit --max-entries; older entries left out" if s.truncated else s.message
            lines.append(f"{s.name.ljust(width)}  {s.status:14}{s.count:>8}  {note}".rstrip())
        lines += self.notes
        if self.unparsed:
            lines.append(f"{self.unparsed} line(s) couldn't be read as log entries or processes and were left out.")
        added, dupes = sum(self.added.values()), sum(self.duplicates.values())
        lines.append(f"{len(self.syslog_rows)} log entr{'y' if len(self.syslog_rows) == 1 else 'ies'} and "
                     f"{len(self.process_rows)} process(es) read from {self.computer or 'this computer'}; "
                     f"{added} new, {dupes} already stored.")
        return "\n".join(lines)


@dataclasses.dataclass
class _Section:
    name: str
    lines: list[str] = dataclasses.field(default_factory=list)
    kept: int | None = None
    seen: int = 0
    status: str = ""
    exit: int = 0
    message: str = ""


class _OutputReader:
    """Checks the record sequence (start; per section: section_start, numbered lines, section_lines,
    section_end; then end). Any record out of place is an error: a cut-short run never looks complete."""

    def __init__(self, source: str, expect: str | None):
        self.source = source
        self.expect = expect
        self.collector = expect or "unix"
        self.start: dict[str, Any] | None = None
        self.expected: tuple[str, ...] = ()
        self.done: list[_Section] = []
        self.current: _Section | None = None
        self.complete = False
        self.error: dict[str, Any] | None = None

    def fail(self, n: int, why: str) -> CollectorOutputError:
        return CollectorOutputError(f"{self.source}, line {n}: {why}", collector=self.collector, line=n)

    def _section(self, n: int, record: dict[str, Any], *, inside: bool = True) -> _Section:
        current = self.current
        if current is None or record.get("section") != current.name:
            raise self.fail(n, f"a {record['kind']!r} record outside its section.")
        return current

    def feed(self, n: int, record: Any) -> None:
        if not isinstance(record, dict) or not isinstance(record.get("kind"), str):
            raise self.fail(n, "not a collector record.")
        kind = record["kind"]
        if self.complete:
            raise self.fail(n, "more output after the end line.")
        if kind == "error":
            self.error = record
            return
        if kind == "start":
            self._start(n, record)
            return
        if self.start is None:
            raise self.fail(n, f"{kind!r} before the start line.")
        if kind == "section_start":
            name = record.get("section")
            if self.current is not None:
                raise self.fail(n, f"section {name!r} started before {self.current.name!r} ended.")
            if len(self.done) >= len(self.expected) or name != self.expected[len(self.done)]:
                raise self.fail(n, f"unexpected section {name!r}.")
            self.current = _Section(name)
        elif kind == "line":
            section = self._section(n, record)
            if section.kept is not None:
                raise self.fail(n, "a line after its section's count.")
            if record.get("n") != len(section.lines) + 1 or isinstance(record.get("n"), bool):
                raise self.fail(n, f"line {record.get('n')!r} of {section.name!r} arrived after "
                                   f"{len(section.lines)}; a line is missing or out of order.")
            if not isinstance(record.get("text"), str):
                raise self.fail(n, "a line without its text.")
            section.lines.append(record["text"])
        elif kind == "section_lines":
            section = self._section(n, record)
            kept, seen = record.get("lines"), record.get("seen")
            if section.kept is not None or kept != len(section.lines) or not isinstance(seen, int) \
                    or isinstance(seen, bool) or seen < len(section.lines):
                raise self.fail(n, f"section {section.name!r} reports {kept!r} lines but {len(section.lines)} arrived.")
            section.kept, section.seen = kept, seen
        elif kind == "section_end":
            section = self._section(n, record)
            if section.kept is None:
                raise self.fail(n, f"section {section.name!r} ended before its line count.")
            status, code = record.get("status"), record.get("exit")
            if status not in STATUSES or not isinstance(code, int) or isinstance(code, bool):
                raise self.fail(n, f"unknown section status {status!r}.")
            section.status, section.exit = status, code
            section.message = str(record.get("message") or "")
            self.done.append(section)
            self.current = None
        elif kind == "end":
            if self.current is not None:
                raise self.fail(n, f"the end line arrived inside section {self.current.name!r}.")
            if len(self.done) != len(self.expected) or record.get("sections") != len(self.done):
                raise self.fail(n, "the end line arrived before every section was read.")
            self.complete = True
        else:
            raise self.fail(n, f"unknown record kind {kind!r}.")

    def _start(self, n: int, record: dict[str, Any]) -> None:
        if self.start is not None:
            raise self.fail(n, "a second start line.")
        if record.get("protocol") != PROTOCOL:
            raise self.fail(n, f"written by collector protocol {record.get('protocol')!r}; this version of "
                               f"cindertrace reads protocol {PROTOCOL}.")
        system = record.get("os")
        if system not in SYSTEMS:
            raise self.fail(n, f"unknown system {system!r}.")
        if self.expect and system != self.expect:
            raise self.fail(n, f"this output was collected on {system}, not {self.expect}; "
                               f"use `cindertrace collect {system}`.")
        sections = record.get("sections")
        if not isinstance(sections, list) or not all(isinstance(s, str) and s for s in sections) \
                or len(set(sections)) != len(sections):
            raise self.fail(n, "the start line doesn't list its sections.")
        for key in ("hostname", "now_utc", "start_utc", "utc_offset"):
            if not isinstance(record.get(key), str):
                raise self.fail(n, f"the start line has no {key}.")
        if not _OFFSET.match(record["utc_offset"]):
            raise self.fail(n, f"the start line's utc_offset {record['utc_offset']!r} isn't like +0100.")
        try:
            _iso_utc(record["now_utc"])
            _iso_utc(record["start_utc"])
        except ValueError:
            raise self.fail(n, "the start line's times aren't yyyy-mm-ddTHH:MM:SSZ.") from None
        self.collector = system
        self.start = record
        self.expected = tuple(sections)


def _iso_utc(text: str) -> _dt.datetime:
    return _dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_UTC)


def _raise_script_error(error: dict[str, Any], system: str) -> None:
    code, message = error.get("code"), str(error.get("message") or "(no message)")
    if code == "bad_request":
        raise _bad_request(system, f"The collector refused the request: {message}")
    if code == "unsupported":
        raise CollectorUnavailableError(message, collector=system,
                                        hint="Run `cindertrace collect <linux|macos>` to match the computer.")
    raise CollectError(f"The collector failed: {message}", collector=system)


def _finish(reader: _OutputReader) -> UnixCollectResult:
    assert reader.start is not None
    start = reader.start
    result = UnixCollectResult(system=start["os"], computer=start["hostname"], kernel=str(start.get("kernel") or ""),
                               start_utc=start["start_utc"], collected_utc=start["now_utc"], complete=True)
    sections = {s.name: s for s in reader.done}
    context = _Context(computer=result.computer, system=result.system, now=_iso_utc(start["now_utc"]),
                       start=_iso_utc(start["start_utc"]), offset=_offset(start["utc_offset"]),
                       max_entries=int(start.get("max_entries") or DEFAULT_MAX_ENTRIES),
                       collector_pid=start.get("pid") if isinstance(start.get("pid"), int) else None,
                       uid=start.get("uid") if isinstance(start.get("uid"), int) else None)
    for section in reader.done:
        if section.name in PROCESS_SECTIONS:
            continue
        source = SourceResult(section.name, section.status, message=section.message)
        rows, unparsed, reached_back = _log_rows(section, context)
        source.count = len(rows)
        # more lines than were kept, unless the kept lines already reach back past the window's start
        source.truncated = section.seen > (section.kept or 0) and not reached_back
        result.syslog_rows += rows
        result.unparsed += unparsed
        result.sources.append(source)
    if "processes" in sections:
        main = sections["processes"]
        source = SourceResult("processes", main.status, message=main.message)
        rows, unparsed, notes = process_rows(
            main.lines, context, names=sections.get("process_names"), users=sections.get("process_users"),
            images=sections.get("process_images"))
        source.count = len(rows)
        source.truncated = main.seen > (main.kept or 0)
        result.process_rows = rows
        result.unparsed += unparsed
        result.notes += notes
        result.sources.append(source)
    if any(s.status == "limited" for s in result.sources):
        result.notes.append("The journal showed only this account's own entries; run with sudo, or from an account "
                            "in the systemd-journal or adm group, to read them all.")
    return result


def read_output(lines: Iterable[bytes | str], source: str = "collector output",
                expect: str | None = None) -> UnixCollectResult:
    """Read the script's JSON lines into a :class:`UnixCollectResult`. Raises unless the output is complete.
    ``expect`` (``"linux"`` or ``"macos"``) refuses output collected on the other system."""
    reader = _OutputReader(source, expect)
    for n, record in records(lines, source, reader.collector, strict=True):
        reader.feed(n, record)
        if reader.error:
            _raise_script_error(reader.error, reader.collector)
    if not reader.complete:
        raise CollectorOutputError(f"{source} stops before the end line, so it is incomplete; nothing was stored.",
                                   collector=reader.collector)
    return _finish(reader)


def read_output_file(path: str | os.PathLike[str], expect: str | None = None) -> UnixCollectResult:
    """Read a file the script wrote (``sh collect_unix.sh ... > host.jsonl``)."""
    p = pathlib.Path(path)
    try:
        with p.open("rb") as fh:
            return read_output(iter(lambda: fh.readline(MAX_LINE_BYTES + 1), b""), source=p.name, expect=expect)
    except OSError as e:
        raise CollectError(f"Can't read {str(p)!r}: {e.strerror or e}", collector=expect or "unix",
                           path=str(p)) from None


def run_collector(command: list[str], timeout: float = DEFAULT_TIMEOUT, *, expect: str | None = None,
                  env: dict[str, str] | None = None) -> UnixCollectResult:
    """Run the collector and read its output as it arrives. Everything it started is stopped once
    ``timeout`` seconds pass. It runs with a fixed PATH and the C locale (``env`` replaces that)."""
    reader = _OutputReader("the collector's output", expect)

    def consume(lines: Iterator[bytes]) -> None:
        for n, record in records(lines, "the collector's output", reader.collector, strict=True):
            reader.feed(n, record)
            if reader.error:
                break

    finished = run_streaming(command, timeout, consume, collector=expect or "unix",
                             env=SAFE_ENV if env is None else env)
    if reader.error:
        _raise_script_error(reader.error, reader.collector)
    if not reader.complete:
        first = finished.first_error_line()
        raise CollectorOutputError("The collector stopped before finishing (exit code "
                                   f"{finished.exit_code}){': ' + first if first else ''}; nothing was stored.",
                                   collector=reader.collector, exit_code=finished.exit_code)
    return _finish(reader)


# ---------------------------------------------------------------------------------------------------------
# Lines to rows
# ---------------------------------------------------------------------------------------------------------

@dataclasses.dataclass
class _Context:
    computer: str
    system: str
    now: _dt.datetime
    start: _dt.datetime
    offset: _dt.timedelta
    max_entries: int = DEFAULT_MAX_ENTRIES
    collector_pid: int | None = None
    uid: int | None = None


def _offset(text: str) -> _dt.timedelta:
    m = _OFFSET.match(text)
    if not m:
        return _dt.timedelta(0)
    delta = _dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return -delta if m.group(1) == "-" else delta


def _int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _syslog_row(context: _Context, **values: Any) -> dict[str, Any]:
    row = {"TimeGenerated": None, "Computer": context.computer, "EventTime": None, "Facility": "", "HostIP": "",
           "HostName": "", "ProcessID": None, "ProcessName": "", "SeverityLevel": "",
           "SourceSystem": "Linux" if context.system == "linux" else "macOS", "SyslogMessage": "",
           "CollectorHostName": context.computer, "Type": SYSLOG}
    row.update(values)
    return row


def _journal_text(value: Any) -> str:
    """A journal field: text, a list of byte values (not valid UTF-8, or binary), or null (too large)."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(b, int) and 0 <= b <= 255 for b in value):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, list) and value:  # a field logged more than once: the last value
        return _journal_text(value[-1])
    return ""


def _microseconds(value: Any) -> _dt.datetime | None:
    us = _int(_journal_text(value))
    return _EPOCH + _dt.timedelta(microseconds=us) if us is not None and us >= 0 else None


def journal_to_row(text: str, context: Any) -> dict[str, Any] | None:
    """One ``journalctl --output=json`` line as a ``Syslog`` row, or ``None`` if it can't be read.

    ``Facility`` and ``SeverityLevel`` use syslog's names (``auth``, ``err``); ``ProcessName`` is the
    syslog identifier, else the command name; ``HostName`` is the host the entry names."""
    try:
        entry = json.loads(text)
    except ValueError:
        return None
    if not isinstance(entry, dict):
        return None
    generated = _microseconds(entry.get("__REALTIME_TIMESTAMP"))
    if generated is None:
        return None
    priority = _int(_journal_text(entry.get("PRIORITY")))
    facility = _int(_journal_text(entry.get("SYSLOG_FACILITY")))
    return _syslog_row(
        context, TimeGenerated=generated,
        EventTime=_microseconds(entry.get("_SOURCE_REALTIME_TIMESTAMP")) or generated,
        Facility=FACILITIES[facility] if facility is not None and 0 <= facility < len(FACILITIES) else "",
        HostName=_journal_text(entry.get("_HOSTNAME")),
        ProcessID=_int(_journal_text(entry.get("_PID")) or _journal_text(entry.get("SYSLOG_PID"))),
        ProcessName=_journal_text(entry.get("SYSLOG_IDENTIFIER")) or _journal_text(entry.get("_COMM")),
        SeverityLevel=SEVERITIES[priority] if priority is not None and 0 <= priority < 8 else "",
        SyslogMessage=_journal_text(entry.get("MESSAGE")))


def syslog_line_to_row(text: str, context: Any) -> dict[str, Any] | None:
    """One line of a syslog text file (``Dec 20 18:00:00 host sshd[812]: ...`` or with an ISO 8601 time)
    as a ``Syslog`` row, or ``None`` if it isn't in either form.

    A time without a year or offset is read in the computer's own offset (from the start line), in the
    year that puts it at most a day after the collection. Text files don't say the facility or severity,
    so those stay empty."""
    match = _ISO_LINE.match(text)
    if match:
        from ..results import parse_datetime

        try:
            when = parse_datetime(match["ts"]).astimezone(_UTC)
        except ValueError:
            return None
    else:
        match = _RFC3164.match(text)
        if not match or match["mon"] not in MONTHS:
            return None
        local_now = context.now + context.offset
        try:
            local = _dt.datetime(local_now.year, MONTHS[match["mon"]], int(match["day"]), int(match["h"]),
                                 int(match["m"]), int(match["s"]), tzinfo=_UTC)
            if local > local_now + _dt.timedelta(days=1):
                local = local.replace(year=local.year - 1)
        except ValueError:
            return None
        when = local - context.offset
    tag = _TAG.match(match["rest"])
    name, pid, message = (tag["name"], _int(tag["pid"]), tag["msg"]) if tag else ("", None, match["rest"])
    return _syslog_row(context, TimeGenerated=when, EventTime=when, HostName=match["host"], ProcessID=pid,
                       ProcessName=name, SyslogMessage=message)


def _mac_time(text: Any) -> _dt.datetime | None:
    m = _MAC_TIME.match(text) if isinstance(text, str) else None
    if not m:
        return None
    y, mo, d, h, mi, s, frac, sign, oh, om = m.groups()
    offset = _dt.timedelta(hours=int(oh), minutes=int(om)) * (-1 if sign == "-" else 1)
    try:
        local = _dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), int((frac or "0").ljust(6, "0")),
                             tzinfo=_dt.timezone(offset))
    except ValueError:
        return None
    return local.astimezone(_UTC)


def unified_to_row(text: str, context: Any) -> dict[str, Any] | None:
    """One ``log show --style ndjson`` line as a ``Syslog`` row, or ``None`` if it can't be read.

    ``Facility`` holds the entry's subsystem (such as ``com.apple.xpc.launchd``); ``SeverityLevel`` maps the
    message type: Fault is ``crit``, Error ``err``, Default ``notice``, Info ``info``, Debug ``debug``."""
    try:
        entry = json.loads(text)
    except ValueError:
        return None
    if not isinstance(entry, dict):
        return None
    when = _mac_time(entry.get("timestamp"))
    if when is None:
        return None
    image = entry.get("processImagePath")
    message = entry.get("eventMessage")
    subsystem = entry.get("subsystem")
    return _syslog_row(
        context, TimeGenerated=when, EventTime=when, Facility=subsystem if isinstance(subsystem, str) else "",
        HostName=context.computer, ProcessID=_int(entry.get("processID")),
        ProcessName=posixpath.basename(image) if isinstance(image, str) else "",
        SeverityLevel=MACOS_LEVELS.get(str(entry.get("messageType") or ""), ""),
        SyslogMessage=message if isinstance(message, str) else "")


def _log_rows(section: _Section, context: _Context) -> tuple[list[dict[str, Any]], int, bool]:
    """The section's rows, how many lines couldn't be read, and whether a line older than the window was
    seen (a text file holds older lines too; the journal and unified log filter themselves)."""
    if section.name == "journal":
        parse = journal_to_row
    elif section.name == "unified_log":
        parse = unified_to_row
    elif section.name.startswith("file:"):
        parse = syslog_line_to_row
    else:
        return [], 0, False
    rows, unparsed, reached_back = [], 0, False
    for text in section.lines:
        if not text.strip():
            continue
        row = parse(text, context)
        if row is None:
            unparsed += 1
        elif row["TimeGenerated"] < context.start:
            reached_back = True
        else:
            rows.append(row)
    return rows, unparsed, reached_back


def _pid_map(section: _Section | None) -> dict[int, str]:
    out: dict[int, str] = {}
    for text in section.lines if section is not None else ():
        m = _PID_TEXT.match(text)
        if m:
            out[int(m.group(1))] = m.group(2) or ""
    return out


def _report_id(*parts: Any) -> int:
    return int.from_bytes(hashlib.sha1("|".join(map(str, parts)).encode("utf-8")).digest()[:7], "big")


def process_rows(lines: Iterable[str], context: Any, *, names: Any = None, users: Any = None,
                 images: Any = None) -> tuple[list[dict[str, Any]], int, list[str]]:
    """``ps`` lines (``PID PPID UID <start, 5 words, UTC> COMMAND LINE``) as ``DeviceProcessEvents`` rows,
    with the parent's details in the ``InitiatingProcess*`` columns. Returns the rows, the number of lines
    that couldn't be read, and notes for the summary.

    Each row is a process that was running when the collector ran: ``Timestamp`` is that moment,
    ``ProcessCreationTime`` when the process started, and ``ActionType`` is ``ProcessRunning``. The
    collector's own processes are left out."""
    names_by_pid, users_by_uid, images_by_pid = _pid_map(names), _pid_map(users), _pid_map(images)
    procs: dict[int, dict[str, Any]] = {}
    unparsed = 0
    for text in lines:
        m = _PS.match(text)
        if not m:
            unparsed += 1
            continue
        pid, ppid, uid, mon, day, h, mi, s, year, args = m.groups()
        try:
            started = _dt.datetime(int(year), MONTHS[mon], int(day), int(h), int(mi), int(s), tzinfo=_UTC)
        except (KeyError, ValueError):
            unparsed += 1
            continue
        procs[int(pid)] = {"pid": int(pid), "ppid": int(ppid), "uid": int(uid), "start": started,
                           "args": (args or "").strip()}

    hidden: set[int] = set()
    if context.collector_pid is not None:
        hidden.add(context.collector_pid)
        changed = True
        while changed:
            changed = False
            for p in procs.values():
                if p["pid"] not in hidden and p["ppid"] in hidden:
                    hidden.add(p["pid"])
                    changed = True

    deleted, no_image = 0, 0
    for p in procs.values():
        image = images_by_pid.get(p["pid"], "")
        name = names_by_pid.get(p["pid"], "")
        if not image and name.startswith("/"):  # macOS gives the executable's path as the name
            image = name
        p["deleted"] = image.endswith(" (deleted)")
        if p["deleted"]:
            image = image[: -len(" (deleted)")]
        p["kernel"] = context.system == "linux" and (p["pid"] == 2 or p["ppid"] == 2)
        if image:
            file_name = posixpath.basename(image)
        elif name:  # Linux: the short command name, which may hold a slash (ksoftirqd/0)
            file_name = name
        else:
            first = p["args"].split(" ", 1)[0] if p["args"] else ""
            file_name = posixpath.basename(first.strip("[]"))
        p["image"], p["file_name"] = image, file_name
        p["account"] = users_by_uid.get(p["uid"], "")
        if not image and not p["kernel"] and p["pid"] not in hidden:
            no_image += 1
        if p["deleted"] and p["pid"] not in hidden:
            deleted += 1

    rows = []
    for p in procs.values():
        if p["pid"] in hidden:
            continue
        parent = procs.get(p["ppid"]) or {}
        grandparent = procs.get(parent.get("ppid", -1)) or {}
        extra: dict[str, Any] = {"Uid": p["uid"], "SnapshotTime": context.now.strftime("%Y-%m-%dT%H:%M:%SZ")}
        if p["kernel"]:
            extra["KernelThread"] = True
        if p["deleted"]:
            extra["ImageDeleted"] = True
        rows.append({
            "Timestamp": context.now, "DeviceId": "", "DeviceName": context.computer, "ActionType": "ProcessRunning",
            "FileName": p["file_name"], "FolderPath": p["image"], "ProcessId": p["pid"],
            "ProcessCommandLine": p["args"], "ProcessCreationTime": p["start"], "AccountName": p["account"],
            "InitiatingProcessAccountName": parent.get("account", ""),
            "InitiatingProcessFileName": parent.get("file_name", ""),
            "InitiatingProcessFolderPath": parent.get("image", ""),
            "InitiatingProcessId": p["ppid"],
            "InitiatingProcessCommandLine": parent.get("args", ""),
            "InitiatingProcessCreationTime": parent.get("start"),
            "InitiatingProcessParentId": parent.get("ppid"),
            "InitiatingProcessParentFileName": grandparent.get("file_name", ""),
            "InitiatingProcessParentCreationTime": grandparent.get("start"),
            "ReportId": _report_id(context.computer, p["pid"], p["start"].isoformat()),
            "AdditionalFields": extra,
        })
    notes = []
    if hidden:
        notes.append(f"{len(hidden)} of the collector's own processes were left out.")
    if no_image:
        why = ("; this account can't see them (sudo reads every process's image)"
               if context.system == "linux" and getattr(context, "uid", None) not in (0, None) else "")
        notes.append(f"{no_image} process(es) have no image path in FolderPath{why}.")
    if deleted:
        notes.append(f"{deleted} process(es) run from a file that has since been deleted "
                     "(AdditionalFields.ImageDeleted).")
    return rows, unparsed, notes


# ---------------------------------------------------------------------------------------------------------
# Storing, and the whole run
# ---------------------------------------------------------------------------------------------------------

def _syslog_key(row: dict[str, Any]) -> tuple:
    return (row.get("Computer"), str(row.get("TimeGenerated")), row.get("ProcessName"), row.get("ProcessID"),
            row.get("SyslogMessage"))


def _process_key(row: dict[str, Any]) -> tuple:
    return (row.get("DeviceName"), row.get("ProcessId"), str(row.get("ProcessCreationTime")))


def _add(store: Any, table: str, schema: dict[str, Any], rows: list[dict[str, Any]], key: Any) -> tuple[int, int]:
    if not rows:
        return 0, 0
    if table not in store.names():
        store.add_table(table, schema)
    seen = {key(r) for r in store.rows(table)}
    new, dupes = [], 0
    for row in rows:
        k = key(row)
        if k in seen:
            dupes += 1
            continue
        seen.add(k)
        new.append(row)
    return (store.insert(table, new) if new else 0), dupes


def store_rows(store: Any, result: UnixCollectResult) -> UnixCollectResult:
    """Add the result's rows to ``store``: log entries to ``Syslog`` and processes to ``DeviceProcessEvents``
    (each created on first use). Rows already stored are skipped: the same log entry (computer, time,
    process and message), or the same process (computer, process ID and start time) seen by an earlier
    run, which keeps the first time it was seen. Sets ``added`` and ``duplicates`` and returns the result."""
    from ..schema.defender import DeviceProcessEvents
    from ..schema.syslog import Syslog

    added, dupes = _add(store, SYSLOG, dict(Syslog.schema()), result.syslog_rows, _syslog_key)
    result.added[SYSLOG], result.duplicates[SYSLOG] = added, dupes
    added, dupes = _add(store, PROCESSES, dict(DeviceProcessEvents.schema()), result.process_rows, _process_key)
    result.added[PROCESSES], result.duplicates[PROCESSES] = added, dupes
    return result


def raise_for_sources(result: UnixCollectResult) -> None:
    """Raise :class:`SourceReadError` if any source in ``result`` couldn't be read."""
    if result.failed:
        names = ", ".join(f"{s.name} ({s.status})" for s in result.failed)
        raise SourceReadError(f"Couldn't read {names}.", collector=result.system or "unix",
                              sources={s.name: s.status for s in result.failed})


def _collect(store: Any, request: UnixCollectRequest, timeout: float, raise_on_source_error: bool) -> UnixCollectResult:
    command = build_command(request, find_shell(request.system))
    result = store_rows(store, run_collector(command, timeout, expect=request.system))
    if raise_on_source_error:
        raise_for_sources(result)
    return result


def window_start(since: str | _dt.datetime, system: str) -> _dt.datetime:
    """The start of the log window: ``since`` as ``"12h"``-style or an ISO 8601 time, in UTC."""
    if isinstance(since, _dt.datetime):
        return since
    try:
        return parse_since(since)
    except CollectError as e:
        raise _bad_request(system, e.message) from None


def collect_linux(store: Any, since: str | _dt.datetime = "1d", *, logs: str = "auto", processes: bool = True,
                  units: Iterable[str] = (), identifiers: Iterable[str] = (), priority: int | None = None,
                  files: Iterable[str] = (), max_entries: int = DEFAULT_MAX_ENTRIES, timeout: float = DEFAULT_TIMEOUT,
                  raise_on_source_error: bool = False) -> UnixCollectResult:
    """Read this Linux computer's logs and running processes into ``store``.

    ``logs`` is ``"auto"`` (the journal, or the syslog text files when there is no ``journalctl``),
    ``"journal"``, ``"files"`` or ``"none"``. ``units``, ``identifiers`` and ``priority`` narrow the journal;
    ``files`` names the text files (default: whichever of /var/log/syslog, messages, auth.log and secure
    exist). ``since`` is ``"12h"``-style or an ISO 8601 time. Every value is checked before anything runs.
    Sources that couldn't be read are in ``result.failed`` (or raise :class:`SourceReadError` with
    ``raise_on_source_error=True``, after the others are stored)."""
    if logs not in (*LINUX_LOGS, "none"):
        raise _bad_request("linux", f"logs must be auto, journal, files or none; got {logs!r}.")
    sources = ((LINUX_LOGS[logs],) if logs != "none" else ()) + (("processes",) if processes else ())
    request = UnixCollectRequest("linux", sources, window_start(since, "linux"), max_entries, tuple(units),
                                 tuple(identifiers), priority, tuple(files))
    return _collect(store, request, timeout, raise_on_source_error)


def collect_macos(store: Any, since: str | _dt.datetime = "1h", *, logs: bool = True, processes: bool = True,
                  subsystems: Iterable[str] = (), process_names: Iterable[str] = (), include_info: bool = False,
                  include_debug: bool = False, max_entries: int = DEFAULT_MAX_ENTRIES,
                  timeout: float = DEFAULT_TIMEOUT, raise_on_source_error: bool = False) -> UnixCollectResult:
    """Read this Mac's unified log and running processes into ``store``.

    ``subsystems`` and ``process_names`` narrow the log (entries must match one of each list given);
    Info and Debug entries are left out unless ``include_info`` or ``include_debug``. The unified log is
    large, so the default window is one hour. Otherwise as :func:`collect_linux`."""
    sources = (("logs",) if logs else ()) + (("processes",) if processes else ())
    request = UnixCollectRequest("macos", sources, window_start(since, "macos"), max_entries,
                                 subsystems=tuple(subsystems), process_names=tuple(process_names),
                                 include_info=include_info, include_debug=include_debug)
    return _collect(store, request, timeout, raise_on_source_error)
