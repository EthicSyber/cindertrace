"""Running a collector program and reading its JSON lines: shared by every collector.

The program starts from an argument list (never through a shell), with a time limit and standard
input closed (or holding one line the caller gives it). Its output is read line by line as it arrives; standard error is drained all the time (so a full
pipe can't stall the program) and kept, up to a limit, for error messages.
"""
from __future__ import annotations

import dataclasses
import json
import os
import signal
import subprocess
import sys
import threading
from typing import Any, Callable, Iterable, Iterator, Mapping

from ..errors import CollectError, CollectorOutputError, CollectorUnavailableError, CollectTimeoutError

MAX_LINE_BYTES = 16 * 1024 * 1024   # one record is a few KB; anything this long is not a record
MAX_STDERR_BYTES = 64 * 1024
MAX_TIMEOUT = 24 * 3600


@dataclasses.dataclass
class Finished:
    """How the program ended: its exit code and the start of what it wrote to standard error."""

    exit_code: int
    stderr: str

    def first_error_line(self, limit: int = 300) -> str:
        """The first non-blank line of standard error, shortened to ``limit`` characters."""
        return next((line.strip() for line in self.stderr.splitlines() if line.strip()), "")[:limit]


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def records(lines: Iterable[bytes | str], source: str, collector: str,
            strict: bool = False) -> Iterator[tuple[int, Any]]:
    """Each non-blank line as ``(line number, parsed JSON)``. A line that is too long or isn't JSON raises
    :class:`CollectorOutputError`. With ``strict``, an object that repeats a key is refused too."""
    hook = _strict_object if strict else None
    for n, raw in enumerate(lines, 1):
        if isinstance(raw, bytes):
            if len(raw) > MAX_LINE_BYTES:
                raise CollectorOutputError(f"{source}, line {n}: longer than {MAX_LINE_BYTES} bytes.",
                                           collector=collector, line=n)
            raw = raw.decode("utf-8", errors="replace")
        text = raw.strip().lstrip("\ufeff")
        if not text:
            continue
        try:
            yield n, json.loads(text, object_pairs_hook=hook)
        except ValueError:
            raise CollectorOutputError(f"{source}, line {n}: not JSON.", collector=collector, line=n) from None


def run_streaming(command: list[str], timeout: float, consume: Callable[[Iterator[bytes]], None], *,
                  collector: str, env: Mapping[str, str] | None = None,
                  stdin_line: bytes | None = None) -> Finished:
    """Run ``command`` and pass its standard output, line by line, to ``consume``.

    The program (and, on Linux and macOS, every process it started) is stopped once ``timeout`` seconds
    pass, and :class:`CollectTimeoutError` is raised. A :class:`CollectError` raised by ``consume`` stops
    the program and is raised once it has ended. ``env`` replaces the environment when given. ``stdin_line``
    is written to standard input, which is then closed; without it standard input is closed from the start."""
    if not isinstance(command, list) or not command or not all(isinstance(part, str) for part in command):
        raise CollectError("The command must be a list of strings.", code="collect_bad_request", collector=collector)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= MAX_TIMEOUT:
        raise CollectError(f"--timeout must be from 1 to {MAX_TIMEOUT} seconds; got {timeout!r}.",
                           code="collect_bad_request", collector=collector)
    windows = sys.platform == "win32"
    options: dict[str, Any] = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if windows \
        else {"start_new_session": True}
    try:
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL if stdin_line is None else subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, env=dict(env) if env is not None else None, **options)
    except OSError as e:
        raise CollectorUnavailableError(f"Couldn't start {command[0]!r}: {e.strerror or e}",
                                        collector=collector) from None

    def kill() -> None:
        if windows:
            proc.kill()
            return
        try:  # the whole process group: a reading command the script started holds the pipe open too
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            proc.kill()

    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        kill()

    stderr = bytearray()

    def drain() -> None:
        assert proc.stderr is not None
        for chunk in iter(lambda: proc.stderr.read(8192), b""):
            if len(stderr) < MAX_STDERR_BYTES:
                stderr.extend(chunk[: MAX_STDERR_BYTES - len(stderr)])

    timer = threading.Timer(timeout, stop)
    timer.daemon = True
    drain_thread = threading.Thread(target=drain, daemon=True)
    timer.start()
    drain_thread.start()
    if proc.stdin is not None:
        try:
            proc.stdin.write((stdin_line or b"") + b"\n")
            proc.stdin.close()
        except OSError:  # it ended without reading; its output and exit code say why
            pass
    problem: CollectError | None = None
    try:
        assert proc.stdout is not None
        consume(iter(lambda: proc.stdout.readline(MAX_LINE_BYTES + 1), b""))
    except CollectError as e:
        problem = e
    finally:
        if problem is None:  # the output ended: give the program a moment to exit on its own
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                pass
        timer.cancel()
        if proc.poll() is None:
            kill()
        exit_code = proc.wait()
        drain_thread.join(5)
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()

    if timed_out.is_set():
        raise CollectTimeoutError(f"The collector didn't finish within {timeout:g} seconds and was stopped; "
                                  "nothing was stored.", collector=collector, timeout=timeout)
    if problem is not None:
        raise problem
    return Finished(exit_code, stderr.decode("utf-8", errors="replace"))
