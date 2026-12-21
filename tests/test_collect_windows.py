"""`cindertrace collect windows`: the request checks, the output reader, XML to rows, storing, the CLI, and
the PowerShell collector itself (run under PowerShell 7 with a stand-in Get-WinEvent when pwsh is present)."""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest

from cindertrace import F, extend, project, summarize, where
from cindertrace.cli import main
from cindertrace.collect import windows as cw
from cindertrace.engine import LabEngine
from cindertrace.errors import (
    ChannelReadError, CinderException, CollectError, CollectorBlockedError, CollectorOutputError,
    CollectorUnavailableError, CollectTimeoutError,
)
from cindertrace.lab import LabStore, SqliteStore
from cindertrace.schema.windows import WindowsEvent as W
from cindertrace.validate import validate

from . import windows_samples as ws

ROOT = pathlib.Path(__file__).resolve().parent.parent
FAKE_HOST = pathlib.Path(__file__).resolve().parent / "collect_windows" / "fake_host.ps1"
NOW = dt.datetime(2026, 12, 20, 18, 0, tzinfo=dt.timezone.utc)
UTC = dt.timezone.utc


def _iso(t: dt.datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def _lines(*records: dict) -> list[str]:
    return [json.dumps(r) for r in records]


def _run_output(channel_events: dict[str, list[dict]], *, statuses: dict | None = None) -> list[str]:
    """Collector output as the script writes it, for the given events per channel."""
    statuses = statuses or {}
    out = [{"kind": "start", "protocol": 1, "computer": "WS-1037", "start_utc": "2026-12-19T18:00:00Z",
            "channels": list(channel_events)}]
    total = 0
    for name, events in channel_events.items():
        out.append({"kind": "channel_start", "channel": name})
        for e in events:
            out.append({"kind": "event", "channel": name, "level": e["level"].strip("!throw"), "xml": e["xml"]})
        status = statuses.get(name, "ok")
        out.append({"kind": "channel_end", "channel": name, "status": status, "count": len(events),
                    "truncated": False, "message": "" if status == "ok" else "it went wrong"})
        total += len(events)
    out.append({"kind": "end", "count": total})
    return _lines(*out)


def _sample_events(base: dt.datetime = NOW) -> dict[str, list[dict]]:
    t = lambda minutes: _iso(base - dt.timedelta(minutes=minutes))  # noqa: E731
    security = [ws.failed_logon(100 + i, t(50 - i), user="j.doe") for i in range(6)]
    security += [ws.failed_logon(110, t(30), user="józef.ćwik"), ws.logon(111, t(20)), ws.log_cleared(112, t(10))]
    return {"Security": security, "System": [ws.service_installed(900, t(15))],
            "Application": [ws.app_error(40, t(5))]}


# ---------------------------------------------------------------------------------------------------------
# The request
# ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, back", [("30m", dt.timedelta(minutes=30)), ("12h", dt.timedelta(hours=12)),
                                        ("7d", dt.timedelta(days=7)), ("1d12h", dt.timedelta(days=1, hours=12)),
                                        ("90s", dt.timedelta(seconds=90))])
def test_since_lengths(text, back):
    assert cw.parse_since(text, NOW) == NOW - back


def test_since_points_in_time():
    assert cw.parse_since("2026-12-20T08:00:00Z", NOW) == dt.datetime(2026, 12, 20, 8, tzinfo=UTC)
    assert cw.parse_since("2026-12-20T08:00:00", NOW) == dt.datetime(2026, 12, 20, 8, tzinfo=UTC)  # read as UTC
    assert cw.parse_since("2026-12-20T00:00:00-08:00", NOW) == dt.datetime(2026, 12, 20, 8, tzinfo=UTC)


@pytest.mark.parametrize("text", ["yesterday", "", "5w", "-1d", "1h; rm -rf", "2027-01-01T00:00:00Z"])
def test_since_refuses(text):
    with pytest.raises(CollectError) as info:
        cw.parse_since(text, NOW)
    assert info.value.code == "collect_bad_request"


def test_request_cleans_and_converts():
    r = cw.CollectRequest(("Security", " System ", "Security"), dt.datetime(2026, 12, 20, 0, 0, 5, 999),
                          100, (4625, 4624, 4625))
    assert r.channels == ("Security", "System") and r.event_ids == (4625, 4624)
    assert r.start.tzinfo is UTC and r.start_text == "2026-12-20T00:00:05Z"
    assert r.script_arguments() == ["-Channel", "Security,System", "-StartUtc", "2026-12-20T00:00:05Z",
                                    "-MaxEvents", "100", "-EventId", "4625,4624"]


@pytest.mark.parametrize("channel", ["a;b", "Sec'urity", "$(Get-Date)", "-Channel", "a,b", "System`n", "a\nb",
                                     "x" * 300, "Sécurité", "a|b", "a&b", '"q"'])
def test_request_refuses_channel(channel):
    with pytest.raises(CollectError, match="Not a channel name"):
        cw.CollectRequest((channel,), NOW)


@pytest.mark.parametrize("kwargs, match", [
    (dict(channels=()), "at least one channel"),
    (dict(channels=tuple(f"C{i}" for i in range(17))), "At most 16"),
    (dict(max_events=0), "--max-events"), (dict(max_events=200_001), "--max-events"),
    (dict(max_events=True), "--max-events"), (dict(max_events=5.0), "--max-events"),
    (dict(event_ids=(70000,)), "0 to 65535"), (dict(event_ids=(-1,)), "0 to 65535"),
    (dict(event_ids=tuple(range(21))), "At most 20"), (dict(event_ids=("4625",)), "0 to 65535"),
])
def test_request_limits(kwargs, match):
    args = {"channels": ("System",), "start": NOW, **kwargs}
    with pytest.raises(CollectError, match=match):
        cw.CollectRequest(**args)


def test_command_is_a_list_without_policy_bypass():
    r = cw.CollectRequest(("Windows PowerShell", "Microsoft-Windows-Sysmon/Operational"), NOW, 50)
    cmd = cw.build_command(r, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    assert cmd[:6] == [r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoLogo", "-NoProfile",
                       "-NonInteractive", "-File", str(cw.SCRIPT)]
    assert cmd[6:] == ["-Channel", "Windows PowerShell,Microsoft-Windows-Sysmon/Operational",
                       "-StartUtc", "2026-12-20T18:00:00Z", "-MaxEvents", "50"]
    lowered = [c.lower() for c in cmd]
    for flag in ("-executionpolicy", "-command", "-encodedcommand", "-ep", "-c", "bypass"):
        assert flag not in lowered


def test_script_ships_with_the_package():
    assert cw.SCRIPT.is_file() and cw.SCRIPT.parent.name == "collect"


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message on other systems")
def test_powershell_only_on_windows():
    with pytest.raises(CollectorUnavailableError, match="Windows event logs"):
        cw.find_powershell()


def test_powershell_path_must_be_absolute_and_exist(tmp_path):
    with pytest.raises(CollectorUnavailableError, match="absolute"):
        cw.find_powershell("pwsh")
    with pytest.raises(CollectorUnavailableError, match="No PowerShell"):
        cw.find_powershell(tmp_path / "nope.exe")
    exe = tmp_path / "pwsh.exe"
    exe.write_bytes(b"")
    assert cw.find_powershell(exe) == str(exe)


# ---------------------------------------------------------------------------------------------------------
# Event XML to rows
# ---------------------------------------------------------------------------------------------------------

def test_failed_logon_row():
    e = ws.failed_logon(4211, "2026-12-20T17:10:00.1234567Z", user="j.doe", ip="203.0.113.50")
    row = cw.event_to_row(e["xml"], "Security", "Information")
    assert row["TimeGenerated"] == dt.datetime(2026, 12, 20, 17, 10, 0, 123456, tzinfo=UTC)
    assert (row["Computer"], row["Channel"], row["Provider"]) == ("ws-1037.contoso.local", "Security",
                                                                  "Microsoft-Windows-Security-Auditing")
    assert (row["EventID"], row["Version"], row["EventLevel"], row["Task"], row["Opcode"]) == (4625, 0, 0, 12544, "0")
    assert row["EventLevelName"] == "Information" and row["Keywords"] == "0x8010000000000000"
    assert row["EventRecordId"] == "4211" and row["Correlation"] == "{0d1e7c2a-1111-4c3b-9e1f-000000000001}"
    assert (row["SystemProcessId"], row["SystemThreadId"], row["SystemUserId"]) == (812, 4410, "")
    assert row["EventData"]["TargetUserName"] == "j.doe" and row["EventData"]["IpAddress"] == "203.0.113.50"
    assert row["EventData"]["LogonType"] == "3"  # data fields stay text, as in a workspace
    assert row["RawEventData"] == "" and row["Type"] == "WindowsEvent"
    assert set(row) == set(W.schema())


def test_user_data_is_flattened_into_event_data():
    row = cw.event_to_row(ws.log_cleared(5, "2026-12-20T17:00:00Z")["xml"], "Security")
    assert row["EventID"] == 1102 and row["EventLevelName"] == "Information"  # from the level number
    assert row["EventData"] == {"SubjectUserSid": "S-1-5-21-1000-2000-3000-1105", "SubjectUserName": "j.doe",
                                "SubjectDomainName": "CONTOSO", "SubjectLogonId": "0x3e7a1"}


def test_unnamed_data_and_binary():
    row = cw.event_to_row(ws.app_error(7, "2026-12-20T17:00:00Z")["xml"], "Application")
    assert row["EventData"] == {"Data": ["Faulting application upd.exe", "1.0.0.0"], "Binary": "00AF"}
    assert row["EventLevelName"] == "Error"


@pytest.mark.parametrize("xml", [
    "<Event><System>",                                                        # cut short
    "<?xml version='1.0'?><!DOCTYPE e [<!ENTITY a 'aaaa'>]><Event>&a;</Event>",  # entities are never parsed
    "<NotAnEvent/>", "<Event xmlns='x'><EventData/></Event>",                 # no System block
])
def test_unreadable_xml_is_kept_raw(xml):
    row = cw.event_to_row(xml, "System", "Warning")
    assert row["RawEventData"] == xml and row["EventData"] is None and row["Channel"] == "System"


# ---------------------------------------------------------------------------------------------------------
# Reading the output
# ---------------------------------------------------------------------------------------------------------

def test_read_output_happy_path():
    result = cw.read_output(_run_output(_sample_events()))
    assert result.complete and result.computer == "WS-1037"
    assert [(c.name, c.status, c.count) for c in result.channels] == [("Security", "ok", 9), ("System", "ok", 1),
                                                                       ("Application", "ok", 1)]
    assert len(result.rows) == 11 and result.unparsed == 0 and not result.failed


def _mutate(lines: list[str], index: int, **changes) -> list[str]:
    out = list(lines)
    record = json.loads(out[index])
    record.update(changes)
    out[index] = json.dumps(record)
    return out


@pytest.mark.parametrize("change, match", [
    (lambda ls: ls[:-1], "before the end line"),
    (lambda ls: ls[:-2], "before the end line"),
    (lambda ls: ls[1:], "before the start line"),
    (lambda ls: _mutate(ls, 0, protocol=2), "protocol 2"),
    (lambda ls: _mutate(ls, -1, count=99), "reports 99 events"),
    (lambda ls: _mutate(ls, 11, count=3), "reports 3 events"),
    (lambda ls: _mutate(ls, 11, status="exploded"), "unknown channel status"),
    (lambda ls: _mutate(ls, 2, channel="System"), "outside its channel"),
    (lambda ls: _mutate(ls, 2, kind="surprise"), "unknown record kind"),
    (lambda ls: _mutate(ls, 2, xml=None), "without its XML"),
    (lambda ls: ls + ls[-1:], "after the end line"),
    (lambda ls: ls[:2] + ["{not json"] + ls[2:], "not JSON"),
    (lambda ls: ls[:2] + ["[1, 2]"] + ls[2:], "not a collector record"),
    (lambda ls: [ls[0]] + ls[12:], "end line arrived before every channel"),
])
def test_read_output_refuses_anything_out_of_place(change, match):
    with pytest.raises(CollectorOutputError, match=match):
        cw.read_output(change(_run_output(_sample_events())))


def test_script_errors_become_specific_exceptions():
    with pytest.raises(CollectError) as info:
        cw.read_output(_lines({"kind": "error", "code": "bad_request", "message": "Not a channel name"}))
    assert info.value.code == "collect_bad_request"
    with pytest.raises(CollectorUnavailableError):
        cw.read_output(_lines({"kind": "error", "code": "unsupported", "message": "no Get-WinEvent"}))
    with pytest.raises(CollectError, match="collector failed"):
        cw.read_output(_lines({"kind": "start", "protocol": 1, "channels": ["System"]},
                              {"kind": "error", "code": "unexpected", "message": "boom"}))


def test_read_output_file(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_bytes(("\ufeff" + "\r\n".join(_run_output(_sample_events())) + "\r\n").encode("utf-8"))
    assert len(cw.read_output_file(path).rows) == 11
    with pytest.raises(CollectError, match="Can't read"):
        cw.read_output_file(tmp_path / "missing.jsonl")


# ---------------------------------------------------------------------------------------------------------
# Running a collector process (a small Python program stands in for PowerShell here)
# ---------------------------------------------------------------------------------------------------------

def _program(tmp_path: pathlib.Path, body: str) -> list[str]:
    script = tmp_path / "stand_in.py"
    script.write_text(body, encoding="utf-8")
    return [sys.executable, "-I", str(script)]


def test_run_collector_streams_output(tmp_path):
    out = tmp_path / "out.jsonl"
    out.write_text("\n".join(_run_output(_sample_events())), encoding="utf-8")
    cmd = _program(tmp_path, f"import sys\nsys.stdout.write(open({str(out)!r}, encoding='utf-8').read())\n")
    result = cw.run_collector(cmd, timeout=60)
    assert result.complete and len(result.rows) == 11


def test_run_collector_timeout(tmp_path):
    cmd = _program(tmp_path, "import sys, time\nprint('{\"kind\":\"start\",\"protocol\":1,\"channels\":[\"System\"]}')\n"
                             "sys.stdout.flush()\ntime.sleep(60)\n")
    with pytest.raises(CollectTimeoutError, match="within 1 seconds"):
        cw.run_collector(cmd, timeout=1)


def test_run_collector_blocked_by_policy(tmp_path):
    cmd = _program(tmp_path, "import sys\nsys.stderr.write('File C:\\\\x\\\\collect_windows.ps1 cannot be loaded because "
                             "running scripts is disabled on this system. For more information, see "
                             "about_Execution_Policies.')\nsys.exit(1)\n")
    with pytest.raises(CollectorBlockedError) as info:
        cw.run_collector(cmd, timeout=60)
    assert "Get-ExecutionPolicy -List" in info.value.hint


def test_run_collector_cut_short(tmp_path):
    lines = _run_output(_sample_events())[:5]
    cmd = _program(tmp_path, "import sys\nsys.stdout.write(" + repr("\n".join(lines) + "\n") + ")\n"
                             "sys.stderr.write('something broke\\n')\nsys.exit(3)\n")
    with pytest.raises(CollectorOutputError, match=r"exit code 3\): something broke"):
        cw.run_collector(cmd, timeout=60)


def test_run_collector_missing_program(tmp_path):
    with pytest.raises(CollectorUnavailableError, match="Couldn't start"):
        cw.run_collector([str(tmp_path / "no-such-powershell")], timeout=60)


def test_run_collector_refuses_bad_arguments():
    with pytest.raises(CollectError):
        cw.run_collector("powershell -c x", timeout=60)  # type: ignore[arg-type]
    with pytest.raises(CollectError):
        cw.run_collector(["x"], timeout=0)


# ---------------------------------------------------------------------------------------------------------
# Storing, and hunting over what was stored
# ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_store_events_and_skip_duplicates(tmp_path, kind):
    store = LabStore() if kind == "memory" else SqliteStore(tmp_path / "collected.db")
    first = cw.store_events(store, cw.read_output(_run_output(_sample_events())))
    assert (first.added, first.duplicates) == (11, 0)
    again = cw.store_events(store, cw.read_output(_run_output(_sample_events())))
    assert (again.added, again.duplicates) == (0, 11)
    rows = store.rows("WindowsEvent")
    assert len(rows) == 11
    cleared = next(r for r in rows if r["EventID"] == 1102)
    assert cleared["EventData"]["SubjectUserName"] == "j.doe"  # dynamic survives the store
    assert next(r for r in rows if r["EventRecordId"] == "110")["EventData"]["TargetUserName"] == "józef.ćwik"
    if kind == "sqlite":
        store.close()
        reopened = SqliteStore(tmp_path / "collected.db")
        assert reopened.now is None and len(reopened.rows("WindowsEvent")) == 11
        reopened.close()


def _hunt_store() -> LabStore:
    store = LabStore(now=NOW)
    cw.store_events(store, cw.read_output(_run_output(_sample_events())))
    return store


def test_pipe_style_hunt_over_collected_events():
    failed = (W
              | where(W.TimeGenerated > F.ago("1d"), W.EventID == 4625)
              | summarize(failures=F.count(), sources=F.dcount(W.EventData["IpAddress"]),
                          by=[F.tostring(W.EventData["TargetUserName"]).alias("User")])
              | where(F.col("Failures") >= 5))
    assert "tostring(EventData[\"TargetUserName\"])" in failed.render()
    assert validate(failed).ok
    rs = LabEngine(_hunt_store()).execute(failed)
    assert [(r["User"], r["Failures"], r["Sources"]) for r in rs.rows] == [("j.doe", 6, 1)]


def test_service_install_hunt():
    q = (W
         | where(W.EventID == 7045, F.tostring(W.EventData["ImagePath"]).has(r"\Users\Public"))
         | extend(service_name=F.tostring(W.EventData["ServiceName"]))
         | project(W.Computer, F.col("ServiceName")))
    rs = LabEngine(_hunt_store()).execute(q)
    assert [(r["Computer"], r["ServiceName"]) for r in rs.rows] == [("ws-1037.contoso.local", "updsvc")]


def test_validator_knows_the_table():
    report = validate(W | where(W.EventID == 4625) | summarize(n=F.count(), by=W.Computer))
    assert report.ok and set(report.columns) == {"Computer", "N"}
    assert any("time" in i.message.lower() for i in report.issues)  # the missing time filter is pointed out
    bad = validate(W | where(F.col("TargetUserName") == "x"))
    assert not bad.ok


# ---------------------------------------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------------------------------------

def test_cli_from_file_into_sqlite(tmp_path, capsys):
    out = tmp_path / "events.jsonl"
    out.write_text("\n".join(_run_output(_sample_events())), encoding="utf-8")
    db = tmp_path / "collected.db"
    assert main(["collect", "windows", "--from-file", str(out), "--sqlite", str(db)]) == 0
    text = capsys.readouterr().out
    assert "11 event(s) read from WS-1037; 11 new, 0 already stored." in text and "--sqlite" in text
    assert main(["collect", "windows", "--from-file", str(out), "--sqlite", str(db)]) == 0
    assert "0 new, 11 already stored" in capsys.readouterr().out


def test_cli_from_file_into_lab_folder(tmp_path, capsys):
    out = tmp_path / "events.jsonl"
    out.write_text("\n".join(_run_output(_sample_events())), encoding="utf-8")
    folder = tmp_path / "winlab"
    assert main(["collect", "windows", "--from-file", str(out), "--save", str(folder)]) == 0
    assert len(LabStore.load(folder).rows("WindowsEvent")) == 11


def test_cli_reports_failed_channels_after_storing(tmp_path, capsys):
    events = _sample_events()
    events["Security"] = []
    out = tmp_path / "events.jsonl"
    out.write_text("\n".join(_run_output(events, statuses={"Security": "access_denied"})), encoding="utf-8")
    db = tmp_path / "collected.db"
    with pytest.raises(ChannelReadError) as info:
        main(["collect", "windows", "--from-file", str(out), "--sqlite", str(db)])
    assert info.value.details["channels"] == {"Security": "access_denied"}
    assert "Event Log Readers" in info.value.hint
    assert "access_denied" in capsys.readouterr().out
    with SqliteStore(db) as store:
        assert len(store.rows("WindowsEvent")) == 2  # the other channels were kept


def test_cli_dry_run_runs_nothing(capsys):
    assert main(["collect", "windows", "--channel", "Security", "--since", "2h", "--event-id", "4625",
                 "--dry-run"]) == 0
    text = capsys.readouterr().out
    assert "-NonInteractive" in text and "4625" in text and "Nothing was run" in text


def test_cli_refuses_mixed_options(tmp_path):
    with pytest.raises(SystemExit):
        main(["collect", "windows", "--from-file", "x.jsonl", "--channel", "System"])
    with pytest.raises(SystemExit):
        main(["collect", "windows", "--channel", "System", "--sqlite", "a.db", "--save", "dir"])


def test_cli_warns_about_a_fake_lab_clock(tmp_path, capsys):
    db = tmp_path / "lab.db"
    SqliteStore(db, now=NOW).close()
    out = tmp_path / "events.jsonl"
    out.write_text("\n".join(_run_output(_sample_events())), encoding="utf-8")
    assert main(["collect", "windows", "--from-file", str(out), "--sqlite", str(db)]) == 0
    assert "fixed clock" in capsys.readouterr().err


def test_collected_files_are_git_ignored():
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "*.db" in ignore and "*.jsonl" in ignore and "*.db-journal" in ignore


def test_errors_are_cinder_exceptions():
    for cls in (CollectError, CollectorUnavailableError, CollectorBlockedError, CollectTimeoutError,
                CollectorOutputError, ChannelReadError):
        assert issubclass(cls, CinderException) and cls().hint


# ---------------------------------------------------------------------------------------------------------
# The PowerShell script
# ---------------------------------------------------------------------------------------------------------

SCRIPT_TEXT = cw.SCRIPT.read_text(encoding="utf-8")


def test_script_is_strict_and_read_only():
    assert "Set-StrictMode -Version 3.0" in SCRIPT_TEXT and "$ErrorActionPreference = 'Stop'" in SCRIPT_TEXT
    code = "\n".join(line for line in SCRIPT_TEXT.splitlines() if not line.lstrip().startswith("#"))
    code = re.sub(r"<#.*?#>", "", code, flags=re.S)
    for word in ("Invoke-Expression", "iex ", "Start-Process", "Invoke-Command", "Invoke-WebRequest",
                 "Out-File", "Set-Content", "Add-Content", "New-Item", "Remove-Item", "Clear-EventLog",
                 "wevtutil", "Limit-EventLog", "Write-EventLog", "Set-ExecutionPolicy", "-EncodedCommand",
                 "ScriptBlock]::Create", "Add-Type", "DownloadString"):
        assert word.lower() not in code.lower(), word


def test_script_avoids_newer_powershell_syntax():
    """It must run on Windows PowerShell 5.1, which ships with Windows."""
    code = re.sub(r"<#.*?#>", "", SCRIPT_TEXT, flags=re.S)
    code = "\n".join(line.split(" #")[0] for line in code.splitlines() if not line.lstrip().startswith("#"))
    for pattern in (r"\?\?", r"\?\.", r"\s&&\s", r"\s\|\|\s", r"-AsHashtable", r"-Parallel", r"\bclass\s+\w+",
                    r"\s\?\s.*\s:\s", r"-EscapeHandling"):
        assert not re.search(pattern, code), pattern


def _pwsh() -> str | None:
    return os.environ.get("CINDERTRACE_PWSH") or shutil.which("pwsh")


needs_pwsh = pytest.mark.skipif(_pwsh() is None, reason="PowerShell 7 (pwsh) is not installed")


@needs_pwsh
def test_script_parses_and_uses_only_reading_commands(tmp_path):
    probe = ("$t=$null; $e=$null; $ast=[System.Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$t,[ref]$e);"
             "if ($e.Count) { $e | % { $_.Message }; exit 1 };"
             "$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |"
             " % { $_.GetCommandName() } | Sort-Object -Unique")
    probe_file = tmp_path / "probe.ps1"
    probe_file.write_text(probe, encoding="utf-8")
    run = subprocess.run([_pwsh(), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(probe_file), str(cw.SCRIPT)],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    used = set(run.stdout.split())
    allowed = {"Get-WinEvent", "Get-Command", "ConvertTo-Json", "ConvertTo-JsonLine", "Select-Object",
               "ForEach-Object", "New-Object", "Set-StrictMode", "Split-ListArgument", "Get-ValidatedRequest", "Get-FailureStatus",
               "New-EventLine", "Read-Channel", "Invoke-Collector"}
    assert used <= allowed, used - allowed


def _fake_run(tmp_path, monkeypatch, spec: dict, *script_args: str, timeout: float = 120) -> cw.CollectResult:
    fake = tmp_path / "fake_events.json"
    fake.write_text(json.dumps(spec), encoding="utf-8")
    monkeypatch.setenv("CINDERTRACE_FAKE_EVENTS", str(fake))
    monkeypatch.setenv("CINDERTRACE_COLLECTOR", str(cw.SCRIPT))
    cmd = [_pwsh(), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(FAKE_HOST), *script_args]
    return cw.run_collector(cmd, timeout=timeout)


def _now() -> dt.datetime:
    return dt.datetime.now(UTC).replace(microsecond=0)


@needs_pwsh
def test_collector_end_to_end(tmp_path, monkeypatch):
    now = _now()
    events = _sample_events(now)
    spec = ws.channels(**{name: {"enabled": True, "events": list(reversed(evs))} for name, evs in events.items()})
    request = cw.CollectRequest(tuple(events), now - dt.timedelta(hours=2), 1000)
    result = _fake_run(tmp_path, monkeypatch, spec, *request.script_arguments())
    assert result.complete and [(c.name, c.status, c.count) for c in result.channels] == [
        ("Security", "ok", 9), ("System", "ok", 1), ("Application", "ok", 1)]
    users = {r["EventData"].get("TargetUserName") for r in result.rows if r["EventID"] == 4625}
    assert users == {"j.doe", "józef.ćwik"}  # non-ASCII survives the ASCII-only output
    app = next(r for r in result.rows if r["Channel"] == "Application")
    assert app["EventLevelName"] == "Error"  # LevelDisplayName threw; the level number filled in


@needs_pwsh
def test_collector_filters_and_limits(tmp_path, monkeypatch):
    now = _now()
    events = _sample_events(now)
    spec = ws.channels(Security={"enabled": True, "events": list(reversed(events["Security"]))})
    ids = cw.CollectRequest(("Security",), now - dt.timedelta(hours=2), 1000, (4624, 1102))
    result = _fake_run(tmp_path, monkeypatch, spec, *ids.script_arguments())
    assert sorted(r["EventID"] for r in result.rows) == [1102, 4624]
    recent = cw.CollectRequest(("Security",), now - dt.timedelta(minutes=25), 1000)
    assert len(_fake_run(tmp_path, monkeypatch, spec, *recent.script_arguments()).rows) == 2
    capped = cw.CollectRequest(("Security",), now - dt.timedelta(hours=2), 4)
    result = _fake_run(tmp_path, monkeypatch, spec, *capped.script_arguments())
    assert result.channels[0].count == 4 and result.channels[0].truncated
    nothing = cw.CollectRequest(("Security",), now - dt.timedelta(minutes=1), 10)
    result = _fake_run(tmp_path, monkeypatch, spec, *nothing.script_arguments())
    assert result.channels[0].status == "ok" and result.channels[0].count == 0


@needs_pwsh
def test_collector_reports_each_channel_problem(tmp_path, monkeypatch):
    now = _now()
    events = _sample_events(now)
    spec = ws.channels(Security={"enabled": True, "deny": True, "events": []},
                       System={"enabled": True, "events": events["System"]},
                       Setup={"enabled": False, "events": []},
                       Application={"enabled": True, "fail_after": 0, "events": events["Application"]})
    request = cw.CollectRequest(("Security", "Nope/Operational", "Setup", "System", "Application"),
                                now - dt.timedelta(hours=2))
    result = _fake_run(tmp_path, monkeypatch, spec, *request.script_arguments())
    assert {c.name: c.status for c in result.channels} == {
        "Security": "access_denied", "Nope/Operational": "not_found", "Setup": "disabled", "System": "ok",
        "Application": "failed"}
    assert len(result.rows) == 1 and "unauthorized" in result.channels[0].message
    with pytest.raises(ChannelReadError):
        cw.raise_for_channels(result)


@needs_pwsh
@pytest.mark.parametrize("args, match", [
    (["-Channel", "a;b", "-StartUtc", "2026-12-20T00:00:00Z"], "Not a channel name"),
    (["-Channel", "System", "-StartUtc", "2026-13-40T00:00:00Z"], "not a valid time"),
    (["-Channel", "System", "-StartUtc", "2999-01-01T00:00:00Z"], "in the future"),
    (["-Channel", "System", "-StartUtc", "2026-12-20T00:00:00Z", "-MaxEvents", "0"], "MaxEvents"),
    (["-Channel", "System", "-StartUtc", "2026-12-20T00:00:00Z", "-EventId", "4625,x"], "Not an event ID"),
    (["-Channel", ",".join(f"C{i}" for i in range(17)), "-StartUtc", "2026-12-20T00:00:00Z"], "At most 16"),
])
def test_collector_checks_its_own_arguments(tmp_path, monkeypatch, args, match):
    """The script doesn't trust its caller: a person may run it by hand."""
    with pytest.raises(CollectError, match=match) as info:
        _fake_run(tmp_path, monkeypatch, ws.channels(), *args)
    assert info.value.code == "collect_bad_request"


@needs_pwsh
def test_collector_output_is_ascii_json_lines(tmp_path, monkeypatch):
    now = _now()
    spec = ws.channels(Security={"enabled": True, "events": [ws.failed_logon(1, _iso(now), user="józef.ćwik😀")]})
    fake = tmp_path / "fake_events.json"
    fake.write_text(json.dumps(spec), encoding="utf-8")
    env = {**os.environ, "CINDERTRACE_FAKE_EVENTS": str(fake), "CINDERTRACE_COLLECTOR": str(cw.SCRIPT)}
    run = subprocess.run([_pwsh(), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(FAKE_HOST),
                          "-Channel", "Security", "-StartUtc", (now - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")],
                         capture_output=True, timeout=120, env=env)
    assert run.returncode == 0, run.stderr
    run.stdout.decode("ascii")  # nothing outside ASCII
    lines = run.stdout.decode().splitlines()
    assert [json.loads(line)["kind"] for line in lines] == ["start", "channel_start", "event", "channel_end", "end"]
    result = cw.read_output(lines)
    assert result.rows[0]["EventData"]["TargetUserName"] == "józef.ćwik😀"


def test_example_hunts_run_on_collected_events(tmp_path, capsys):
    out = tmp_path / "events.jsonl"
    recent = _sample_events(_now() - dt.timedelta(minutes=1))
    out.write_text("\n".join(_run_output(recent)), encoding="utf-8")
    db = tmp_path / "collected.db"
    assert main(["collect", "windows", "--from-file", str(out), "--sqlite", str(db)]) == 0
    capsys.readouterr()
    examples = ROOT / "examples" / "windows_hunts.py"
    assert main(["lab", f"{examples}:failed_logons", "--sqlite", str(db), "--json", str(tmp_path / "f.json")]) == 0
    rows = json.loads((tmp_path / "f.json").read_text(encoding="utf-8"))
    rows = rows.get("rows", rows) if isinstance(rows, dict) else rows
    assert len(rows) == 1
    for name in ("new_services", "log_cleared"):
        assert main(["lab", f"{examples}:{name}", "--sqlite", str(db)]) == 0
    text = capsys.readouterr().out
    assert "updsvc" in text and "j.doe" in text


# ---------------------------------------------------------------------------------------------------------
# Real event logs: only on Windows with CINDERTRACE_WINDOWS_LIVE=1 (the CI Windows job sets it).
# Prints counts and channel names only, never event contents.
# ---------------------------------------------------------------------------------------------------------

live_windows = pytest.mark.skipif(sys.platform != "win32" or os.environ.get("CINDERTRACE_WINDOWS_LIVE") != "1",
                                  reason="reads real event logs: Windows with CINDERTRACE_WINDOWS_LIVE=1 only")


@live_windows
@pytest.mark.parametrize("which", ["Windows PowerShell 5.1", "PowerShell 7"])
def test_real_event_logs(tmp_path, which):
    exe = None if which == "Windows PowerShell 5.1" else shutil.which("pwsh")
    if which == "PowerShell 7" and exe is None:
        pytest.skip("pwsh is not installed")
    with SqliteStore(tmp_path / "collected.db") as store:
        result = cw.collect_windows(store, ["System", "Application", "Security", "No-Such-Channel/Operational"],
                                    since="7d", max_events=200, powershell=exe, timeout=600)
        statuses = {c.name: (c.status, c.count) for c in result.channels}
        print(which, statuses, "unparsed:", result.unparsed)
        assert statuses["No-Such-Channel/Operational"][0] == "not_found"
        assert statuses["System"][0] == "ok" and statuses["System"][1] > 0
        assert result.unparsed == 0 and result.added == len(result.rows)
        for row in result.rows:
            assert row["TimeGenerated"] is not None and row["EventID"] is not None and row["Computer"]
            assert isinstance(row["EventData"], dict)
        counts = LabEngine(store).execute(W | summarize(n=F.count(), by=W.Channel))
        assert sum(r["N"] for r in counts.rows) == len(result.rows)
        again = cw.collect_windows(store, ["System"], since="7d", max_events=200, powershell=exe, timeout=600)
        assert again.duplicates >= statuses["System"][1] - 5  # a few new System events may arrive in between


@live_windows
def test_real_bad_channel_is_refused_by_the_script_too(tmp_path):
    exe = cw.find_powershell()
    cmd = [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(cw.SCRIPT), "-Channel", "System;whoami",
           "-StartUtc", "2026-01-01T00:00:00Z"]
    with pytest.raises(CollectError, match="Not a channel name"):
        cw.run_collector(cmd, timeout=120)
