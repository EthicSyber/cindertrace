"""`cindertrace collect windows --computer`: the target checks, the command, the command line, the remoting
script (over a real PowerShell remoting session into a second local process) and the test-machine scripts."""
from __future__ import annotations

import datetime as dt
import getpass
import json
import os
import pathlib
import re
import subprocess
import sys

import pytest

from cindertrace.cli import main
from cindertrace.collect import RemoteTarget, collect_windows
from cindertrace.collect import windows as cw
from cindertrace.errors import ChannelReadError, CollectError, RemoteConnectError
from cindertrace.lab import LabStore, SqliteStore

from . import windows_samples as ws
from .test_collect_windows import ROOT, _iso, _now, _pwsh, _run_output, _sample_events, needs_pwsh

FAKE_REMOTE = pathlib.Path(__file__).resolve().parent / "collect_windows" / "fake_remote.ps1"
AS_READER = FAKE_REMOTE.with_name("run_as_reader.ps1")
SCRIPTS = ROOT / "scripts" / "windows"
NOW = dt.datetime(2026, 12, 28, 12, tzinfo=dt.timezone.utc)
PASSWORD = "pä55 \"w'ord$😀"


# ---------------------------------------------------------------------------------------------------------
# The target and the command
# ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["a;b", "-ComputerName", "", "$(x)", "a b", r"\\srv", "a,b", "x\n", "*", "sérver"])
def test_target_refuses_computer(name):
    with pytest.raises(CollectError, match="Not a computer name") as info:
        RemoteTarget(name)
    assert info.value.code == "collect_bad_request"


@pytest.mark.parametrize("user", ["-UseSsl", "a;b", 'a"b', "a\nb", "`x"])
def test_target_refuses_user(user):
    with pytest.raises(CollectError, match="Not an account name"):
        RemoteTarget("LAB-VM", user, "x")


def test_target_needs_user_and_password_together():
    with pytest.raises(CollectError, match="blank"):
        RemoteTarget("LAB-VM", "reader")
    with pytest.raises(CollectError, match="without an account"):
        RemoteTarget("LAB-VM", password="x")
    with pytest.raises(CollectError, match="IP address needs an account"):
        RemoteTarget("192.0.2.10")
    with pytest.raises(CollectError, match="doesn't allow"):
        RemoteTarget("LAB-VM", "reader", "a\0b")
    assert RemoteTarget("192.0.2.10", "reader", "x").environment()["CINDERTRACE_REMOTE_SECRET"] == "x"
    assert RemoteTarget("srv01.contoso.local").environment() is None


def test_password_is_never_in_the_command_or_the_repr():
    target = RemoteTarget("LAB-VM", r"LAB-VM\ct_reader", PASSWORD, use_ssl=True)
    request = cw.CollectRequest(("Security",), NOW, 10, (4625,))
    command = cw.build_remote_command(request, target, "powershell.exe")
    assert command == ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(cw.REMOTE_SCRIPT),
                       "-ComputerName", "LAB-VM", "-UserName", r"LAB-VM\ct_reader", "-UseSsl",
                       "-Channel", "Security", "-StartUtc", "2026-12-28T12:00:00Z", "-MaxEvents", "10",
                       "-EventId", "4625"]
    assert target.environment()["CINDERTRACE_REMOTE_SECRET"] == PASSWORD
    assert "CINDERTRACE_REMOTE_SECRET" not in os.environ  # only the script's process gets it
    assert PASSWORD not in repr(target)


def test_connect_error_carries_the_reason_and_a_hint():
    line = json.dumps({"kind": "error", "code": "connect", "reason": "ServerNotTrusted", "message": "no"})
    with pytest.raises(RemoteConnectError) as info:
        cw.read_output([line])
    assert info.value.code == "remote_connect" and info.value.details["reason"] == "ServerNotTrusted"
    assert "TrustedHosts" in info.value.hint
    with pytest.raises(RemoteConnectError) as info:
        cw.read_output([line.replace("ServerNotTrusted", "SomethingNew")])
    assert "Test-WSMan" in info.value.hint


def test_remote_script_leaves_standard_input_alone():
    """Under Windows PowerShell 5.1 a password sent there didn't reach the script (first real run, 2026-12-28)."""
    code = re.sub(r"<#.*?#>", "", cw.REMOTE_SCRIPT.read_text(encoding="ascii"), flags=re.S)
    assert "$input" not in code.lower() and "Console]::In" not in code
    assert "SetEnvironmentVariable('CINDERTRACE_REMOTE_SECRET', $null)" in code


def test_collect_windows_refuses_connection_options_without_a_computer():
    with pytest.raises(CollectError, match="need computer"):
        collect_windows(LabStore(), ["System"], user="x", password="y")


# ---------------------------------------------------------------------------------------------------------
# The command line, with the run itself replaced
# ---------------------------------------------------------------------------------------------------------

@pytest.fixture
def fake_runs(monkeypatch):
    """Replaces the run: `outcomes` maps a computer to its output lines or an error to raise."""
    outcomes: dict = {}
    calls: list[tuple[str, str]] = []

    def run(command, timeout, *, env=None):
        name = command[command.index("-ComputerName") + 1]
        calls.append((name, env["CINDERTRACE_REMOTE_SECRET"]))
        if isinstance(outcomes[name], Exception):
            raise outcomes[name]
        return cw.read_output(outcomes[name])

    monkeypatch.setattr(cw, "run_collector", run)
    monkeypatch.setattr(cw, "find_powershell", lambda explicit=None: "powershell.exe")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "secret")
    return outcomes, calls


def _args(tmp_path, *computers: str) -> list[str]:
    args = ["collect", "windows", "--channel", "Security", "--user", "reader", "--sqlite", str(tmp_path / "c.db")]
    return args + [a for c in computers for a in ("--computer", c)]


def _events(computer: str) -> list[str]:
    lines = _run_output({"Security": _sample_events()["Security"]})
    return [line.replace("ws-1037", computer) for line in lines]


def test_cli_reads_each_computer_with_one_password(tmp_path, fake_runs, capsys):
    outcomes, calls = fake_runs
    outcomes.update(VM1=_events("vm1"), VM2=_events("vm2"))
    assert main(_args(tmp_path, "VM1", "VM2", "VM1")) == 0
    assert calls == [("VM1", "secret"), ("VM2", "secret")]
    with SqliteStore(tmp_path / "c.db") as store:
        assert {r["Computer"].split(".")[0] for r in store.rows("WindowsEvent")} == {"vm1", "vm2"}
        assert len(store.rows("WindowsEvent")) == 18
    captured = capsys.readouterr()
    assert "secret" not in captured.out + captured.err


def test_cli_one_unreachable_computer_does_not_stop_the_others(tmp_path, fake_runs):
    outcomes, calls = fake_runs
    outcomes.update(OFF=RemoteConnectError("no answer", reason="CannotConnect"), VM2=_events("vm2"))
    with pytest.raises(RemoteConnectError, match="Couldn't read OFF; 1 of 2") as info:
        main(_args(tmp_path, "OFF", "VM2"))
    assert info.value.details["computers"] == ["OFF"]
    with SqliteStore(tmp_path / "c.db") as store:
        assert len(store.rows("WindowsEvent")) == 9


@pytest.mark.parametrize("reason", ["AccessDenied", "LogonFailure"])
def test_cli_never_repeats_a_refused_sign_in(tmp_path, fake_runs, capsys, reason):
    outcomes, calls = fake_runs
    outcomes.update(VM1=RemoteConnectError("denied", reason=reason), VM2=_events("vm2"))
    with pytest.raises(RemoteConnectError):
        main(_args(tmp_path, "VM1", "VM2"))
    assert [c for c, _ in calls] == ["VM1"]
    assert "lock" in capsys.readouterr().err


def test_cli_names_the_computer_of_a_failed_channel(tmp_path, fake_runs):
    outcomes, _ = fake_runs
    outcomes["VM1"] = _run_output({"Security": []}, statuses={"Security": "access_denied"})
    with pytest.raises(ChannelReadError) as info:
        main(_args(tmp_path, "VM1"))
    assert info.value.details["channels"] == {"VM1: Security": "access_denied"}


def test_cli_dry_run_asks_for_nothing(capsys, monkeypatch):
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": pytest.fail("asked for a password"))
    assert main(["collect", "windows", "--computer", "LAB-VM", "--user", "reader", "--channel", "System",
                 "--dry-run"]) == 0
    text = capsys.readouterr().out
    assert "collect_windows_remote.ps1" in text and "no connection was made" in text


@pytest.mark.parametrize("extra", [["--user", "x"], ["--use-ssl"], ["--computer", "VM", "--from-file", "x.jsonl"],
                                   [a for i in range(33) for a in ("--computer", f"VM{i}")]])
def test_cli_refuses_mixed_options(extra):
    with pytest.raises(SystemExit):
        main(["collect", "windows", *(["--channel", "System"] if "--from-file" not in extra else []), *extra])


def test_cli_checks_names_before_asking_for_a_password(monkeypatch):
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": pytest.fail("asked for a password"))
    with pytest.raises(CollectError, match="Not a computer name"):
        main(["collect", "windows", "--computer", "a;b", "--user", "reader", "--channel", "System"])


# ---------------------------------------------------------------------------------------------------------
# The remoting script, over a real remoting session into a second PowerShell process
# ---------------------------------------------------------------------------------------------------------

def _remote_run(tmp_path, monkeypatch, spec: dict, target: RemoteTarget, *channels: str, since_hours=2, **fake: str):
    events = tmp_path / "fake_events.json"
    events.write_text(json.dumps(spec), encoding="utf-8")
    monkeypatch.setenv("CINDERTRACE_FAKE_EVENTS", str(events))
    monkeypatch.setenv("CINDERTRACE_FAKE_LOG", str(tmp_path / "session.json"))
    monkeypatch.setenv("CINDERTRACE_COLLECTOR", str(cw.REMOTE_SCRIPT))
    for key in ("CONNECT", "PASSWORD", "DROP"):
        monkeypatch.delenv(f"CINDERTRACE_FAKE_{key}", raising=False)
    for key, value in fake.items():
        monkeypatch.setenv(f"CINDERTRACE_FAKE_{key.upper()}", value)
    request = cw.CollectRequest(channels, _now() - dt.timedelta(hours=since_hours), 1000)
    command = cw.build_remote_command(request, target, _pwsh())
    command[command.index(str(cw.REMOTE_SCRIPT))] = str(FAKE_REMOTE)
    return cw.run_collector(command, 120, env=target.environment())


def _spec(now: dt.datetime) -> dict:
    return ws.channels(**{name: {"enabled": True, "events": list(reversed(evs))}
                          for name, evs in _sample_events(now).items()})


@needs_pwsh
def test_remote_end_to_end_with_a_password(tmp_path, monkeypatch):
    target = RemoteTarget("LAB-VM", r"LAB-VM\ct_reader", PASSWORD, use_ssl=True)
    result = _remote_run(tmp_path, monkeypatch, _spec(_now()), target, "Security", "System", "Nope/Operational",
                         password=PASSWORD)
    assert [(c.name, c.status, c.count) for c in result.channels] == [
        ("Security", "ok", 9), ("System", "ok", 1), ("Nope/Operational", "not_found", 0)]
    assert "józef.ćwik" in {r["EventData"].get("TargetUserName") for r in result.rows}
    asked = json.loads((tmp_path / "session.json").read_text(encoding="utf-8-sig"))
    assert asked == {"computer": "LAB-VM", "user": r"LAB-VM\ct_reader", "ssl": True, "no_profile": True,
                     "secret_left": False}


@needs_pwsh
def test_remote_as_the_signed_in_account(tmp_path, monkeypatch):
    events = [ws.logon(i, _iso(_now() - dt.timedelta(seconds=i))) for i in range(1, 900)]
    spec = ws.channels(Security={"enabled": True, "events": events})
    result = _remote_run(tmp_path, monkeypatch, spec, RemoteTarget("SRV01"), "Security")
    assert result.complete and len(result.rows) == 899


@needs_pwsh
def test_remote_wrong_password(tmp_path, monkeypatch):
    with pytest.raises(RemoteConnectError) as info:
        _remote_run(tmp_path, monkeypatch, _spec(_now()), RemoteTarget("LAB-VM", "reader", "wrong"), "System",
                    password="right")
    assert info.value.details["reason"] == "AccessDenied" and "Remote Management Users" in info.value.hint


@needs_pwsh
def test_remote_connection_refused(tmp_path, monkeypatch):
    with pytest.raises(RemoteConnectError, match="LAB-VM failed") as info:
        _remote_run(tmp_path, monkeypatch, _spec(_now()), RemoteTarget("LAB-VM"), "System", connect="ServerNotTrusted")
    assert info.value.details["reason"] == "ServerNotTrusted"


@needs_pwsh
def test_remote_connection_lost_part_way(tmp_path, monkeypatch):
    with pytest.raises(CollectError) as info:
        _remote_run(tmp_path, monkeypatch, _spec(_now()), RemoteTarget("LAB-VM"), "System", drop="1")
    assert info.value.code == "remote_connect" and info.value.details["reason"] == "ConnectionLost"


@needs_pwsh
@pytest.mark.parametrize("args, message", [
    (["-ComputerName", "a;b"], "Not a computer name"),
    (["-ComputerName", "VM", "-UserName", "a;b"], "Not an account name"),
    (["-ComputerName", "VM", "-UserName", "reader"], "No password arrived"),
])
def test_remote_script_checks_its_own_arguments(args, message):
    command = [_pwsh(), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(cw.REMOTE_SCRIPT), *args,
               "-Channel", "System", "-StartUtc", "2026-12-20T00:00:00Z"]
    with pytest.raises(CollectError, match=message) as info:
        cw.run_collector(command, 120)
    assert info.value.code == "collect_bad_request"


# ---------------------------------------------------------------------------------------------------------
# All the PowerShell files
# ---------------------------------------------------------------------------------------------------------

ALL_SCRIPTS = [cw.SCRIPT, cw.REMOTE_SCRIPT, *sorted(SCRIPTS.glob("*.ps1"))]


@pytest.mark.parametrize("path", ALL_SCRIPTS, ids=lambda p: p.name)
def test_scripts_work_on_windows_powershell(path):
    raw = path.read_bytes()
    raw.decode("ascii")  # Windows PowerShell 5.1 reads a file without a byte-order mark in the local code page
    code = re.sub(r"<#.*?#>", "", raw.decode(), flags=re.S)
    code = "\n".join(line.split(" #")[0] for line in code.splitlines() if not line.lstrip().startswith("#"))
    assert "Set-StrictMode -Version 3.0" in code and "$ErrorActionPreference = 'Stop'" in code
    for pattern in (r"\?\?", r"\?\.", r"\s&&\s", r"\s\|\|\s", r"-AsHashtable", r"-Parallel", r"\s\?\s.*\s:\s",
                    r"Invoke-Expression", r"\biex\b", r"ExecutionPolicy", r"EncodedCommand", r"DownloadString",
                    r"Invoke-WebRequest", r"SkipCACheck", r"SkipCNCheck", r"-AsPlainText"):
        assert not re.search(pattern, code, flags=re.I), pattern


def test_there_are_scripts_for_every_step():
    assert {p.name for p in SCRIPTS.glob("*.ps1")} == {"setup_target.ps1", "setup_controller.ps1",
                                                      "make_test_activity.ps1", "collect_and_hunt.ps1"}
    for name in ("setup_target.ps1", "setup_controller.ps1", "make_test_activity.ps1"):
        text = (SCRIPTS / name).read_text(encoding="ascii")
        assert "PartOfDomain" in text and "#Requires -RunAsAdministrator" in text, name


@needs_pwsh
def test_every_script_parses(tmp_path):
    probe = tmp_path / "probe.ps1"
    probe.write_text("foreach ($f in $args) { $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                     "$f,[ref]$null,[ref]$e); foreach ($x in $e) { \"${f}: $($x.Message)\" } }", encoding="utf-8")
    run = subprocess.run([_pwsh(), "-NoProfile", "-File", str(probe), *map(str, ALL_SCRIPTS)],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0 and run.stdout.strip() == "", run.stdout + run.stderr


@needs_pwsh
@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in `cindertrace` is a shell script")
def test_collect_and_hunt_runs_the_commands(tmp_path):
    """With a stand-in `cindertrace` that writes down its arguments and fails for the local run."""
    stand_in = tmp_path / "cindertrace"
    stand_in.write_text('#!/bin/sh\nprintf "%s|" "$@" >> calls.txt; echo >> calls.txt; : > collected.db\n'
                        'case "$*" in *--computer*) exit 0;; "collect windows"*) exit 1;; esac\n', encoding="utf-8")
    stand_in.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    run = subprocess.run([_pwsh(), "-NoProfile", "-NonInteractive", "-File", str(SCRIPTS / "collect_and_hunt.ps1"),
                          "-SkipLocal", "-Computer", "LAB-VM", "-User", r"LAB-VM\ct_reader", "-Since", "2h"],
                         capture_output=True, text=True, timeout=120, env=env, cwd=tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    calls = (tmp_path / "calls.txt").read_text(encoding="utf-8").splitlines()
    assert calls[0] == ("collect|windows|--channel|Security|--channel|System|--since|2h|--sqlite|collected.db|"
                        r"--computer|LAB-VM|--user|LAB-VM\ct_reader|")
    assert [c.split("|")[1].rsplit(":", 1)[1] for c in calls[1:]] == ["failed_logons", "new_services", "log_cleared"]


# ---------------------------------------------------------------------------------------------------------
# Real connections: this Windows computer reads itself over remoting. Windows allows that only for
# administrators, so collecting uses a temporary one (CINDERTRACE_REMOTE_USER). The account setup_target.ps1
# made (CINDERTRACE_READER_USER, same password) is checked on its own. Only with CINDERTRACE_REMOTE_LIVE=1 (see .github/workflows/windows-remote.yml).
# ---------------------------------------------------------------------------------------------------------

live_remote = pytest.mark.skipif(sys.platform != "win32" or os.environ.get("CINDERTRACE_REMOTE_LIVE") != "1",
                                 reason="connects for real: Windows with CINDERTRACE_REMOTE_LIVE=1 only")


def _live() -> dict:
    return {"computer": os.environ["COMPUTERNAME"], "user": os.environ["CINDERTRACE_REMOTE_USER"],
            "password": os.environ["CINDERTRACE_REMOTE_PASSWORD"]}


@live_remote
def test_real_remote_collection_finds_the_test_activity(tmp_path):
    from cindertrace.engine import LabEngine
    from examples.windows_hunts import failed_logons, new_services

    with SqliteStore(tmp_path / "collected.db") as store:
        result = collect_windows(store, ["Security", "System"], since="1h", timeout=600, **_live())
        print([(c.name, c.status, c.count, c.message) for c in result.channels])
        assert not result.failed and result.unparsed == 0
        lab = LabEngine(store)
        assert "ct_nobody" in {r["User"] for r in lab.execute(failed_logons()).rows}
        assert "cindertrace-lab-test" in {r["ServiceName"] for r in lab.execute(new_services()).rows}


@live_remote
def test_real_reader_account_can_read_the_logs(tmp_path):
    """The collector, started directly as ct_reader: its groups are enough for Security and System."""
    out, err = tmp_path / "out.jsonl", tmp_path / "err.txt"
    env = {**os.environ, "CT_OUT": str(out), "CT_ERR": str(err), "CT_COLLECTOR": str(cw.SCRIPT),
           "CT_START": (_now() - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    run = subprocess.run([cw.find_powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(AS_READER)],
                         capture_output=True, text=True, timeout=300, env=env)
    print(run.stdout, run.stderr, err.read_text(errors="replace")[:2000] if err.exists() else "")
    result = cw.read_output_file(out)
    print([(c.name, c.status, c.count, c.message) for c in result.channels])
    assert not result.failed and all(c.count for c in result.channels)


@live_remote
def test_real_reader_account_may_connect():
    """Its sign-in is accepted. Windows then refuses to start a session for a non-administrator on the same
    computer, which is the one failure allowed here (a refused account would be AccessDenied)."""
    reader = {**_live(), "user": os.environ["CINDERTRACE_READER_USER"]}
    try:
        result = collect_windows(LabStore(), ["System"], since="1h", max_events=5, **reader)
        print([(c.name, c.status, c.count, c.message) for c in result.channels])
    except RemoteConnectError as e:
        print(e.details["reason"], e.message)
        assert e.details["reason"] == "-2146959355" and "leave out --computer" in e.hint


@live_remote
def test_real_wrong_password_is_named(tmp_path):
    with pytest.raises(RemoteConnectError) as info:
        collect_windows(LabStore(), ["System"], since="1h", **{**_live(), "password": "not-the-password"})
    print(info.value.details["reason"])
    assert info.value.details["reason"] in ("AccessDenied", "LogonFailure")
