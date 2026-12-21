"""The website's lab terminal (site/play/play.py), run here on CPython instead of in the browser."""
import importlib.util
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def play():
    spec = importlib.util.spec_from_file_location("cindertrace_play", ROOT / "site" / "play" / "play.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(play, capsys, source):
    play.run_cell(source, 110)
    out = capsys.readouterr()
    return out.out, out.err, json.loads(play.solved_by(out.out))


def test_a_query_shows_its_kql_then_the_result(play, capsys):
    out, err, _ = run(play, capsys, "P = DeviceProcessEvents\nP | where(P.FileName == 'powershell.exe') | project(P.DeviceName, P.FileName) | take(2)")
    assert not err
    assert 'where FileName == "powershell.exe"' in out
    assert "row(s) · lab" in out


def test_errors_are_shown_and_the_terminal_carries_on(play, capsys):
    _, err, _ = run(play, capsys, "DeviceProcessEvents | where(DeviceProcessEvents.Nope == 1)")
    assert "has no column 'Nope'" in err
    _, err, _ = run(play, capsys, "x = (")
    assert "never closed" in err
    _, err, _ = run(play, capsys, "L = DeviceLogonEvents\nL | summarize(by=col('Missing'))")
    assert "QueryValidationError" in err
    out, err, _ = run(play, capsys, "1 + 1")
    assert out.strip().endswith("2") and not err


def test_every_challenge_can_be_solved(play, capsys):
    play.reset()
    capsys.readouterr()
    steps = [
        ("hunts.office_spawning_shell()", 0),
        ("import base64\nprint(base64.b64decode(hunts.encoded_powershell().run(lab).first()['Payload'])"
         ".decode('utf-16-le'))", 1),
        ("N = DeviceNetworkEvents\nN | where(N.DeviceName == 'ws-1296.contoso.local', "
         "N.InitiatingProcessFileName.ieq('powershell.exe')) | project(N.RemoteIP, N.RemoteUrl)", 2),
        ("E = EmailEvents\nE | where(E.Subject.contains('88213')) | project(E.SenderFromAddress)", 3),
        ("E | where(E.Subject.contains('88213')) | project(E.RecipientEmailAddress)", 4),
        ("L = DeviceLogonEvents\nL | where(L.ActionType == 'LogonFailed') "
         "| summarize(Failures=F.count(), by=[L.RemoteIP, L.AccountName]) | top(3, by=col('Failures'))", 5),
    ]
    for source, challenge in steps:
        out, err, solved = run(play, capsys, source)
        assert not err, err
        assert challenge in solved, (source, out)


def test_browsing_a_table_does_not_solve_a_challenge(play, capsys):
    play.reset()
    capsys.readouterr()
    _, _, solved = run(play, capsys, "DeviceProcessEvents | take(5)")
    assert solved == []
