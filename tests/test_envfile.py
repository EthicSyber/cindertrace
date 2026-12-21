"""Settings files: parsing, loading, shell output and the `cindertrace env` command."""
import os
import shutil
import subprocess
import sys

import pytest

from cindertrace import cli
from cindertrace.envfile import check_settings, is_secret_name, load_env, parse_env, read_env_file, shell_exports
from cindertrace.errors import EnvFileError, SecretInEnvFileError

SAMPLE = """\ufeff# Defender tenant
export CINDERTRACE_TENANT_ID=11111111-2222-3333-4444-555555555555
CINDERTRACE_CLIENT_ID = "aaaa-bbbb"   # app registration

CINDERTRACE_ADX_CLUSTER=https://mine.westus.kusto.windows.net/#frag
CINDERTRACE_ADX_DATABASE='Cinder # not a comment'
QUOTED="tab\\there \\"q\\" \\\\ $HOME"
LITERAL='it''s'
EMPTY=
CINDERTRACE_CLIENT_SECRET=
DUP=first
DUP=second
"""


def test_parse_the_common_forms():
    values = parse_env(SAMPLE.replace("LITERAL='it''s'\n", "LITERAL='$HOME \\t'\n"))
    assert values == {
        "CINDERTRACE_TENANT_ID": "11111111-2222-3333-4444-555555555555",
        "CINDERTRACE_CLIENT_ID": "aaaa-bbbb",
        "CINDERTRACE_ADX_CLUSTER": "https://mine.westus.kusto.windows.net/#frag",
        "CINDERTRACE_ADX_DATABASE": "Cinder # not a comment",
        "QUOTED": 'tab\there "q" \\ $HOME',
        "LITERAL": "$HOME \\t",
        "EMPTY": "",
        "CINDERTRACE_CLIENT_SECRET": "",  # an empty secret is allowed: it holds nothing
        "DUP": "second",
    }


def test_windows_line_endings_and_no_trailing_newline():
    assert parse_env("A=1\r\nB='2'\r\nC=3") == {"A": "1", "B": "2", "C": "3"}


@pytest.mark.parametrize("text,match", [
    ("JUST A LINE", "line 1: expected NAME=value"),
    ("\n1BAD=x", "line 2: '1BAD' isn't a valid variable name"),
    ("A-B=x", "'A-B' isn't a valid variable name"),
    ("A='open", "quote opened in A is never closed"),
    ('A="x" y', "unexpected text after the closing quote of A"),
    ("LITERAL='it''s'", "unexpected text after the closing quote of LITERAL"),
])
def test_bad_lines_name_the_line_never_the_value(text, match):
    with pytest.raises(EnvFileError, match=match) as info:
        parse_env(text, source="my.env")
    assert str(info.value).startswith("my.env, line")
    assert info.value.details["path"] == "my.env"


@pytest.mark.parametrize("name", ["CINDERTRACE_CLIENT_SECRET", "AZURE_CLIENT_SECRET", "DB_PASSWORD",
                                  "GITHUB_TOKEN", "my_secret"])
def test_secrets_are_refused_without_showing_them(name):
    with pytest.raises(SecretInEnvFileError) as info:
        parse_env(f"A=1\n{name}=hunter2", source=".env.work")
    e = info.value
    assert "hunter2" not in str(e) and "hunter2" not in repr(e.to_dict())
    assert e.details == {"path": ".env.work", "line": 2, "name": name}
    assert isinstance(e, EnvFileError)


def test_secret_names():
    assert is_secret_name("CINDERTRACE_CLIENT_SECRET") and is_secret_name("X_TOKEN")
    assert not is_secret_name("CINDERTRACE_TOKEN_CACHE") and not is_secret_name("CINDERTRACE_TENANT_ID")


def test_read_env_file_errors(tmp_path):
    with pytest.raises(EnvFileError, match="doesn't exist"):
        read_env_file(tmp_path / "missing.env")
    bad = tmp_path / "latin.env"
    bad.write_bytes(b"A=caf\xe9\n")
    with pytest.raises(EnvFileError, match="isn't UTF-8") as info:
        read_env_file(bad)
    assert "Set-Content -Encoding utf8" in info.value.hint


def test_load_env_keeps_what_is_already_set(tmp_path):
    path = tmp_path / ".env"
    path.write_text("A=from-file\nB=from-file\n", encoding="utf-8")
    env = {"A": "from-shell"}
    assert load_env(path, environ=env) == {"B": "from-file"}
    assert env == {"A": "from-shell", "B": "from-file"}
    assert load_env(path, environ=env, override=True) == {"A": "from-file", "B": "from-file"}
    assert env["A"] == "from-file"


def test_load_env_defaults_to_os_environ(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text("CINDERTRACE_TEST_ONLY=yes\n", encoding="utf-8")
    monkeypatch.delenv("CINDERTRACE_TEST_ONLY", raising=False)
    load_env(path)
    assert os.environ["CINDERTRACE_TEST_ONLY"] == "yes"
    monkeypatch.delenv("CINDERTRACE_TEST_ONLY")


TRICKY = {"A": "plain", "B": "it's $HOME `id` $(id) \\ \"q\"", "C": ""}


def test_shell_exports_quote_everything():
    assert shell_exports(TRICKY, "sh").splitlines() == [
        "export A='plain'", "export B='it'\\''s $HOME `id` $(id) \\ \"q\"'", "export C=''"]
    assert shell_exports(TRICKY, "pwsh").splitlines() == [
        "$env:A = 'plain'", "$env:B = 'it''s $HOME `id` $(id) \\ \"q\"'", "$env:C = ''"]
    assert shell_exports({"A": "x y"}, "cmd") == 'set "A=x y"\n'
    with pytest.raises(EnvFileError, match="cmd can't set safely"):
        shell_exports({"A": "50%"}, "cmd")
    with pytest.raises(EnvFileError, match="Unknown shell"):
        shell_exports({"A": "1"}, "fish")
    assert shell_exports({}, "sh") == ""


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
def test_sh_output_round_trips_through_a_real_shell():
    script = shell_exports(TRICKY, "sh") + 'printf "%s|%s|%s" "$A" "$B" "$C"'
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=True).stdout
    assert out == "|".join(TRICKY.values())


@pytest.mark.skipif(not (shutil.which("pwsh") or shutil.which("powershell")), reason="needs PowerShell")
def test_pwsh_output_round_trips_through_real_powershell(tmp_path):
    exe = shutil.which("pwsh") or shutil.which("powershell")
    script = tmp_path / "load.ps1"
    script.write_text(shell_exports(TRICKY, "pwsh") + '[Console]::Out.Write("$env:A|$env:B|$env:C")\n',
                      encoding="utf-8-sig")
    out = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-File", str(script)],
                         capture_output=True, text=True, check=True).stdout
    assert out == "|".join(TRICKY.values())


def test_check_settings_never_includes_values(tmp_path):
    path = tmp_path / ".env.work"
    path.write_text("CINDERTRACE_TENANT_ID=from-file\nCINDERTRACE_CLIENT_ID=same\nEXTRA=1\n", encoding="utf-8")
    env = {"CINDERTRACE_CLIENT_ID": "same", "CINDERTRACE_ADX_DATABASE": "db", "CINDERTRACE_CLIENT_SECRET": "s"}
    rows = {r.name: r.source for r in check_settings(path, environ=env)}
    assert rows["CINDERTRACE_TENANT_ID"] == "file"
    assert rows["CINDERTRACE_CLIENT_ID"] == "environment"
    assert rows["CINDERTRACE_ADX_DATABASE"] == "environment"
    assert rows["CINDERTRACE_CLIENT_SECRET"] == "environment"
    assert rows["CINDERTRACE_ADX_CLUSTER"] == "not set" and rows["EXTRA"] == "file"
    env["CINDERTRACE_TENANT_ID"] = "other"
    rows = {r.name: r.source for r in check_settings(path, environ=env)}
    assert rows["CINDERTRACE_TENANT_ID"] == "environment (file differs)"
    assert all("from-file" not in repr(r) and "same" not in repr(r) for r in check_settings(path, environ=env))


# --- the command line -------------------------------------------------------------------------------

@pytest.fixture
def settings(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text("CINDERTRACE_TENANT_ID=t-123\nCINDERTRACE_ADX_DATABASE='My DB'\n", encoding="utf-8")
    for name in ("CINDERTRACE_TENANT_ID", "CINDERTRACE_ADX_DATABASE", "CINDERTRACE_ENV_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    return path


def test_cli_env_export(settings, capsys):
    assert cli.main(["env", "export", str(settings), "--shell", "sh"]) == 0
    assert capsys.readouterr().out == "export CINDERTRACE_TENANT_ID='t-123'\nexport CINDERTRACE_ADX_DATABASE='My DB'\n"
    assert cli.main(["--env-file", str(settings), "env", "export", "--shell", "pwsh"]) == 0
    assert capsys.readouterr().out.startswith("$env:CINDERTRACE_TENANT_ID = 't-123'")


def test_cli_env_export_uses_the_variable_naming_the_file(settings, capsys, monkeypatch):
    monkeypatch.setenv("CINDERTRACE_ENV_FILE", str(settings))
    assert cli.main(["env", "export", "--shell", "sh"]) == 0
    assert "t-123" in capsys.readouterr().out


def test_cli_env_check_shows_sources_not_values(settings, capsys):
    assert cli.main(["env", "check", str(settings)]) == 0
    out = capsys.readouterr().out
    assert "CINDERTRACE_TENANT_ID" in out and "file" in out and "not set" in out
    assert "t-123" not in out and "My DB" not in out


@pytest.mark.parametrize("where", ["before", "after"])
def test_env_file_option_loads_before_the_command_runs(settings, capsys, monkeypatch, where):
    monkeypatch.setenv("CINDERTRACE_ADX_DATABASE", "already-set")
    seen = {}

    def fake_engine(name, args):
        seen.update(tenant=os.environ.get("CINDERTRACE_TENANT_ID"), db=os.environ.get("CINDERTRACE_ADX_DATABASE"))
        raise SystemExit(0)
    monkeypatch.setattr(cli, "_engine", fake_engine)
    argv = ["run", "bruteforce", "--engine", "adx"]
    argv = ["--env-file", str(settings), *argv] if where == "before" else [*argv, "--env-file", str(settings)]
    with pytest.raises(SystemExit):
        cli.main(argv)
    assert seen == {"tenant": "t-123", "db": "already-set"}  # the shell's value wins over the file


def test_a_bad_env_file_is_reported_by_the_command(settings, capsys, monkeypatch, tmp_path):
    bad = tmp_path / "bad.env"
    bad.write_text("CINDERTRACE_CLIENT_SECRET=hunter2\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["cindertrace", "--env-file", str(bad), "hunts"])
    assert cli.run() == 1
    err = capsys.readouterr().err
    assert "CINDERTRACE_CLIENT_SECRET is a secret" in err and "hunter2" not in err
