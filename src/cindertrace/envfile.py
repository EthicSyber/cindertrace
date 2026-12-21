"""Settings files (``.env``, ``.env.work``): read them the same way on macOS, Linux and Windows.

    from cindertrace import load_env
    load_env(".env.work")              # sets what isn't already set in os.environ

or from a terminal:

    cindertrace --env-file .env.work run bruteforce --engine defender
    eval "$(cindertrace env export .env)"                                  # bash / zsh
    cindertrace env export .env.work --shell pwsh | Out-String | Invoke-Expression   # PowerShell
    cindertrace env check .env.work                                       # what's set, and from where

The format is one ``NAME=value`` per line:

- blank lines and lines starting with ``#`` are skipped, and so is `` # a comment`` after an unquoted value;
- ``export NAME=value`` is accepted, so a file written for ``source`` still reads;
- ``'single quotes'`` keep the text exactly; ``"double quotes"`` understand ``\\n``, ``\\t``, ``\\"`` and ``\\\\``;
- ``$NAME`` is not expanded, and a value can't span lines;
- a later line for the same name wins.

A file never holds a secret: a non-empty value for a name ending in ``SECRET``, ``PASSWORD`` or ``_TOKEN``
raises :class:`~cindertrace.errors.SecretInEnvFileError`. Errors name the file, line and variable,
never the value.
"""
from __future__ import annotations

import os
import pathlib
import re
from dataclasses import dataclass
from typing import Mapping, MutableMapping

from .errors import EnvFileError, SecretInEnvFileError

__all__ = ["EnvSetting", "KNOWN_SETTINGS", "parse_env", "read_env_file", "load_env", "shell_exports",
           "check_settings", "is_secret_name"]

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SECRET_SUFFIXES = ("SECRET", "PASSWORD", "PASSWD", "_TOKEN")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "$": "$"}
SHELLS = ("sh", "bash", "zsh", "pwsh", "powershell", "cmd")

#: The settings cindertrace reads, for ``cindertrace env check``: name -> what it's for.
KNOWN_SETTINGS: dict[str, str] = {
    "CINDERTRACE_TENANT_ID": "directory (tenant) ID",
    "CINDERTRACE_CLIENT_ID": "application (client) ID of your app registration",
    "CINDERTRACE_CLIENT_SECRET": "app-only sign-in secret (environment only, never a file)",
    "CINDERTRACE_ADX_CLUSTER": "Data Explorer cluster URI",
    "CINDERTRACE_ADX_DATABASE": "Data Explorer database",
    "CINDERTRACE_TOKEN_CACHE": "`off` keeps no tokens on disk",
    "CINDERTRACE_COLORS": "colour palette",
    "CINDERTRACE_ENV_FILE": "settings file the command line loads by default",
    "CINDERTRACE_ERROR_LOG": "file that collects errors as JSON lines",
}


def is_secret_name(name: str) -> bool:
    """True for names that hold secrets (ending in SECRET, PASSWORD, PASSWD or _TOKEN)."""
    return name.upper().endswith(_SECRET_SUFFIXES)


def parse_env(text: str, *, source: str = "<text>", allow_secrets: bool = False) -> dict[str, str]:
    """Parse settings-file text into ``{name: value}``. ``source`` names the file in error messages.

    Raises :class:`EnvFileError` for a line that isn't ``NAME=value`` and :class:`SecretInEnvFileError`
    for a secret (unless ``allow_secrets``, which only tests should use)."""
    values: dict[str, str] = {}
    if text.startswith("\ufeff"):
        text = text[1:]
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export ") or line.startswith("export\t"):
            line = line[len("export"):].lstrip()
        name, sep, rest = line.partition("=")
        name = name.strip()
        if not sep:
            raise EnvFileError(f"{source}, line {number}: expected NAME=value", path=source, line=number)
        if not _NAME.fullmatch(name):
            raise EnvFileError(f"{source}, line {number}: {name!r} isn't a valid variable name "
                               "(letters, digits and _, not starting with a digit)", path=source, line=number)
        value = _value(rest.strip(), source, number, name)
        if value and not allow_secrets and is_secret_name(name):
            raise SecretInEnvFileError(f"{source}, line {number}: {name} is a secret and can't be read from a file",
                                       path=source, line=number, name=name)
        values[name] = value
    return values


def _value(text: str, source: str, number: int, name: str) -> str:
    if not text:
        return ""
    quote = text[0]
    if quote in ("'", '"'):
        out: list[str] = []
        i = 1
        while i < len(text):
            ch = text[i]
            if ch == quote:
                tail = text[i + 1:].strip()
                if tail and not tail.startswith("#"):
                    raise EnvFileError(f"{source}, line {number}: unexpected text after the closing quote of {name}",
                                       path=source, line=number, name=name)
                return "".join(out)
            if quote == '"' and ch == "\\" and i + 1 < len(text):
                nxt = text[i + 1]
                out.append(_ESCAPES.get(nxt, "\\" + nxt))
                i += 2
                continue
            out.append(ch)
            i += 1
        raise EnvFileError(f"{source}, line {number}: the quote opened in {name} is never closed "
                           "(values can't span lines)", path=source, line=number, name=name)
    comment = re.search(r"\s#", text)
    return (text[:comment.start()] if comment else text).strip()


def read_env_file(path: str | os.PathLike[str], *, allow_secrets: bool = False) -> dict[str, str]:
    """Read a settings file (UTF-8, with or without a byte-order mark, any line endings)."""
    p = pathlib.Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise EnvFileError(f"Settings file {str(p)!r} doesn't exist", path=str(p),
                           hint="Check the path; it's relative to the folder you run the command from.") from None
    except UnicodeDecodeError:
        raise EnvFileError(f"Settings file {str(p)!r} isn't UTF-8 text", path=str(p),
                           hint="Save it as UTF-8 (in PowerShell: Set-Content -Encoding utf8).") from None
    except OSError as e:
        raise EnvFileError(f"Can't read settings file {str(p)!r}: {e.strerror or e}", path=str(p)) from None
    return parse_env(text, source=str(p), allow_secrets=allow_secrets)


def load_env(path: str | os.PathLike[str] = ".env", *, override: bool = False,
             environ: MutableMapping[str, str] | None = None) -> dict[str, str]:
    """Load a settings file into the environment (``os.environ`` by default) and return what was set.

    A variable already in the environment is kept unless ``override=True``, so a one-off ``export``
    or ``$env:NAME = ...`` in the terminal still wins over the file."""
    env = os.environ if environ is None else environ
    applied: dict[str, str] = {}
    for name, value in read_env_file(path).items():
        if override or name not in env:
            env[name] = value
            applied[name] = value
    return applied


def shell_exports(values: Mapping[str, str], shell: str = "sh") -> str:
    """Lines that set these variables in a shell: ``sh``/``bash``/``zsh``, ``pwsh``/``powershell`` or ``cmd``.

    Every value is quoted for that shell, so nothing in it is run or expanded."""
    shell = shell.lower()
    if shell not in SHELLS:
        raise EnvFileError(f"Unknown shell {shell!r}; use one of {', '.join(SHELLS)}")
    lines = []
    for name, value in values.items():
        if not _NAME.fullmatch(name):
            raise EnvFileError(f"{name!r} isn't a valid variable name")
        if shell in ("pwsh", "powershell"):
            lines.append(f"$env:{name} = '" + value.replace("'", "''") + "'")
        elif shell == "cmd":
            if any(c in value for c in '\r\n"%^&|<>!'):
                raise EnvFileError(f"{name}'s value has characters cmd can't set safely; use PowerShell",
                                   name=name)
            lines.append(f'set "{name}={value}"')
        else:
            lines.append(f"export {name}='" + value.replace("'", "'\\''") + "'")
    return "\n".join(lines) + ("\n" if lines else "")


@dataclass(frozen=True)
class EnvSetting:
    """One row of ``cindertrace env check``: a setting, where its value comes from, and what it's for."""

    name: str
    source: str  # "environment", "file", "environment (file differs)" or "not set"
    description: str = ""


def check_settings(path: str | os.PathLike[str] | None = None,
                   environ: Mapping[str, str] | None = None) -> list[EnvSetting]:
    """Where each known setting (and each name in the file) comes from. Never includes values."""
    env = os.environ if environ is None else environ
    from_file = read_env_file(path) if path is not None else {}
    names = list(KNOWN_SETTINGS) + [n for n in from_file if n not in KNOWN_SETTINGS]
    out = []
    for name in names:
        if name in env and name in from_file:
            source = "environment" if env[name] == from_file[name] else "environment (file differs)"
        elif name in env:
            source = "environment"
        elif name in from_file:
            source = "file"
        else:
            source = "not set"
        out.append(EnvSetting(name, source, KNOWN_SETTINGS.get(name, "")))
    return out
