"""The lab terminal on the website: runs in the browser, on the bundled cindertrace and fake data only.

The page's worker loads this file once, then calls run_cell() for each thing typed and check() to
see whether the open challenge is solved. Nothing here reaches the network: there is no sign-in and
no engine but the lab.
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
import traceback

import cindertrace
from cindertrace import CinderException, Hearth, Query, Table, hunts, take
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce, plant_phishing_attachment
from cindertrace.schema import defender as _defender

TABLES = sorted(n for n in dir(_defender)
                if isinstance(getattr(_defender, n), type) and issubclass(getattr(_defender, n), Table)
                and getattr(_defender, n) is not Table and not n.endswith("Schema"))

BLUE, CYAN, DIM, BOLD, RESET = "\x1b[38;2;42;134;255m", "\x1b[38;2;63;210;255m", "\x1b[2m", "\x1b[1m", "\x1b[0m"

NS: dict = {}
STATE: dict = {}


def _fresh(seed: int = 7) -> None:
    store = LabStore.fake(rows=500, seed=seed)
    phish = plant_phishing_attachment(store)
    brute = plant_bruteforce(store)
    STATE.update(store=store, lab=LabEngine(store), phish=phish, brute=brute)
    NS.clear()
    NS.update({k: getattr(cindertrace, k) for k in cindertrace.__all__})
    NS.update({t: getattr(_defender, t) for t in TABLES})
    NS.update(__name__="__lab__", hunts=hunts, LabEngine=LabEngine, LabStore=LabStore, store=store,
              lab=STATE["lab"], tables=tables, reset=reset, help=help_, show_kql=True)


def help_(obj=None):
    """help() in the lab terminal; help(thing) is Python's own help."""
    if obj is not None:
        import pydoc
        print(pydoc.render_doc(obj, renderer=pydoc.plaintext))
        return
    print(f"""{BOLD}The cindertrace lab terminal{RESET}

Type Python and press {CYAN}Enter{RESET} (Shift+Enter for a new line). Everything from
{CYAN}cindertrace{RESET} is already imported, every Defender table is a name you can use, and
{CYAN}lab{RESET} is a lab engine over fake telemetry with two attacks planted in it.

  {CYAN}DeviceProcessEvents | take(5){RESET}       a query on its own line runs in the lab
  {CYAN}q = DeviceLogonEvents | where(...){RESET}  keep a query, then type {CYAN}q{RESET} to run it
  {CYAN}q.kql(){RESET}                             the KQL a query builds
  {CYAN}hunts.office_spawning_shell(){RESET}       a built-in hunt (list them: {CYAN}dir(hunts){RESET})
  {CYAN}r = q.run(lab); r.first(){RESET}           work with the result in Python (a Hearth)
  {CYAN}tables(){RESET}                            the tables and how many rows each has
  {CYAN}tables("DeviceLogonEvents"){RESET}         one table's columns
  {CYAN}reset(){RESET}                             start again with fresh data

A query shows its KQL before the results; set {CYAN}show_kql = False{RESET} to hide it.
The challenges on the side are the planted attacks: find them by hunting.""")


def tables(name: str | None = None):
    store = STATE["store"]
    if name:
        table = getattr(_defender, name, None)
        if table is None:
            print(f"No table called {name!r}. Type tables() for the list.")
            return
        for col, kql_type in table.schema().items():
            print(f"  {col:<36}{DIM}{getattr(kql_type, 'value', kql_type)}{RESET}")
        return
    for t in TABLES:
        n = len(store.rows(t)) if t in store else 0
        if n:
            print(f"  {t:<40}{DIM}{n:>6} rows{RESET}")
    print(f"{DIM}Tables with no rows in this lab are left out. tables(\"Name\") lists a table's columns.{RESET}")


def reset(seed: int = 7) -> None:
    """Fresh fake data with the attacks planted again; your variables are cleared."""
    _fresh(seed)
    print(f"{DIM}New lab data (seed {seed}), attacks planted again.{RESET}")


def _display(value) -> None:
    if value is None:
        return
    if isinstance(value, type) and issubclass(value, Table):
        value = value | take(10)
    if isinstance(value, Query):
        if NS.get("show_kql", True):
            print(f"{BLUE}{value.kql()}{RESET}\n")
        result = value.run(STATE["lab"])
        NS["_"] = result
        _show(result)
        return
    if isinstance(value, Hearth):
        _show(value)
        return
    print(repr(value))


def _show(result) -> None:
    """A table, or for results too wide for the terminal the first rows one column per line."""
    if len(result.columns) <= 9:
        result.show()
        return
    result.show(max_rows=2, vertical=True, skip_empty=True)
    print(f"{DIM}{len(result)} row(s), {len(result.columns)} columns: wide, so the first 2 rows are shown "
          f"one column per line. project(...) the columns you need for a table.{RESET}")


def run_cell(source: str, columns: int = 120) -> None:
    os.environ["COLUMNS"] = str(max(60, int(columns)))
    try:
        tree = ast.parse(source, "<lab>", "exec")
    except SyntaxError as e:
        print(f"{e.msg} (line {e.lineno})", file=sys.stderr)
        return
    last = None
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        last = ast.Expression(tree.body.pop().value)
    try:
        if tree.body:
            exec(compile(tree, "<lab>", "exec"), NS)
        if last is not None:
            value = eval(compile(last, "<lab>", "eval"), NS)
            if value is not None and not isinstance(value, Query):
                NS["_"] = value
            _display(value)
    except CinderException as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
    except Exception:  # noqa: BLE001  (a terminal shows every error and carries on)
        etype, evalue, tb = sys.exc_info()
        frames = [f for f in traceback.extract_tb(tb) if f.filename == "<lab>"]
        if frames:
            print(f"line {frames[-1].lineno}: ", end="", file=sys.stderr)
        print("".join(traceback.format_exception_only(etype, evalue)).strip(), file=sys.stderr)


# ---- challenges ----

def _values(value) -> list[str]:
    """Every value a result holds, as text, for the challenge checks."""
    if isinstance(value, Query):
        value = value.run(STATE["lab"])
    if isinstance(value, Hearth):
        out = []
        for row in value:
            for v in row.values():
                out.append(json.dumps(v, default=str) if isinstance(v, (list, dict)) else str(v))
        return out
    if isinstance(value, dict):
        return [str(v) for v in value.values()]
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value]
    return [] if value is None else [str(value)]


def _has(value, *needles: str) -> bool:
    text = "\n".join(_values(value) + [STATE.get("output", "")]).lower()
    return all(n.lower() in text for n in needles)


def _challenges():
    p, b = STATE["phish"], STATE["brute"]
    return [
        ("A cinder", "An Office app started a shell on one computer. Find the device and the shell.",
         "DeviceProcessEvents where InitiatingProcessFileName is winword.exe or excel.exe and FileName "
         "is a shell; or run hunts.office_spawning_shell().",
         lambda v: _has(v, "ws-1296", "powershell.exe")),
        ("The payload", "That PowerShell ran an encoded command. Decode it: what was it told to do?",
         "hunts.encoded_powershell() pulls the payload out. base64.b64decode(...).decode('utf-16-le') "
         "reads it (import base64 first).",
         lambda v: _has(v, "Net.WebClient")),
        ("Where it went", "Find the address the infected machine reached right after the shell started.",
         "DeviceNetworkEvents for that device, where InitiatingProcessFileName is powershell.exe. "
         "Project RemoteIP and RemoteUrl.",
         lambda v: _has(v, p.iocs["c2_ip"])),
        ("Patient zero", "The document came by email. Who sent it?",
         "Take the .docm file's SHA256 from DeviceFileEvents and try hunts.malicious_hash_spread([sha]), "
         "or look in EmailAttachmentInfo.",
         lambda v: _has(v, p.iocs["sender"])),
        ("Who else", "The same email reached more people. List every recipient.",
         "EmailEvents where SenderFromAddress is the sender; project RecipientEmailAddress.",
         lambda v: sum(_has(v, r) for r in _recipients()) >= 3),
        ("The burst", "Someone is guessing a password on a server. Find the source IP and the account.",
         "DeviceLogonEvents where ActionType == 'LogonFailed'; summarize a count by RemoteIP and AccountName.",
         lambda v: _has(v, b.iocs["source_ip"], b.iocs["account"])),
    ]


def _recipients() -> list[str]:
    sender = STATE["phish"].iocs["sender"]
    rows = STATE["store"].rows("EmailEvents") if "EmailEvents" in STATE["store"] else []
    return sorted({r.get("RecipientEmailAddress", "") for r in rows if r.get("SenderFromAddress") == sender})


def challenges_json() -> str:
    return json.dumps([{"title": t, "task": task, "hint": hint} for t, task, hint, _ in _challenges()])


def solved_by(output: str = "") -> str:
    """The challenges (as a JSON list of numbers) that the last result, or what was printed, solves."""
    STATE["output"] = re.sub(r"\x1b\[[0-9;]*m", "", output)
    solved = []
    for i, (*_, test) in enumerate(_challenges()):
        try:
            if test(NS.get("_")):
                solved.append(i)
        except Exception:  # noqa: BLE001  (a check that can't read the value just hasn't passed)
            pass
    return json.dumps(solved)


_fresh()
