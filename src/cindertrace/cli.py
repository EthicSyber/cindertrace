"""Command line: ``cindertrace <command>`` (or ``python -m cindertrace``).

    cindertrace hunts                                  list the hunt library
    cindertrace show bruteforce -p threshold=5         print a hunt's KQL
    cindertrace check myhunts.py:suspicious_logons     validate a query from your own file
    cindertrace lab office_spawning_shell --scenario phishing
    cindertrace run bruteforce --engine defender --timespan 7d --csv out.csv
    cindertrace schema pull DeviceEvents DeviceLogonEvents -o tenant.json
    cindertrace schema gen tenant.json -o tenant_tables.py
    cindertrace --env-file .env.work run bruteforce --engine defender
    cindertrace env check .env.work
    cindertrace collect windows --channel Security --channel System --since 1d --sqlite collected.db
    cindertrace collect windows --computer LAB-VM --user LAB-VM\\ct_reader --channel Security
    cindertrace collect linux --since 12h --identifier sshd --identifier sudo
    cindertrace collect macos --since 1h --subsystem com.apple.xpc.launchd
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import inspect
import json
import pathlib
import sys
from typing import Any

from . import __version__
from .console.terminal import Terminal
from .envfile import SHELLS


def _parse_params(pairs: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise SystemExit(f"--param needs name=value, got {pair!r}")
        k, v = pair.split("=", 1)
        try:
            out[k] = json.loads(v)
        except json.JSONDecodeError:
            out[k] = v
    return out


def resolve(target: str, params: dict[str, Any]) -> Any:
    """A hunt name, or path/to/file.py:attr, or package.module:attr. Functions are called with params."""
    from . import hunts

    if ":" not in target:
        h = hunts.get(target)
        missing = [p for p in h.required() if p not in params]
        if missing:
            raise SystemExit(f"Hunt {target} needs: {', '.join('-p ' + m + '=...' for m in missing)}")
        return h(**params)
    where, attr = target.rsplit(":", 1)
    if where.endswith(".py"):
        path = pathlib.Path(where).resolve()
        spec = importlib.util.spec_from_file_location(path.stem, path)
        if spec is None or spec.loader is None:
            raise SystemExit(f"Can't load {where}")
        module = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(path.parent))
        spec.loader.exec_module(module)
    else:
        module = importlib.import_module(where)
    obj = getattr(module, attr)
    if callable(obj) and not hasattr(obj, "render") and not isinstance(obj, type):
        return obj(**params)
    return obj


SCENARIOS = ["phishing", "bruteforce", "inbox_rule", "password_spray"]


def _plant(name: str, store: Any) -> Any:
    from .lab import plant_bruteforce, plant_inbox_rule, plant_password_spray, plant_phishing_attachment

    return {"phishing": plant_phishing_attachment, "bruteforce": plant_bruteforce,
            "inbox_rule": plant_inbox_rule, "password_spray": plant_password_spray}[name](store)


def _build_lab(args: argparse.Namespace):
    from .engine import LabEngine
    from .lab import LabStore

    if args.sqlite:
        from .lab import SqliteStore

        store = SqliteStore(args.sqlite)
        if not store.names():  # a new database: fill it with fake data once
            LabStore.fake(rows=args.rows, seed=args.seed, days=args.days).copy_into(store)
    elif args.load:
        store = LabStore.load(args.load)
    else:
        store = LabStore.fake(rows=args.rows, seed=args.seed, days=args.days)
    planted = []
    for name in args.scenario or []:
        planted.append(_plant(name, store))
    if args.save:
        store.save(args.save)
        Terminal.write(f"Lab saved to {args.save}", dim=True, file=sys.stderr)
    return LabEngine(store), planted


def _credential(args: argparse.Namespace) -> Any:
    """From --tenant-id/--client-id (else the environment); secret only ever from the environment."""
    import os

    from .auth import AuthError, BrowserCredential, DeviceCodeCredential, SecretCredential

    tenant = getattr(args, "tenant_id", None) or os.environ.get("CINDERTRACE_TENANT_ID") or os.environ.get("AZURE_TENANT_ID")
    client = getattr(args, "client_id", None) or os.environ.get("CINDERTRACE_CLIENT_ID") or os.environ.get("AZURE_CLIENT_ID")
    secret = os.environ.get("CINDERTRACE_CLIENT_SECRET") or os.environ.get("AZURE_CLIENT_SECRET")
    if not tenant or not client:
        raise SystemExit("Need a tenant and an app registration: --tenant-id/--client-id or "
                         "CINDERTRACE_TENANT_ID/CINDERTRACE_CLIENT_ID (see docs/TESTING.md)")
    try:
        if secret:
            return SecretCredential(tenant, client, secret)
        if getattr(args, "device", False):
            return DeviceCodeCredential(tenant, client)
        return BrowserCredential(tenant, client)
    except AuthError as e:
        raise SystemExit(str(e)) from None


def _engine(name: str, args: argparse.Namespace):
    credential = _credential(args)
    if name == "defender":
        from .engine.defender import DefenderEngine

        return DefenderEngine(credential)
    if name == "sentinel":
        from .engine.azure import LogAnalyticsEngine

        if not args.workspace:
            raise SystemExit("--workspace is required for the sentinel engine")
        return LogAnalyticsEngine(args.workspace, credential)
    if name == "adx":
        from .engine.azure import KustoEngine

        import os

        cluster = args.cluster or os.environ.get("CINDERTRACE_ADX_CLUSTER")
        database = args.database or os.environ.get("CINDERTRACE_ADX_DATABASE")
        if not (cluster and database):
            raise SystemExit("--cluster/--database (or CINDERTRACE_ADX_CLUSTER/_DATABASE) are required for adx")
        return KustoEngine(cluster, database, credential)
    raise SystemExit(f"Unknown engine {name!r}")


def _adx(args: argparse.Namespace) -> int:
    import datetime as _dt
    import os

    from .engine.kusto_loader import KustoLoader

    cluster = args.cluster or os.environ.get("CINDERTRACE_ADX_CLUSTER")
    database = args.database or os.environ.get("CINDERTRACE_ADX_DATABASE")
    if not cluster or not database:
        raise SystemExit("Need --cluster/--database or CINDERTRACE_ADX_CLUSTER/CINDERTRACE_ADX_DATABASE")
    loader = KustoLoader(cluster, database, _credential(args))
    if args.adx_cmd == "tables":
        for name in loader.own_tables():
            Terminal.write(name)
        return 0
    if args.adx_cmd == "drop":
        dropped = loader.drop_all()
        Terminal.write(f"Dropped {len(dropped)} table(s): {', '.join(dropped) or '-'}")
        return 0
    from .lab import LabStore

    now = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    store = LabStore.fake(rows=args.rows, seed=args.seed, days=args.days, now=now)
    for scenario in args.scenario or []:
        planted = _plant(scenario, store)
        Terminal.write(str(planted), dim=True)
    Terminal.write(f"Uploading to {cluster} / {database} (folder 'cindertrace')...")
    counts = loader.upload_store(store, args.tables or None,
                                 progress=lambda name, n: Terminal.write(f"  {name:28} {n:>6} rows"))
    Terminal.write(f"Done: {sum(counts.values())} rows in {len(counts)} tables. Try:\n"
                   f"  cindertrace run bruteforce --engine adx --cluster {cluster} --database {database}",
                   color="Green")
    return 0


def _collect(args: argparse.Namespace) -> int:
    """`collect windows`: check the request, run the collector (or read --from-file), store, report."""
    from .collect import windows as cw

    if (args.user or args.use_ssl) and not args.computer:
        raise SystemExit("--user and --use-ssl say how to connect to another computer; name it with --computer")
    if args.from_file:
        if args.computer:
            raise SystemExit("--from-file stores a file as it is; leave out --computer")
        if args.channel or args.event_id or args.dry_run:
            raise SystemExit("--from-file stores a file as it is; leave out --channel, --event-id and --dry-run")
        result = cw.read_output_file(args.from_file)
    else:
        request = cw.CollectRequest(tuple(args.channel), cw.parse_since(args.since), args.max_events,
                                    tuple(args.event_id))
        if args.computer:
            return _collect_remote(args, request)
        script = str(cw.SCRIPT)
        if args.dry_run:
            powershell = args.powershell or r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
            command = cw.build_command(request, powershell, script)
            Terminal.write("Would run (no shell; each item is one argument):", dim=True)
            for part in command:
                Terminal.write(f"  {part}")
            Terminal.write(f"Reading events created since {request.start_text} (UTC), at most "
                           f"{request.max_events} per channel. Nothing was run.", dim=True)
            return 0
        command = cw.build_command(request, cw.find_powershell(args.powershell), script)
        Terminal.write(f"Reading {', '.join(request.channels)} since {request.start_text} (UTC)...",
                       dim=True, file=sys.stderr)
        result = cw.run_collector(command, args.timeout)

    _store_collected(args, lambda store: cw.store_events(store, result))
    for line in result.summary().splitlines():
        Terminal.write(line)
    _say_where_stored(args)
    cw.raise_for_channels(result)
    return 0


def _say_where_stored(args: argparse.Namespace) -> None:
    target = args.save or args.sqlite or "collected.db"
    Terminal.write(f"Stored in {target} (table WindowsEvent). Query it with, for example:\n"
                   f"  cindertrace lab examples/windows_hunts.py:failed_logons {'--load' if args.save else '--sqlite'} {target}",
                   color="Green")


_MAX_COMPUTERS = 32


def _collect_remote(args: argparse.Namespace, request: Any) -> int:
    """`collect windows --computer`: read each computer in turn and store what arrived. One that can't be read
    doesn't stop the others, except a refused sign-in: repeating it could lock the account."""
    from .collect import windows as cw
    from .errors import ChannelReadError, CollectError, RemoteConnectError

    computers = list(dict.fromkeys(args.computer))
    if len(computers) > _MAX_COMPUTERS:
        raise SystemExit(f"at most {_MAX_COMPUTERS} computers per run; got {len(computers)}")
    # Every name is checked before the password is asked for; "-" only stands in for it here.
    for name in computers:
        cw.RemoteTarget(name, args.user or "", "-" if args.user else "", args.use_ssl)
    if args.dry_run:
        powershell = args.powershell or r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
        for name in computers:
            target = cw.RemoteTarget(name, args.user or "", "-" if args.user else "", args.use_ssl)
            Terminal.write(f"Would run for {name} (no shell; each item is one argument):", dim=True)
            for part in cw.build_remote_command(request, target, powershell):
                Terminal.write(f"  {part}")
        if args.user:
            Terminal.write(f"The password for {args.user} would be asked for once and given only to that process, never on its command line.", dim=True)
        Terminal.write("Nothing was run and no connection was made.", dim=True)
        return 0
    powershell = cw.find_powershell(args.powershell)
    password = ""
    if args.user:
        import getpass

        password = getpass.getpass(f"Password for {args.user}: ")

    failures: dict[str, CollectError] = {}
    channel_failures: dict[str, str] = {}
    stored = 0
    for position, name in enumerate(computers):
        target = cw.RemoteTarget(name, args.user or "", password, args.use_ssl)
        Terminal.write(f"Reading {', '.join(request.channels)} on {name} since {request.start_text} (UTC)...",
                       dim=True, file=sys.stderr)
        try:
            result = cw.run_collector(cw.build_remote_command(request, target, powershell), args.timeout,
                                      env=target.environment())
        except CollectError as e:
            if len(computers) == 1:
                raise
            failures[name] = e
            Terminal.write(f"{name}: {e.message}", color="Red", file=sys.stderr)
            left = computers[position + 1:]
            if left and isinstance(e, RemoteConnectError) and e.details.get("reason") in ("AccessDenied", "LogonFailure"):
                Terminal.write(f"Stopped here, before {', '.join(left)}: trying a refused sign-in again could lock "
                               "the account.", color="Yellow", file=sys.stderr)
                break
            continue
        _store_collected(args, lambda store: cw.store_events(store, result))
        stored += 1
        for line in result.summary().splitlines():
            Terminal.write(line)
        channel_failures.update({f"{name}: {c.name}": c.status for c in result.failed})
    if stored:
        _say_where_stored(args)
    if failures:
        first = next(iter(failures.values()))
        raise RemoteConnectError(f"Couldn't read {', '.join(failures)}; {stored} of {len(computers)} computers were "
                                 "read and stored.", hint=first.hint, collector="windows",
                                 reason=first.details.get("reason"), computers=list(failures))
    if channel_failures:
        raise ChannelReadError("Couldn't read " + ", ".join(f"{k} ({v})" for k, v in channel_failures.items()) + ".",
                               collector="windows", channels=channel_failures)
    return 0


def _store_collected(args: argparse.Namespace, store_rows: Any) -> None:
    """Open the store named by --save or --sqlite (default collected.db), call ``store_rows(store)``, save."""
    if args.save:
        from .lab import LabStore

        folder = pathlib.Path(args.save)
        store = LabStore.load(folder) if (folder / "manifest.json").exists() else LabStore()
        target = str(folder)
    else:
        from .lab import SqliteStore

        target = args.sqlite or "collected.db"
        store = SqliteStore(target)
    try:
        if store.now is not None:
            Terminal.write(f"Note: {target} has a fixed clock ({store.now:%Y-%m-%d %H:%M} UTC) from fake lab data, "
                           "so ago() won't match these events. A separate file is clearer.",
                           color="Yellow", file=sys.stderr)
        store_rows(store)
        if args.save:
            store.save(target)
    finally:
        if hasattr(store, "close"):
            store.close()


_PRIORITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def _priority(text: str) -> int:
    """--priority: a number 0-7 or a syslog level name."""
    value = text.strip().lower()
    if value in _PRIORITIES:
        return _PRIORITIES.index(value)
    if value.isdigit() and 0 <= int(value) <= 7:
        return int(value)
    raise argparse.ArgumentTypeError(f"use 0-7 or one of {', '.join(_PRIORITIES)}; got {text!r}")


def _collect_unix(args: argparse.Namespace) -> int:
    """`collect linux` / `collect macos`: check the request, run the collector (or read --from-file), store."""
    from .collect import unix as cu

    system = args.collect_cmd
    linux = system == "linux"
    filters = ([args.log_file, args.unit, args.identifier, args.priority is not None, args.logs != "auto"] if linux
               else [args.subsystem, args.process, args.info, args.debug, args.no_logs])
    if args.from_file:
        if any(filters) or args.no_processes or args.dry_run or args.since is not None:
            raise SystemExit("--from-file stores a file as it is; leave out the source, filter, --since and "
                             "--dry-run options")
        result = cu.read_output_file(args.from_file, expect=system)
    else:
        if linux:
            sources = ((cu.LINUX_LOGS[args.logs],) if args.logs != "none" else ())
        else:
            sources = () if args.no_logs else ("logs",)
        sources += () if args.no_processes else ("processes",)
        since = args.since or cu.DEFAULT_SINCE[system]
        start = cu.window_start(since, system)
        if linux:
            request = cu.UnixCollectRequest(system, sources, start, args.max_entries, tuple(args.unit),
                                            tuple(args.identifier), args.priority, tuple(args.log_file))
        else:
            request = cu.UnixCollectRequest(system, sources, start, args.max_entries,
                                            subsystems=tuple(args.subsystem), process_names=tuple(args.process),
                                            include_info=args.info, include_debug=args.debug)
        if args.dry_run:
            Terminal.write("Would run (no shell command line; each item is one argument):", dim=True)
            for part in cu.build_command(request):
                Terminal.write(f"  {part}")
            Terminal.write(f"Reading log entries since {request.start_text} (UTC), at most {request.max_entries} "
                           "per source. Nothing was run.", dim=True)
            return 0
        command = cu.build_command(request, cu.find_shell(system))
        Terminal.write(f"Reading {' and '.join(sources)} since {request.start_text} (UTC)...", dim=True,
                       file=sys.stderr)
        result = cu.run_collector(command, args.timeout, expect=system)

    _store_collected(args, lambda store: cu.store_rows(store, result))
    target = args.save or args.sqlite or "collected.db"
    for line in result.summary().splitlines():
        Terminal.write(line)
    flag = "--load" if args.save else "--sqlite"
    Terminal.write(f"Stored in {target} (tables Syslog and DeviceProcessEvents). Query it with, for example:\n"
                   f"  cindertrace lab examples/unix_hunts.py:{'sudo_use' if linux else 'running_from_temp'} {flag} {target}",
                   color="Green")
    cu.raise_for_sources(result)
    return 0


def _add_auth_args(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--tenant-id", help="directory (tenant) ID (default $CINDERTRACE_TENANT_ID)")
    sp.add_argument("--client-id", help="app registration's client ID (default $CINDERTRACE_CLIENT_ID)")
    sp.add_argument("--device", action="store_true", help="sign in with a device code instead of the browser")


def _show(rs: Any, args: argparse.Namespace) -> None:
    rs.show(max_rows=args.max_rows, max_width=args.max_width, vertical=args.list, skip_empty=args.list)


def _follow(rs: Any, args: argparse.Namespace, execute: Any) -> Any:
    """Show each result on the way through --pivot and return the last one."""
    from . import hunts

    lookback = {k: v for k, v in _parse_params(args.param).items() if k == "lookback"}
    for name in args.pivot:
        _show(rs, args)
        query = rs.pivot(name, **(lookback if "lookback" in hunts.get(name).params else {}))
        Terminal.write(f"\nPivot: {name}", color="Cyan", bold=True)
        rs = execute(query)
    return rs


def _output(rs: Any, args: argparse.Namespace) -> None:
    if getattr(args, "csv", None):
        rs.to_csv(args.csv)
        Terminal.write(f"Wrote {len(rs)} row(s) to {args.csv}", dim=True, file=sys.stderr)
    if getattr(args, "json", None):
        rs.to_json(args.json)
        Terminal.write(f"Wrote {len(rs)} row(s) to {args.json}", dim=True, file=sys.stderr)
    _show(rs, args)
    if getattr(args, "check", None):
        column, _, values = args.check.partition("=")
        rs.check(column, [v for v in values.split(",") if v]).show()
    if getattr(args, "pivots", False):
        for p in rs.pivots():
            Terminal.write(f"  --pivot {p.name}", color="Cyan", end="")
            Terminal.write(f"  {p.summary()}", dim=True)


def build_parser() -> argparse.ArgumentParser:
    """The argument parser for the ``cindertrace`` command (also used to generate docs/CLI.md)."""
    p = argparse.ArgumentParser(prog="cindertrace", description="Write, check and run KQL hunts from Python.")
    p.add_argument("--version", action="version", version=f"cindertrace {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("hunts", help="list the built-in hunts")

    def target_cmd(name: str, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("target", help="hunt name, file.py:attr, or package.module:attr")
        sp.add_argument("-p", "--param", action="append", default=[], help="name=value (JSON or plain text)")
        return sp

    s_show = target_cmd("show", "print a query's KQL")
    s_show.add_argument("--one-line", action="store_true", help="print the KQL on one line instead of one operator per line")
    target_cmd("check", "validate a query against the schema")

    def result_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--csv", help="also write the results to this CSV file")
        sp.add_argument("--json", help="also write the results (with column types) to this JSON file")
        sp.add_argument("--max-rows", type=int, default=25, help="rows to show in the terminal (default 25)")
        sp.add_argument("--max-width", type=int, default=40, help="characters per column before cutting off (default 40)")
        sp.add_argument("--list", action="store_true",
                        help="show each result as a list, one field per line with nothing cut off, instead of a table")
        sp.add_argument("--pivot", action="append", default=[], metavar="HUNT",
                        help="then run this hunt on the values found (repeat to go further; -p lookback applies to each)")
        sp.add_argument("--pivots", action="store_true", help="also list the hunts the result can lead to")
        sp.add_argument("--check", help="COLUMN=v1,v2 : report which values appear in COLUMN")

    s_lab = target_cmd("lab", "run a query in the local lab (fake data)")
    s_lab.add_argument("--rows", type=int, default=300, help="fake rows per table (default 300)")
    s_lab.add_argument("--seed", type=int, default=7, help="random seed; the same seed gives the same data (default 7)")
    s_lab.add_argument("--days", type=int, default=7, help="spread the fake events over this many days (default 7)")
    s_lab.add_argument("--scenario", action="append", choices=SCENARIOS,
                       help="plant an attack scenario")
    s_lab.add_argument("--save", help="write the generated lab to a folder")
    s_lab.add_argument("--load", help="use a lab folder saved earlier instead of generating")
    s_lab.add_argument("--sqlite", help="use (or create and fill) a SQLite lab database")
    result_opts(s_lab)

    s_run = target_cmd("run", "run a query against Defender, Sentinel or ADX")
    s_run.add_argument("--engine", choices=["defender", "sentinel", "adx"], default="defender",
                       help="where to run it (default defender)")
    s_run.add_argument("--timespan", help="e.g. 7d, P7D, or start/end ISO 8601")
    _add_auth_args(s_run)
    s_run.add_argument("--workspace", help="Log Analytics workspace ID (for --engine sentinel)")
    s_run.add_argument("--cluster", help="Data Explorer cluster URL (for --engine adx; default $CINDERTRACE_ADX_CLUSTER)")
    s_run.add_argument("--database", help="database name (for --engine adx; default $CINDERTRACE_ADX_DATABASE)")
    result_opts(s_run)

    s_schema = sub.add_parser("schema", help="pull or generate table schemas")
    schema_sub = s_schema.add_subparsers(dest="schema_cmd", required=True)
    s_gen = schema_sub.add_parser("gen", help="generate Python Table classes from schema JSON")
    s_gen.add_argument("json_file", help="a schema JSON file (from `schema pull`)")
    s_gen.add_argument("-o", "--out", required=True, help="Python file to write")
    s_pull = schema_sub.add_parser("pull", help="read schemas from Defender with getschema")
    s_pull.add_argument("tables", nargs="+", help="table names, e.g. DeviceEvents DeviceLogonEvents")
    s_pull.add_argument("-o", "--out", required=True, help="schema JSON to write")
    _add_auth_args(s_pull)
    schema_sub.add_parser("tables", help="list the built-in Defender tables")

    s_login = sub.add_parser("login", help="sign in once and cache the token")
    s_login.add_argument("--engine", choices=["defender", "sentinel", "adx"], default="defender",
                         help="which service to get a token for (default defender)")
    s_login.add_argument("--cluster", help="Data Explorer cluster URL (for --engine adx; default $CINDERTRACE_ADX_CLUSTER)")
    _add_auth_args(s_login)
    sub.add_parser("logout", help="delete cached sign-in tokens")

    s_adx = sub.add_parser("adx", help="upload lab data to an Azure Data Explorer test database")
    adx_sub = s_adx.add_subparsers(dest="adx_cmd", required=True)
    for name, help_ in (("upload", "generate a lab (timestamps relative to now) and upload it as tables"),
                        ("tables", "list the tables cindertrace uploaded"),
                        ("drop", "drop every table cindertrace uploaded (nothing else)")):
        sp = adx_sub.add_parser(name, help=help_)
        sp.add_argument("--cluster", default=None, help="default: $CINDERTRACE_ADX_CLUSTER")
        sp.add_argument("--database", default=None, help="default: $CINDERTRACE_ADX_DATABASE")
        _add_auth_args(sp)
        if name == "upload":
            sp.add_argument("--rows", type=int, default=1000, help="fake rows per table (default 1000)")
            sp.add_argument("--seed", type=int, default=7, help="random seed (default 7)")
            sp.add_argument("--days", type=int, default=5, help="spread the events over the last N days (default 5)")
            sp.add_argument("--scenario", action="append", choices=SCENARIOS,
                            help="plant an attack scenario")
            sp.add_argument("--tables", nargs="*", help="only these tables")

    s_collect = sub.add_parser("collect", help="read host logs on demand into a local lab store")
    collect_sub = s_collect.add_subparsers(dest="collect_cmd", required=True)
    s_win = collect_sub.add_parser("windows", help="read Windows event logs, on this computer or others, into WindowsEvent")
    s_win.add_argument("--computer", action="append", default=[], metavar="NAME",
                       help="read this computer instead, over PowerShell remoting: a name or IPv4 address "
                            "(repeat for more, up to 32; they are read one after another)")
    s_win.add_argument("--user", metavar="NAME",
                       help="the account to connect with, such as LAB-VM\\ct_reader; its password is asked for and "
                            "never stored (default: the account you are signed in with)")
    s_win.add_argument("--use-ssl", action="store_true",
                       help="connect over HTTPS; the computer's certificate must be trusted here")
    s_win.add_argument("--channel", action="append", default=[], metavar="NAME",
                       help="a channel to read, such as Security, System or Microsoft-Windows-Sysmon/Operational "
                            "(repeat for more, up to 16)")
    s_win.add_argument("--since", default="1d",
                       help="how far back: 30m, 12h, 7d, 1d12h, or an ISO 8601 time (default 1d)")
    s_win.add_argument("--event-id", action="append", type=int, default=[], metavar="ID",
                       help="only this event ID (repeat for more, up to 20)")
    s_win.add_argument("--max-events", type=int, default=5000,
                       help="the most events per channel, newest first (default 5000, at most 200000)")
    s_win.add_argument("--timeout", type=float, default=300,
                       help="stop the collector after this many seconds; nothing is stored then (default 300)")
    where = s_win.add_mutually_exclusive_group()
    where.add_argument("--sqlite", default=None, metavar="FILE",
                       help="the SQLite lab database to add the events to (default collected.db)")
    where.add_argument("--save", metavar="DIR", help="a lab folder to add the events to instead")
    s_win.add_argument("--from-file", metavar="FILE",
                       help="store a file the collector script wrote, instead of running it")
    s_win.add_argument("--powershell", metavar="PATH",
                       help="full path of the PowerShell to use (default: Windows PowerShell under %%SystemRoot%%)")
    s_win.add_argument("--dry-run", action="store_true",
                       help="check the arguments and print the command that would run; read nothing")

    for system, about in (("linux", "read this Linux computer's journal or syslog files and running processes"),
                          ("macos", "read this Mac's unified log and running processes")):
        sp = collect_sub.add_parser(system, help=about)
        default_since = "1d" if system == "linux" else "1h"
        if system == "linux":
            sp.add_argument("--logs", choices=["auto", "journal", "files", "none"], default="auto",
                            help="which logs: auto (the journal, or syslog text files when there is no journalctl), "
                                 "journal, files or none (default auto)")
            sp.add_argument("--log-file", action="append", default=[], metavar="PATH",
                            help="a syslog text file to read, as an absolute path (repeat for more, up to 16; "
                                 "default: whichever of /var/log/syslog, messages, auth.log and secure exist)")
            sp.add_argument("--unit", action="append", default=[], metavar="NAME",
                            help="journal: only this systemd unit, such as ssh.service (repeat for more, up to 16)")
            sp.add_argument("--identifier", action="append", default=[], metavar="NAME",
                            help="journal: only this syslog identifier, such as sshd or sudo (repeat, up to 16)")
            sp.add_argument("--priority", type=_priority, default=None, metavar="LEVEL",
                            help="journal: this level and more severe: 0-7 or emerg, alert, crit, err, warning, "
                                 "notice, info, debug")
        else:
            sp.add_argument("--no-logs", action="store_true", help="read only the running processes")
            sp.add_argument("--subsystem", action="append", default=[], metavar="NAME",
                            help="only this subsystem, such as com.apple.xpc.launchd (repeat for more, up to 16)")
            sp.add_argument("--process", action="append", default=[], metavar="NAME",
                            help="only entries from this process, such as sshd (repeat for more, up to 16)")
            sp.add_argument("--info", action="store_true", help="include Info entries (left out by default)")
            sp.add_argument("--debug", action="store_true", help="include Debug entries (left out by default)")
        sp.add_argument("--no-processes", action="store_true", help="read only the logs")
        sp.add_argument("--since", default=None,
                        help=f"how far back to read logs: 30m, 12h, 7d, 1d12h, or an ISO 8601 time "
                             f"(default {default_since})")
        sp.add_argument("--max-entries", type=int, default=5000,
                        help="the most log entries per source, newest first (default 5000, at most 100000)")
        sp.add_argument("--timeout", type=float, default=300,
                        help="stop the collector after this many seconds; nothing is stored then (default 300)")
        where = sp.add_mutually_exclusive_group()
        where.add_argument("--sqlite", default=None, metavar="FILE",
                           help="the SQLite lab database to add the rows to (default collected.db)")
        where.add_argument("--save", metavar="DIR", help="a lab folder to add the rows to instead")
        sp.add_argument("--from-file", metavar="FILE",
                        help="store a file the collector script wrote, instead of running it")
        sp.add_argument("--dry-run", action="store_true",
                        help="check the arguments and print the command that would run; read nothing")

    s_csv = sub.add_parser("csv", help="preview how a CSV maps onto a table")
    s_csv.add_argument("table", help="table name, e.g. DeviceLogonEvents")
    s_csv.add_argument("file", help="the CSV file")

    s_env = sub.add_parser("env", help="load a settings file (.env) into a shell, or check what's set")
    env_sub = s_env.add_subparsers(dest="env_cmd", required=True)
    s_export = env_sub.add_parser("export", help="print a settings file as commands for your shell")
    s_export.add_argument("file", nargs="?", default=None,
                          help="settings file (default: --env-file, then $CINDERTRACE_ENV_FILE, then .env)")
    s_export.add_argument("--shell", choices=list(SHELLS), default=_default_shell(),
                          help="shell to write for (default: pwsh on Windows, sh elsewhere)")
    s_check = env_sub.add_parser("check", help="list each setting and where it comes from, without values")
    s_check.add_argument("file", nargs="?", default=None,
                         help="settings file to compare (default: --env-file, then $CINDERTRACE_ENV_FILE)")

    _add_env_file_arg(p, top=True)
    return p


def _add_env_file_arg(parser: argparse.ArgumentParser, top: bool = False) -> None:
    """--env-file on the command and on every subcommand, so it can go before or after the subcommand."""
    parser.add_argument("--env-file", metavar="PATH", default=None if top else argparse.SUPPRESS,
                        help="load settings from this file first; variables already set win "
                             "(default $CINDERTRACE_ENV_FILE)")
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in dict.fromkeys(action.choices.values()):
                _add_env_file_arg(child)


def _default_shell() -> str:
    return "pwsh" if sys.platform == "win32" else "sh"


def _env(args: argparse.Namespace) -> int:
    import os

    from .envfile import check_settings, read_env_file, shell_exports

    path = args.file or args.env_file or os.environ.get("CINDERTRACE_ENV_FILE")
    if args.env_cmd == "export":
        sys.stdout.write(shell_exports(read_env_file(path or ".env"), args.shell))
        return 0
    rows = check_settings(path)
    colors = {"not set": None, "file": "Yellow"}
    Terminal.write(f"{'SETTING':28}{'COMES FROM':28}WHAT IT IS", bold=True)
    for row in rows:
        Terminal.write(f"{row.name:28}", color="Cyan", end="")
        Terminal.write(f"{row.source:28}", color=colors.get(row.source, "Green"), end="")
        Terminal.write(row.description, dim=True)
    set_count = sum(r.source != "not set" for r in rows)
    Terminal.write(f"{set_count} of {len(rows)} set" + (f", compared with {path}" if path else ""), dim=True)
    if path and any(r.source == "file" for r in rows):
        Terminal.write(f"'file' means only {path} has it: load it with --env-file or `cindertrace env export`.",
                       dim=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the ``cindertrace`` command with these arguments (default: the real command line). Returns the exit code."""
    args = build_parser().parse_args(argv)

    if args.cmd == "env":
        return _env(args)

    import os

    env_file = args.env_file or os.environ.get("CINDERTRACE_ENV_FILE")
    if env_file:
        from .envfile import load_env

        load_env(env_file)

    if args.cmd == "hunts":
        from . import hunts

        for h in hunts.catalog():
            params = ", ".join(
                n if prm.default is inspect.Parameter.empty else f"{n}={prm.default!r}"
                for n, prm in h.params.items())
            Terminal.write(h.name, color="Cyan", bold=True, end="")
            Terminal.write(f"({params})", dim=True)
            Terminal.write(f"    {h.description}")
            meta = " ".join([*(f"[{t}]" for t in h.tables), *h.mitre])
            Terminal.write(f"    {meta}", dim=True)
        return 0

    if args.cmd == "login":
        from .auth import SCOPE_DEFENDER, SCOPE_LOG_ANALYTICS, AuthError, kusto_scope

        import os

        args.cluster = args.cluster or os.environ.get("CINDERTRACE_ADX_CLUSTER")
        if args.engine == "adx" and not args.cluster:
            raise SystemExit("--cluster (or CINDERTRACE_ADX_CLUSTER) is required for --engine adx")
        scope = {"defender": SCOPE_DEFENDER, "sentinel": SCOPE_LOG_ANALYTICS}.get(args.engine) \
            or kusto_scope(args.cluster)
        try:
            token = _credential(args).get_token(scope)
        except AuthError as e:
            raise SystemExit(f"Sign-in failed: {e}") from None
        import datetime as _dt

        until = _dt.datetime.fromtimestamp(token.expires_on).strftime("%H:%M")
        Terminal.write(f"Signed in for {args.engine}; token valid until {until} (refreshes automatically).",
                       color="Green")
        return 0

    if args.cmd == "logout":
        from .auth import TokenCache

        TokenCache().remove()
        Terminal.write("Cached sign-in tokens deleted.")
        return 0

    if args.cmd == "adx":
        return _adx(args)

    if args.cmd == "collect":
        return _collect(args) if args.collect_cmd == "windows" else _collect_unix(args)

    if args.cmd == "csv":
        from .lab.csvmap import CsvMapping
        from .schema import defender_registry

        table = defender_registry().get(args.table)
        if table is None:
            raise SystemExit(f"Unknown table {args.table!r} (see `cindertrace schema tables`)")
        print(CsvMapping.for_table(table).report(args.file))
        return 0

    if args.cmd == "schema":
        from .schema.registry import SchemaRegistry

        if args.schema_cmd == "gen":
            reg = SchemaRegistry.from_json(args.json_file)
            pathlib.Path(args.out).write_text(reg.to_python(), encoding="utf-8")
            Terminal.write(f"Wrote {len(reg)} table classes to {args.out}")
        elif args.schema_cmd == "pull":
            from .engine.defender import DefenderEngine
            from .schema.pull import pull_schemas

            engine = DefenderEngine(_credential(args), validate=False)
            reg = pull_schemas(engine, args.tables)
            reg.to_json(args.out)
            Terminal.write(f"Wrote {len(reg)} table schema(s) to {args.out}")
        else:
            from .schema import defender_registry

            for t in defender_registry():
                Terminal.write(f"{t.__tablename__:28}", color="Cyan", end="")
                Terminal.write(f"{len(t.__columns__):3} cols  {t.__description__}", dim=True)
        return 0

    from .hunts import get as get_hunt

    for name in getattr(args, "pivot", []):  # before anything runs: a typo shouldn't cost a query
        try:
            usable = get_hunt(name).takes is not None
        except KeyError as e:
            raise SystemExit(f"--pivot: {e.args[0]}") from None
        if not usable:
            raise SystemExit(f"--pivot: {name} doesn't take values from a result (--pivots lists the ones that do)")

    query = resolve(args.target, _parse_params(args.param))

    if args.cmd == "show":
        if args.one_line:
            print(query.render() if hasattr(query, "render") else query)
        else:
            Terminal.kql(query)
        return 0

    if args.cmd == "check":
        from .validate import validate

        report = validate(query)
        colors = {"error": "Red", "warning": "Yellow", "info": "Blue"}
        if not report.issues:
            Terminal.write("OK: no issues found", color="Green")
        for issue in report.issues:
            Terminal.write(str(issue), color=colors[issue.level])
        return 1 if report.errors else 0

    if args.cmd == "lab":
        engine, planted = _build_lab(args)
        for sc in planted:
            Terminal.write(str(sc), dim=True, file=sys.stderr)
        _output(_follow(engine.execute(query), args, engine.execute), args)
        return 0

    if args.cmd == "run":
        engine = _engine(args.engine, args)

        def execute(q: Any) -> Any:
            return engine.execute(q, timespan=args.timespan) if args.timespan else engine.execute(q)

        _output(_follow(execute(query), args, execute), args)
        return 0
    return 2


def report_error(error: Exception, file: Any = None) -> None:
    """Print a cindertrace error for a person: the message in red, the hint, then a one-line summary
    (code and details) to search for. With ``CINDERTRACE_ERROR_LOG`` set, also append it to that file."""
    from .errors import CinderException

    out = file or sys.stderr
    message = str(error)
    hint = ""
    if isinstance(error, CinderException) and error.hint and message.endswith("\nHint: " + error.hint):
        message, hint = message[: -len("\nHint: " + error.hint)], error.hint
    Terminal.write(f"Error: {message}", color="Red", file=out)
    if hint:
        Terminal.write(f"Hint:  {hint}", color="Yellow", file=out)
    if isinstance(error, CinderException):
        Terminal.write(f"       [{error.summary()}]", dim=True, file=out)
        log_error(error)


def log_error(error: Any, path: str | None = None) -> None:
    """Append the error to a JSON Lines file (``path``, else ``$CINDERTRACE_ERROR_LOG``; nothing if neither).

    Each line is ``to_dict()`` plus the UTC time and cindertrace version, so past failures can be
    searched later. It holds the query text but never result rows or secrets."""
    import datetime as _dt
    import os

    path = path or os.environ.get("CINDERTRACE_ERROR_LOG")
    if not path:
        return
    record = {"time": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "version": __version__,
              **error.to_dict()}
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str, ensure_ascii=False) + "\n")
    except OSError as e:
        Terminal.write(f"(couldn't write the error log {path!r}: {e.strerror or e})", dim=True, file=sys.stderr)


def run() -> int:
    """Console-script entry point: cindertrace errors print as a message and hint (exit code 1), and
    `| head` closing the pipe early is not an error."""
    from .errors import CinderException

    try:
        return main()
    except CinderException as e:
        report_error(e)
        return 1
    except BrokenPipeError:
        import os

        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run())
