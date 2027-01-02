"""Generate docs/API.md, docs/SCHEMA.md and docs/CLI.md from the code.

    python scripts/make_reference.py            # write both files
    python scripts/make_reference.py --check    # fail if they are out of date

Descriptions come from the docstrings, so fix wording in the code and regenerate. Every public
class and function in the package appears somewhere: the sections below place the important ones,
and anything a section doesn't name is listed under its module in "Everything else".
"""
from __future__ import annotations

import enum
import importlib
import inspect
import pathlib
import pkgutil
import re
import sys
import textwrap

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import cindertrace  # noqa: E402
from doc_headers import themed  # noqa: E402  (scripts/doc_headers.py: the blue-fire header and footer)

DOCS = ROOT / "docs"

# (title, intro, [items]); items are "module:name" or "## Sub title" lines.
SECTIONS: list[tuple[str, str, list[str]]] = [
    ("Tables and columns", """
Tables are classes and columns are attributes, so `DeviceProcessEvents.FileName` is a column
you can compare, call functions on, and pass to operators. The Defender tables live in
`cindertrace.schema.defender` (every column is listed in [SCHEMA.md](SCHEMA.md)). `col("Name")`
refers to a column by name, for columns you create along the way (`col("Failures")`).
""", ["table:Table", "table:Column", "expr:col", "expr:lit", "@STAR", "table:table_name", "table:table_columns"]),

    ("Expressions", """
Every column, literal and function call is an `Expr`. Python operators build KQL:

| Python | KQL | Notes |
|---|---|---|
| `a == b`, `a != b` | `==`, `!=` | case-sensitive; use `.ieq()` / `.ine()` to ignore case |
| `a < b`, `<=`, `>`, `>=` | same | |
| `a & b`, `a \\| b`, `~a` | `and`, `or`, `not()` | wrap comparisons in brackets: `(a == 1) & (b == 2)` |
| `a + b`, `-`, `*`, `/`, `%` | same | `/` on two longs truncates, as in Kusto |
| `-a` | `-a` | |
| `a["key"]`, `a[0]` | `a.key`, `a[0]` | dynamic (JSON) access |

Python's own `and`, `or`, `not` and `if a:` don't work on expressions and raise an error, because
Python would try to decide true/false before any data exists.

Methods (all return a new `Expr`):
""", ["expr:Expr"]),

    ("Functions (`F`)", """
Scalar and aggregation functions live in the `F` namespace: `F.ago("7d")`, `F.count()`,
`F.make_set(T.Col)`. Below are the functions with their own wrappers (they add types and
checks). **Any other KQL function works too**: `F.series_decompose_anomalies(x)` renders as
`series_decompose_anomalies(x)`, and `F.call("name", ...)` reaches names that clash with Python.
Which functions the offline lab can run is listed in [Appendix A](#appendix-a-what-the-lab-engine-runs).
""", ["@F"]),

    ("Operators", """
Each operator is a function you pipe into: `Table | where(...) | project(...)`. Every one is also a
method on tables and queries (`Table.where(...).project(...)`); both styles build the same query.
Keyword names become PascalCase column names (`first_seen=` makes `FirstSeen`); use
`.alias("exact")` for an exact name. `render_chart` is the chart operator as a method, because
`Query.render()` returns the KQL text.
""", ["operators:" + n for n in [
        "where", "filter_", "project", "project_away", "project_keep", "project_rename", "project_reorder",
        "extend", "summarize", "sort", "order_by", "top", "take", "limit", "sample", "distinct", "count",
        "getschema", "serialize", "join", "join_kind", "lookup", "left", "right", "union", "mv_expand",
        "mv_apply", "parse", "make_series", "render", "as_", "partition", "top_nested", "nested",
        "sample_distinct", "search", "find", "top_hitters", "evaluate", "bag_unpack", "pivot", "narrow",
        "as_operator", "pascal", "colref"]]),

    ("Queries, sources and lets", """
A `Query` is a source (a table, `datatable`, `print_`, `range_`, `externaldata`…) plus a list of
operators. `let` values are hoisted to the top of the KQL automatically, dependencies first.
`KQLQuery` is another name for `Query`.
""", ["query:Query", "query:as_query", "query:let", "query:LetBlock", "query:datatable", "query:print_",
      "query:range_", "query:externaldata", "query:let_function", "query:FunctionLet", "query:ExternalData"]),

    ("Validation", """
Before a query is sent, the validator follows the columns through every step. Unknown columns,
wrong argument counts and similar mistakes are errors (the query is not sent); questionable but
valid patterns are warnings.
""", ["validate:validate", "validate:ValidationReport", "validate:Issue", "validate:merge_join_columns"]),

    ("Engines", """
An engine runs a query and returns a `ResultSet`. Query engines are read-only: they refuse
control commands (anything starting with `.`). `KustoLoader` is separate and is the only part that
writes, and only into its own folder.
""", ["engine.base:Engine", "engine.local:LabEngine", "engine.defender:DefenderEngine",
      "engine.azure:LogAnalyticsEngine", "engine.azure:KustoEngine", "engine.kusto_loader:KustoLoader",
      "engine.kusto_loader:to_csv_lines", "engine.base:ensure_read_only", "engine.base:iso8601_timespan",
      "engine.defender:parse_hunting_response", "engine.azure:parse_kusto_v1_response",
      "engine.azure:parse_log_analytics_response"]),

    ("Signing in", """
Sign-in to Microsoft Entra ID using only the standard library. Tokens are cached in
`~/.cindertrace/tokens.json` (readable by you only; `CINDERTRACE_TOKEN_CACHE=off` disables it).
`credential_from_env()` picks a credential from environment variables:

| Variable | Meaning |
|---|---|
| `CINDERTRACE_TENANT_ID` | directory (tenant) ID, or `organizations` / `common` |
| `CINDERTRACE_CLIENT_ID` | application (client) ID of the app registration |
| `CINDERTRACE_CLIENT_SECRET` | if set, app-only sign-in with this secret instead of a person signing in |
| `CINDERTRACE_TOKEN_CACHE` | `off` to keep nothing on disk |

`AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` are used when the `CINDERTRACE_`
ones aren't set. Without a secret, sign-in opens the browser on a desktop and uses a device code
over SSH or on a machine with no display (`credential_from_env(interactive="device")` forces it).
""", ["auth:credential_from_env", "auth:BrowserCredential", "auth:DeviceCodeCredential",
      "auth:SecretCredential", "auth:StaticTokenCredential", "auth:TokenCache", "auth:AccessToken",
      "auth:kusto_scope"]),

    ("Settings files", """
`load_env` reads a `.env`-style file into the environment the same way on macOS, Linux and Windows.
A variable that is already set wins over the file, and a file can't hold a secret. From a terminal,
`--env-file PATH` loads one before any command, and `cindertrace env export` prints it for your shell.
""", ["envfile:load_env", "envfile:read_env_file", "envfile:parse_env", "envfile:shell_exports",
      "envfile:check_settings", "envfile:EnvSetting", "envfile:is_secret_name"]),

    ("Results", """
Every engine returns a `ResultSet`: the rows as dicts with Python types (datetimes, timedeltas,
lists/dicts for dynamic), plus the query that produced them. It is a `Hearth`, so everything in
the next section works on results too.
""", ["results:ResultSet", "results:IocCheck", "results:ResultDiff", "results:coerce_value",
      "results:parse_datetime", "results:parse_dotnet_timespan"]),

    ("Hearth: analysis in Python", """
`Hearth` is cindertrace's table class for working with data in Python: filter with masks, group,
count, pivot, merge, and save. `h["Col"]` is a `Series`; comparing a Series gives a `Mask` you
index with (`h[h["Failures"] > 10]`); combine masks with `&`, `|`, `~`.
""", ["hearth:Hearth", "hearth:Series", "hearth:Mask", "hearth:GroupBy"]),

    ("The lab", """
Local data for the lab engine: fake Defender data with a shared set of users and devices,
planted attack scenarios, your own rows and CSVs, or snapshots from a real engine.
""", ["lab.store:LabStore", "lab.sqlite:SqliteStore", "lab.csvmap:CsvMapping", "lab.csvmap:Col",
      "lab.csvmap:CsvExport", "lab.csvmap:read_csv_records", "## Scenarios", "lab.scenarios:Scenario",
      "lab.scenarios:plant_phishing_attachment", "lab.scenarios:plant_bruteforce",
      "lab.scenarios:plant_inbox_rule",
      "lab.scenarios:plant_password_spray", "## Fake data",
      "lab.fake:Universe", "lab.fake:User", "lab.fake:Device", "lab.fake:FileItem", "lab.fake:Email",
      "lab.fake:FakeGenerator", "lab.fake:random_string"]),

    ("Schemas", """
Table definitions. The 23 Defender Advanced Hunting tables ship as `cindertrace.schema.defender`
(generated from `schema/data/defender.json`); see [SCHEMA.md](SCHEMA.md) for every column.
""", ["schema.registry:SchemaRegistry", "schema:defender_registry", "schema.registry:generate_python",
      "schema.pull:pull_schemas", "table:TableMeta"]),

    ("Hunts", """
Hunts are plain functions that return a Query, registered with `@hunt` so the CLI and tests can
find them. The built-in ones are listed after the API.
""", ["hunts._registry:hunt", "hunts._registry:Hunt", "hunts._registry:catalog", "hunts._registry:get",
      "hunts._registry:as_list", "## Pivots", "hunts._pivot:pivots",
      "hunts._pivot:pivot", "hunts._pivot:Pivot", "@HUNTS"]),

    ("Types, literals and errors", "", ["kqltypes:KqlType", "kqltypes:infer_type", "## Literals",
      "literals:to_literal", "literals:quote_string", "literals:ident", "literals:is_plain_ident",
      "literals:parse_timespan", "literals:timespan_literal", "literals:datetime_literal",
      "literals:dynamic_literal", "literals:null_literal", "## Errors", "errors:CinderException",
      "errors:QueryBuildError", "errors:LengthMismatchError", "errors:UnevenArgumentsError",
      "errors:QueryValidationError", "errors:LabUnsupportedError", "errors:EngineError", "errors:AuthError",
      "errors:PermissionDeniedError", "errors:QueryRejectedError", "errors:ThrottledError",
      "errors:LimitExceededError", "errors:ControlCommandRefusedError", "errors:EngineUnavailableError",
      "errors:EnvFileError", "errors:SecretInEnvFileError", "errors:error_from_response"]),

    ("Terminal output", "", ["console.terminal:Terminal", "console.terminal:format_cell",
      "console.terminal:render_table", "console.color_registry:ColorRegistry",
      "console.color_registry:StandardColors", "console.color_registry:TrueColors",
      "console.color_registry:Palette256Colors", "console.color_registry:FormattingStyles"]),

    ("Command line entry points", "The commands themselves are documented in [CLI.md](CLI.md).",
     ["cli:main", "cli:run", "cli:resolve"]),
]

INTERNAL_MODULES = {"expr", "operators", "query", "chain", "engine.local", "lab.sqlite"}


# ---------------------------------------------------------------------------
def sig(obj) -> str:
    target = obj.__init__ if inspect.isclass(obj) else obj
    if inspect.isclass(obj) and target is object.__init__:
        return ""
    try:
        s = inspect.signature(target)
    except (TypeError, ValueError):
        return "(…)"
    if [p.kind for p in s.parameters.values()][-2:] == [inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD] \
            and inspect.isclass(obj) and len(s.parameters) <= 3:
        return ""
    params = [p.replace(annotation=inspect.Parameter.empty) for p in s.parameters.values()]
    if inspect.isclass(obj) and params and params[0].name == "self":
        params = params[1:]
    if params and params[0].name in ("self", "cls"):
        params = params[1:]
    text = str(s.replace(parameters=params, return_annotation=inspect.Signature.empty))
    text = re.sub(r"<(\w+\.\w+): [^>]+>", r"\1", text).replace("=<factory>", "=[]")
    text = re.sub(r"<built-in function (\w+)>", r"\1", text)
    return re.sub(r"(Posix|Windows)Path\('([^']*)'\)", lambda m: "'" + m.group(2).replace(str(pathlib.Path.home()), "~") + "'", text)


def doc(obj) -> str:
    text = inspect.getdoc(obj) or ""
    text = re.sub(r"``([^`]+)``", r"`\1`", text)  # rst literals -> markdown
    text = re.sub(r"^\s*(\w[^\n]*)::$", r"\1:", text, flags=re.M)
    return _code_blocks(text)


def _code_blocks(text: str) -> str:
    """Indented blocks after a line ending in ':' become fenced python blocks."""
    out, lines, i = [], text.split("\n"), 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        if line.rstrip().endswith(":") and i + 1 < len(lines):
            j = i + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            if j < len(lines) and lines[j].startswith("    "):
                block = []
                while j < len(lines) and (lines[j].startswith("    ") or not lines[j].strip()):
                    block.append(lines[j][4:])
                    j += 1
                while block and not block[-1].strip():
                    block.pop()
                out += ["", "```python", *block, "```", ""]
                i = j
                continue
        i += 1
    return "\n".join(out)


def anchor(text: str) -> str:
    return re.sub(r"[^a-z0-9 -]", "", text.lower()).replace(" ", "-")


def members(cls) -> list[tuple[str, object, str]]:
    out = []
    for name, raw in vars(cls).items():
        if name.startswith("_"):
            continue
        if isinstance(raw, property):
            out.append((name, raw.fget, "property"))
        elif isinstance(raw, classmethod):
            out.append((name, raw.__func__, "classmethod"))
        elif isinstance(raw, staticmethod):
            out.append((name, raw.__func__, "staticmethod"))
        elif inspect.isfunction(raw):
            out.append((name, raw, "method"))
    return out


def render_obj(module: str, name: str, obj, level: int = 3) -> list[str]:
    h = "#" * level
    if inspect.isclass(obj):
        bases = [b.__name__ for b in obj.__bases__ if b is not object and not b.__name__.startswith("_")]
        out = [f"{h} class `{name}{sig(obj)}`" + (f" ({', '.join(bases)})" if bases else ""),
               f"<sub>`cindertrace.{module}`</sub>", "", doc(obj), ""]
        if issubclass(obj, enum.Enum):
            out += ["Values: " + ", ".join(f"`{m.value}`" for m in obj), ""]
        seen: dict[int, str] = {}
        for mname, fn, kind in members(obj):
            label = f"`.{mname}`" if kind == "property" else f"`.{mname}{sig(fn)}`"
            if id(fn) in seen:  # another name for a method already listed
                out.append(f"- {label}: same as `.{seen[id(fn)]}`.")
                continue
            seen[id(fn)] = mname
            tag = {"property": " *(property)*", "classmethod": " *(classmethod)*",
                   "staticmethod": " *(staticmethod)*"}.get(kind, "")
            d = doc(fn)
            out.append(f"- {label}{tag}" + (f": {_inline(d)}" if d else ""))
        return out + [""]
    return [f"{h} `{name}{sig(obj)}`", f"<sub>`cindertrace.{module}`</sub>", "", doc(obj), ""]


def _inline(d: str) -> str:
    """A docstring as a bullet's text: first paragraph inline, the rest indented beneath."""
    paras = d.strip().split("\n\n")
    first = " ".join(paras[0].split())
    rest = "\n\n".join(paras[1:])
    return first + ("\n\n" + textwrap.indent(rest, "  ") if rest else "")


# ---------------------------------------------------------------------------
def public_items() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for info in pkgutil.walk_packages(cindertrace.__path__, "cindertrace."):
        if info.name.endswith(("__main__", "schema.defender", "collect._runner")):  # private helpers
            continue
        mod = importlib.import_module(info.name)
        short = info.name.removeprefix("cindertrace.")
        for n, o in vars(mod).items():
            if n.startswith("_") or getattr(o, "__module__", None) != info.name:
                continue
            if inspect.isclass(o) or inspect.isfunction(o):
                found.setdefault(short, []).append(n)
    return found


def lab_functions() -> tuple[list[str], list[str], list[str]]:
    from cindertrace.engine import local
    from cindertrace.expr import AGGREGATES

    source = inspect.getsource(local._Run)
    special = set(re.findall(r'name == "([a-z_0-9]+)"', source))
    for group in re.findall(r"name in \(([^)]*)\)", source):
        special |= set(re.findall(r'"([a-z_0-9]+)"', group))
    windows = sorted(n for n in special if n.startswith(("row_", "next", "prev")))
    scalars = sorted((set(local.SCALARS) | special) - set(AGGREGATES) - set(windows))
    return scalars, sorted(AGGREGATES - {"buildschema"}), windows


def columns(names: list[str], per_row: int = 6) -> list[str]:
    rows = [names[i:i + per_row] for i in range(0, len(names), per_row)]
    head = "| " + " | ".join([" "] * per_row) + " |"
    sep = "|" + "---|" * per_row
    return [head, sep] + ["| " + " | ".join(f"`{n}`" for n in r) + " |" * (per_row - len(r) + 1)
                          if len(r) < per_row else "| " + " | ".join(f"`{n}`" for n in r) + " |" for r in rows]


def build_api() -> str:
    out = ["# cindertrace library reference", "",
           f"Version {cindertrace.__version__}. Generated from the code by `scripts/make_reference.py`;",
           "edit the docstrings and regenerate rather than editing this file.", "",
           "See also: [REFERENCE.md](REFERENCE.md) (concepts and workflows), [CLI.md](CLI.md) (commands),",
           "[SCHEMA.md](SCHEMA.md) (tables and columns).", "",
           "Most of what you need is importable from the top level:", "", "```python",
           "from cindertrace import F, col, where, project, summarize, join, Hearth  # and so on",
           "from cindertrace.schema.defender import DeviceProcessEvents",
           "from cindertrace.engine import LabEngine, KustoEngine, DefenderEngine",
           "from cindertrace.lab import LabStore", "```", "", "## Contents", ""]
    for i, (title, _, _) in enumerate(SECTIONS, 1):
        out.append(f"{i}. [{title}](#{i}-{anchor(title)})")
    out += ["- [Everything else](#everything-else)", "- [Appendix A: what the lab engine runs](#appendix-a-what-the-lab-engine-runs)",
            "- [Appendix B: syntax-tree classes](#appendix-b-syntax-tree-classes)", ""]

    placed: set[tuple[str, str]] = set()
    for i, (title, intro, items) in enumerate(SECTIONS, 1):
        out += [f"## {i}. {title}", "", textwrap.dedent(intro).strip(), ""] if intro.strip() else [f"## {i}. {title}", ""]
        for item in items:
            if item.startswith("## "):
                out += [f"#{item}", ""]
                continue
            if item == "@STAR":
                out += ["### `STAR`", "<sub>`cindertrace.expr`</sub>", "",
                        "`*` in KQL: `summarize arg_max(Timestamp, *)` is `F.arg_max(T.Timestamp, STAR)`.", ""]
                continue
            if item == "@F":
                out += _render_f(placed)
                continue
            if item == "@HUNTS":
                out += _render_hunts()
                continue
            module, name = item.split(":")
            obj = getattr(importlib.import_module("cindertrace." + module), name)
            out += render_obj(module, name, obj)
            placed.add((module, name))

    out += ["## Everything else", ""]
    leftovers_at = len(out)
    for module, names in sorted(public_items().items()):
        rest = [n for n in names if (module, n) not in placed and module not in INTERNAL_MODULES
                and not module.startswith("hunts.") or (module == "hunts._registry" and (module, n) not in placed)]
        rest = [n for n in rest if (module, n) not in placed]
        if module in INTERNAL_MODULES or module.startswith(("hunts.email", "hunts.endpoint", "hunts.identity")) or not rest:
            continue
        out += [f"### `cindertrace.{module}`", ""]
        for n in rest:
            obj = getattr(importlib.import_module("cindertrace." + module), n)
            d = doc(obj)
            kind = "class" if inspect.isclass(obj) else "function"
            out.append(f"- {kind} `{n}{sig(obj)}`" + (f": {_inline(d)}" if d else ""))
            placed.add((module, n))
        out.append("")

    if len(out) == leftovers_at:
        out += ["Nothing: every public class and function is covered above (internal syntax-tree",
                "classes are in Appendix B).", ""]
    else:
        out[leftovers_at:leftovers_at] = ["Public names not covered above, by module.", ""]

    scalars, aggs, windows = lab_functions()
    out += ["## Appendix A: what the lab engine runs", "",
            "The lab engine runs queries locally with Kusto's rules. It runs these functions; any other",
            "function still renders correctly for the cloud engines, but the lab raises `LabUnsupportedError`.",
            "The `series_*` anomaly functions are approximations (linear trend, Tukey fences).", "",
            f"**Scalar functions ({len(scalars)})**", ""] + columns(scalars) + [
            "", f"**Aggregations ({len(aggs)})**", ""] + columns(aggs) + [
            "", f"**Window functions ({len(windows)})**", ""] + columns(windows) + [
            "", "**Operators:** every operator in section 4 runs in the lab, including `evaluate` with",
            "`bag_unpack`, `pivot` and `narrow`. Other `evaluate` plugins, and `scan`, `fork`, `facet`,",
            "`invoke` and `make-graph` (written as raw KQL), render for the cloud engines only.", ""]

    out += ["## Appendix B: syntax-tree classes", "",
            "What the functions above build. You rarely need these directly; they matter if you inspect",
            "or transform queries. Each node has `render()` (its KQL) and `children()`.", ""]
    for module in sorted(INTERNAL_MODULES):
        names = [n for n in public_items().get(module, []) if (module, n) not in placed]
        if not names:
            continue
        out += [f"### `cindertrace.{module}`", ""]
        for n in names:
            obj = getattr(importlib.import_module("cindertrace." + module), n)
            first = (inspect.getdoc(obj) or "").split("\n\n")[0]
            first = " ".join(re.sub(r"``([^`]+)``", r"`\1`", first).split())
            kind = "class" if inspect.isclass(obj) else "function"
            out.append(f"- {kind} `{n}`" + (f": {first}" if first else ""))
        out.append("")
    return "\n".join(_tidy(out)).rstrip("\n") + "\n"


def _render_f(placed: set) -> list[str]:
    from cindertrace import functions

    out = []
    for n, obj in vars(functions).items():
        if n.startswith("_") or not inspect.isfunction(obj) or obj.__module__ != functions.__name__:
            continue
        out += [f"### `F.{n}{sig(obj)}`", "", doc(obj), ""]
        placed.add(("functions", n))
    out += ["### `F.call(name, *args)`", "", "Call any KQL function by name, e.g. `F.call('iif', c, 1, 0)`.", ""]
    return out


def _render_hunts() -> list[str]:
    from cindertrace import hunts

    out = ["### Built-in hunts", "",
           "Run them from Python (`hunts.bruteforce(lookback='7d')` returns a Query) or the CLI",
           "(`cindertrace run bruteforce -p lookback=7d`).", ""]
    for h in hunts.catalog():
        if not h.func.__module__.startswith("cindertrace."):
            continue  # hunts registered by your own files aren't part of the reference
        params = ", ".join(f"`{p}`" + ("" if p in h.required() else " *(optional)*") for p in h.params)
        out += [f"#### `{h.name}`", "", h.description, "",
                f"- **Parameters:** {params or 'none'}",
                f"- **Tables:** {', '.join(f'`{t}`' for t in h.tables) or '–'}"]
        if h.mitre:
            out.append(f"- **MITRE ATT&CK:** {', '.join(h.mitre)}")
        if h.tags:
            out.append(f"- **Tags:** {', '.join(h.tags)}")
        out.append("")
    return out


def build_schema() -> str:
    from cindertrace.schema import defender_registry, syslog_registry, windows_registry

    reg = defender_registry()
    names = reg.names()
    out = ["# Defender table reference", "",
           "Every table and column cindertrace knows, generated from `schema/data/defender.json` by",
           "`scripts/make_reference.py`. Refresh the JSON from a live tenant with `cindertrace schema pull`.", "",
           "Import a table with `from cindertrace.schema.defender import DeviceProcessEvents`; columns are",
           "attributes (`DeviceProcessEvents.FileName`).", "",
           f"{len(names)} tables, {sum(len(reg.get(n).schema()) for n in names)} columns.", ""]
    out += [f"- [{n}](#{n.lower()}) ({len(reg.get(n).schema())} columns)" for n in names] + [""]
    for n in names:
        table = reg.get(n)
        out += [f"## {n}", ""]
        desc = (getattr(table, "__description__", "") or inspect.getdoc(table) or "").strip()
        if desc and not desc.startswith("A table"):
            out += [desc.split("\n\n")[0], ""]
        out += ["| Column | Type |", "|---|---|"]
        out += [f"| `{c}` | {t.value if t else ''} |" for c, t in table.schema().items()]
        out.append("")
    out += ["# Windows event tables", "",
            "Filled by `cindertrace collect windows` (see [COLLECT.md](COLLECT.md)), in the shape of the same table",
            "in a Sentinel workspace. Import with `from cindertrace.schema.windows import WindowsEvent`.", ""]
    for table in windows_registry():
        out += [f"## {table.__tablename__}", "", table.__description__, "",
                "| Column | Type | Meaning |", "|---|---|---|"]
        out += [f"| `{c.name}` | {c.kql_type.value} | {c.description} |" for c in table.__columns__.values()]
        out.append("")
    out += ["# Linux and macOS log tables", "",
            "Filled by `cindertrace collect linux` and `cindertrace collect macos` (see [COLLECT.md](COLLECT.md)), in",
            "the shape of the same table in a Sentinel workspace. Import with",
            "`from cindertrace.schema.syslog import Syslog`. The running processes they collect go into",
            "[DeviceProcessEvents](#deviceprocessevents).", ""]
    for table in syslog_registry():
        out += [f"## {table.__tablename__}", "", table.__description__, "",
                "| Column | Type | Meaning |", "|---|---|---|"]
        out += [f"| `{c.name}` | {c.kql_type.value} | {c.description} |" for c in table.__columns__.values()]
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


# ---------------------------------------------------------------------------
# CLI.md: commands and options come from cli.build_parser(); examples and notes from here.
CLI_NOTES: dict[str, tuple[str, list[str]]] = {
    "hunts": ("Each hunt's name, parameters (with defaults), description, tables and MITRE techniques.",
              ["cindertrace hunts"]),
    "show": ("Builds the query and prints its KQL; nothing runs. Use it to read what a hunt does, or to copy\n"
             "KQL into the Defender or Data Explorer portal.",
             ["cindertrace show bruteforce", "cindertrace show bruteforce -p threshold=5 -p lookback=3d",
              "cindertrace show malicious_hash_spread -p 'hashes=[\"<sha256>\",\"<sha256>\"]'",
              "cindertrace show examples/my_hunts.py:new_admin_logons --one-line"]),
    "check": ("Validates the query against the schema (unknown columns, wrong types, lint warnings) without\n"
              "running it. Exits with 1 if there are errors.",
              ["cindertrace check bruteforce", "cindertrace check my_hunts.py:suspicious_logons"]),
    "lab": ("Runs the query in the offline lab on fake Defender data. No network, no sign-in. The lab's\n"
            "clock is fixed at 2026-06-01 12:00 UTC, so with the same `--seed` every run gives the same\n"
            "rows and `ago()` means the same thing. `--save`/`--load` keep a lab between runs.",
            ["cindertrace lab bruteforce --scenario bruteforce",
             "cindertrace lab office_spawning_shell --scenario phishing --rows 1000",
             "cindertrace lab encoded_powershell --scenario phishing --save mylab",
             "cindertrace lab encoded_powershell --load mylab",
             "cindertrace lab bruteforce --sqlite lab.db --scenario bruteforce --csv out.csv",
             "cindertrace lab malicious_hash_spread -p 'hashes=[\"...\"]' --check SHA256=<sha256>",
             "cindertrace lab short_inbox_rules --scenario inbox_rule --pivots",
             "cindertrace lab short_inbox_rules --scenario inbox_rule --pivot accounts_from_ip --pivot sign_ins_by_user",
             "cindertrace lab password_spray --scenario password_spray --list"]),
    "run": ("Runs the query on a real service and shows the results. Query engines are read-only: control\n"
            "commands are refused before anything is sent.",
            ["cindertrace run bruteforce --engine adx",
             "cindertrace run bruteforce --engine defender --timespan 7d --csv out.csv",
             "cindertrace run who_had_attachment -p attachment=Invoice.docm --engine defender --pivot inbox_rules",
             "cindertrace run encoded_powershell --engine sentinel --workspace <workspace-id>",
             "cindertrace run my_hunts.py:new_admin_logons --engine defender --device"]),
    "login": ("Signs in once and caches the refresh token, so later commands don't open the browser.\n"
              "The token for each service is separate: log in per engine.",
              ["cindertrace login", "cindertrace login --engine adx --cluster $CINDERTRACE_ADX_CLUSTER",
               "cindertrace login --device"]),
    "logout": ("Deletes `~/.cindertrace/tokens.json`.", ["cindertrace logout"]),
    "schema tables": ("Lists the 23 built-in Defender tables with their column counts and descriptions.\n"
                      "Every column is in [SCHEMA.md](SCHEMA.md).", ["cindertrace schema tables"]),
    "schema pull": ("Runs `getschema` against Defender for each table and writes the columns to JSON.\n"
                    "Use it to catch schema changes in your tenant.",
                    ["cindertrace schema pull DeviceEvents DeviceLogonEvents -o tenant.json"]),
    "schema gen": ("Writes Python Table classes from a schema JSON file, to import in your hunts.",
                   ["cindertrace schema gen tenant.json -o tenant_tables.py"]),
    "adx upload": ("Generates fake Defender data with timestamps relative to now (so `ago()` works) and\n"
                   "uploads it as real tables in your test database, inside a `cindertrace` folder. It\n"
                   "replaces earlier uploads, and refuses to touch tables outside that folder.",
                   ["cindertrace adx upload --scenario phishing --scenario bruteforce",
                    "cindertrace adx upload --rows 5000 --days 14 --seed 3",
                    "cindertrace adx upload --tables DeviceLogonEvents DeviceInfo --scenario bruteforce"]),
    "adx tables": ("Lists the tables in the `cindertrace` folder.", ["cindertrace adx tables"]),
    "adx drop": ("Drops every table in the `cindertrace` folder, and nothing else.", ["cindertrace adx drop"]),
    "collect windows": ("Reads Windows event log channels on this computer into the `WindowsEvent` table of a local\n"
                        "lab store (`collected.db` unless you name one), then the lab runs hunts over them. Nothing is\n"
                        "installed and nothing on the computer changes: it runs the read-only PowerShell script that ships\n"
                        "with cindertrace, without a shell and with a time limit, and leaves the execution policy alone.\n"
                        "Events already stored are skipped. A channel that can't be read is reported after the others\n"
                        "are stored. [COLLECT.md](COLLECT.md) explains the script and its output.",
                        ["cindertrace collect windows --channel Security --channel System --since 1d",
                         "cindertrace collect windows --channel Security --event-id 4624 --event-id 4625 --since 12h",
                         "cindertrace collect windows --channel Microsoft-Windows-Sysmon/Operational --since 2h --dry-run",
                         "cindertrace collect windows --from-file events.jsonl --sqlite collected.db",
                         "cindertrace lab examples/windows_hunts.py:failed_logons --sqlite collected.db"]),
    "collect linux": ("Reads this Linux computer's logs into the `Syslog` table and its running processes into\n"
                      "`DeviceProcessEvents`, in a local lab store (`collected.db` unless you name one). Logs come from\n"
                      "the journal, or from syslog text files when there is no `journalctl`. Nothing is installed and\n"
                      "nothing on the computer changes: it runs the read-only shell script that ships with cindertrace\n"
                      "with `/bin/sh`, without a shell command line, with a fixed PATH and a time limit. Rows already\n"
                      "stored are skipped. A source that can't be read is reported after the others are stored.\n"
                      "[COLLECT.md](COLLECT.md) explains the script and its output.",
                      ["cindertrace collect linux --since 1d",
                       "cindertrace collect linux --since 12h --identifier sshd --identifier sudo --priority warning",
                       "sudo cindertrace collect linux --logs files --log-file /var/log/auth.log --no-processes",
                       "cindertrace collect linux --since 2h --dry-run",
                       "cindertrace collect linux --from-file host.jsonl --sqlite collected.db",
                       "cindertrace lab examples/unix_hunts.py:ssh_failed_logons --sqlite collected.db"]),
    "collect macos": ("Reads this Mac's unified log into the `Syslog` table and its running processes into\n"
                      "`DeviceProcessEvents`, like `collect linux`. The unified log is large, so the default window\n"
                      "is one hour and Info and Debug entries are left out unless you ask for them; `--subsystem`\n"
                      "and `--process` narrow it further.",
                      ["cindertrace collect macos --since 1h",
                       "cindertrace collect macos --since 6h --subsystem com.apple.TCC --subsystem com.apple.xpc.launchd",
                       "cindertrace collect macos --since 30m --process sshd --process sudo --info",
                       "cindertrace collect macos --no-logs",
                       "cindertrace lab examples/unix_hunts.py:running_from_temp --sqlite collected.db"]),
    "csv": ("Shows which table column each CSV header maps to (matched ignoring case and punctuation),\n"
            "which headers are ignored, and which table columns would stay empty. Nothing is loaded; use\n"
            "`CsvMapping` in Python to rename or convert columns, then `LabStore.load_csv`.",
            ["cindertrace csv DeviceLogonEvents exported_logons.csv"]),
    "env export": ("Prints a settings file as commands for your shell, with every value quoted so nothing in\n"
                   "it runs. Load the output into the current terminal as shown. A file that holds a secret\n"
                   "(a name ending in SECRET, PASSWORD or _TOKEN) is refused.",
                   ["eval \"$(cindertrace env export .env)\"",
                    "cindertrace env export .env.work --shell pwsh | Out-String | Invoke-Expression"]),
    "env check": ("Lists every setting cindertrace reads, and any extra name in the file, with where its value\n"
                  "comes from: `environment`, `file` (only the file has it), `environment (file differs)` or\n"
                  "`not set`. Values are never printed, so the output is safe to paste.",
                  ["cindertrace env check", "cindertrace env check .env.work"]),
}

CLI_INTRO = """
# cindertrace command reference

Version {version}. The command list and options are generated from the CLI itself by
`scripts/make_reference.py`; the examples and notes are maintained there too.

```
cindertrace <command> [options]
python -m cindertrace <command> [options]     # the same, without the console script
```

`cindertrace --version` prints the version; `cindertrace <command> --help` prints the options below.

## Targets: what you can run

`show`, `check`, `lab` and `run` take a **target**, one of:

| Target | Example | Meaning |
|---|---|---|
| a hunt name | `bruteforce` | a built-in hunt (`cindertrace hunts` lists them) |
| `file.py:name` | `my_hunts.py:new_admin_logons` | a function or query in your own file |
| `package.module:name` | `myteam.hunts:lateral_movement` | the same, from an installed module |

If the target is a function, it is called with the `-p` parameters; if it is a query, it is used as is.
`-p name=value` can repeat. Values are read as JSON when they parse (`-p threshold=5` is a number,
`-p 'hashes=["a","b"]'` a list) and as plain text otherwise (`-p lookback=3d`). A hunt says which
parameters it needs if you leave one out.

## Commands

| Command | What it does |
|---|---|
{summary}
"""

CLI_ENV = """
## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `CINDERTRACE_TENANT_ID` | sign-in | directory (tenant) ID, or `organizations` / `common` |
| `CINDERTRACE_CLIENT_ID` | sign-in | the app registration's client ID |
| `CINDERTRACE_CLIENT_SECRET` | sign-in | app-only sign-in with a secret (never put it on the command line) |
| `CINDERTRACE_TOKEN_CACHE` | sign-in | `off` to keep no tokens on disk |
| `CINDERTRACE_ENV_FILE` | every command | settings file to load first, as if `--env-file` were given |
| `CINDERTRACE_ERROR_LOG` | every command | append each error to this file as one JSON line (time, version, code, message, hint, query, details) |
| `CINDERTRACE_ADX_CLUSTER` | `run`, `login`, `adx` | Data Explorer cluster URL |
| `CINDERTRACE_ADX_DATABASE` | `run`, `adx` | Data Explorer database name |
| `CINDERTRACE_COLORS` | output | colour palette: `TrueColor` (default), `StandardColor`, `PaletteColor` |
| `NO_COLOR` / `FORCE_COLOR` | output | turn colours off / on regardless of the terminal |
| `CINDERTRACE_ADX_ALLOW_WRITE` | tests | `1` lets the integration tests upload tables |
| `CINDERTRACE_DEFENDER` | tests | `1` runs the live-tenant integration tests |
| `CINDERTRACE_AUTH` | tests | `device` makes the integration tests sign in with a device code |

`AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` work when the `CINDERTRACE_` ones
aren't set. Keep the others in a `.env` file (git ignores it) and load it with `--env-file .env`, or
into the terminal with `eval "$(cindertrace env export .env)"` (bash, zsh) or
`cindertrace env export .env --shell pwsh | Out-String | Invoke-Expression` (PowerShell). A variable
already set in the terminal wins over the file. A secret never goes in the file.

## Exit codes

`0` success; `1` validation errors (`check`), a failed run, or any cindertrace error (printed as
`Error:` and `Hint:` lines, without a traceback); `2` bad command-line arguments.

## Scripts in the repository

| Script | What it is |
|---|---|
| `examples/quickstart.py` | Query-building examples (extend, let, join, datatable…) and a lab run. `python examples/quickstart.py` |
| `examples/my_hunts.py` | How to write your own hunts and a custom table, with tests. Use with `cindertrace show/lab examples/my_hunts.py:<name>`; `pytest examples/my_hunts.py` |
| `examples/tenant.py` | Against a live tenant: hunts, IOC checks, a baseline comparison, a snapshot into the lab. Needs the sign-in variables |
| `scripts/make_reference.py` | Regenerates `docs/API.md`, `docs/SCHEMA.md` and this file. `--check` fails if they are out of date |

Files named `play*.py` in the repository root are ignored by git: use that name for personal scratch
scripts, and they never get committed.
"""


def _cli_rows(parser) -> list[tuple[str, "object", str]]:
    """(path, parser, help) for every leaf command."""
    import argparse

    out = []

    def walk(p, path, help_):
        subs = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
        if not subs:
            out.append((path, p, help_))
            return
        helps = {c.dest: c.help for c in subs[0]._choices_actions}
        for name, child in subs[0].choices.items():
            walk(child, f"{path} {name}".strip(), helps.get(name, ""))

    walk(parser, "", "")
    return out


def build_cli() -> str:
    import argparse

    from cindertrace.cli import build_parser

    parser = build_parser()
    rows = _cli_rows(parser)
    summary = "\n".join(f"| [`{path}`](#cindertrace-{anchor(path).replace(' ', '-')}) | {help_} |" for path, _, help_ in rows)
    out = [textwrap.dedent(CLI_INTRO).strip().format(version=cindertrace.__version__, summary=summary), ""]
    for path, sp, help_ in rows:
        note, examples = CLI_NOTES.get(path, ("", []))
        usage = " ".join(sp.format_usage().split())
        usage = usage.removeprefix("usage: ")
        out += [f"### `cindertrace {path}`", "", (help_[0].upper() + help_[1:] + ".") if help_ else "", "",
                note, "", "```", usage, "```", ""]
        opts = [a for a in sp._actions if not isinstance(a, argparse._HelpAction)]
        if opts:
            out += ["| Option | Meaning |", "|---|---|"]
            for a in opts:
                if a.option_strings:
                    flags = ", ".join(a.option_strings)
                    if a.nargs != 0:
                        flags += f" {a.metavar or a.dest.upper()}" if not a.choices else " {" + ",".join(a.choices) + "}"
                else:
                    flags = a.metavar or a.dest
                    if a.nargs in ("+", "*"):
                        flags += " …"
                extra = []
                if a.required and a.option_strings:
                    extra.append("required")
                if isinstance(a, argparse._AppendAction):
                    extra.append("repeatable")
                meaning = (a.help or "").replace("|", "\\|")
                if extra:
                    meaning += f" ({', '.join(extra)})"
                out.append(f"| `{flags}` | {meaning} |")
            out.append("")
        if examples:
            out += ["Examples:", "", "```bash", *examples, "```", ""]
    out.append(textwrap.dedent(CLI_ENV).strip())
    return "\n".join(_tidy(out)).rstrip("\n") + "\n"


def _tidy(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in "\n".join(lines).split("\n"):
        if not line.strip() and out and not out[-1].strip():
            continue
        out.append(line.rstrip())
    return out


def main() -> int:
    files = {DOCS / "API.md": themed("docs/API.md", build_api()),
             DOCS / "SCHEMA.md": themed("docs/SCHEMA.md", build_schema()),
             DOCS / "CLI.md": themed("docs/CLI.md", build_cli())}
    if "--check" in sys.argv:
        stale = [p.name for p, text in files.items() if not p.exists() or p.read_text() != text]
        if stale:
            print("Out of date: " + ", ".join(stale) + ". Run: python scripts/make_reference.py")
            return 1
        print("Reference docs are up to date.")
        return 0
    for path, text in files.items():
        path.write_text(text)
        print(f"wrote {path.relative_to(ROOT)} ({text.count(chr(10))} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
