# CLAUDE.md

Guidance for Claude Code (and any other contributor) working in this repository.

cindertrace writes KQL threat hunts in Python: typed Defender tables, pipe-style query building that
compiles to KQL, a validator, an offline lab that runs queries with Kusto's rules, and read-only
engines for Defender XDR, Sentinel / Log Analytics and Azure Data Explorer. The full project reference
is [docs/REFERENCE.md](docs/REFERENCE.md); section 13 lists the conventions this file expands on.

## Commands

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'

# the pre-push check: the same steps CI runs on Python 3.10–3.14
python -m pyflakes src tests examples scripts && pytest && python scripts/make_reference.py --check

pytest tests/test_lab.py -k make_series      # one file or one test while iterating
python scripts/make_reference.py             # regenerate docs/API.md, CLI.md, SCHEMA.md
python -m build && twine check --strict dist/*   # the package builds and its README renders on PyPI
```

Integration tests skip unless their settings are present (see [docs/TESTING.md](docs/TESTING.md)):

| Stage | Command |
|---|---|
| Azure Data Explorer parity (read-only) | `pytest tests/integration -m adx -v` |
| Every hunt, cluster vs lab (uploads data) | `CINDERTRACE_ADX_ALLOW_WRITE=1 pytest tests/integration -m adx -k hunts -v` |
| Live Defender tenant (read-only) | `CINDERTRACE_DEFENDER=1 pytest tests/integration -m tenant -v -rs` |

## Layout

| Path | What it holds |
|---|---|
| `src/cindertrace/expr.py`, `literals.py`, `kqltypes.py` | the expression tree, escaped literals, KQL types, column naming (`infer_name`) |
| `table.py`, `query.py`, `operators.py`, `functions.py`, `chain.py` | tables as classes, the query tree, tabular operators, `F.*`, method chaining |
| `known_functions.py` | every function name KQL has, for the validator's "did you mean" |
| `validate.py` | column tracking through every step; errors stop a query from being sent |
| `engine/base.py` | shared engine path: validate, render, refuse control commands, convert results |
| `engine/defender.py`, `engine/azure.py` | Defender (Graph `runHuntingQuery`), Log Analytics, Data Explorer over REST |
| `engine/local.py`, `engine/lab_functions.py` | the lab interpreter and its scalar functions |
| `engine/kusto_loader.py` | the only code that writes anywhere: fake data into a `cindertrace` folder in ADX |
| `auth.py` | Entra sign-in (browser + PKCE, device code, client secret) and the token cache |
| `errors.py` | `CinderException` and its tree; `error_from_response` turns engine HTTP errors into specific classes |
| `envfile.py` | `.env` parsing, `load_env`, shell export; refuses secrets in files |
| `collect/` | on-demand host collection: `windows.py` + `collect_windows.ps1` (`collect_windows_remote.ps1` sends it to another computer), `unix.py` + `collect_unix.sh` (Linux and macOS), `_runner.py` (start without a shell, time limit, read lines) |
| `lab/` | `LabStore`, SQLite store, CSV mapping, fake data, planted attack scenarios |
| `hearth.py`, `results.py`, `console/` | Hearth tables, `ResultSet`, terminal output |
| `schema/data/defender.json` | the bundled schema; `schema/defender.py` is generated from it |
| `hunts/` | the hunt library (`@hunt` registry), by area: attachment, email, mailbox, endpoint, identity; `_pivot.py` fills one hunt from another's results (`@hunt(takes=...)`) |
| `cli.py` | the `cindertrace` command |
| `scripts/make_reference.py` | generates the reference docs |
| `tests/test_kusto_answers.py` | answers recorded from real Kusto, so the lab is checked offline |

## Rules

**No runtime dependencies.** The package uses the standard library only, sign-in included, and
`dependencies = []` stays empty. Test and build tools belong in the `dev` extra.

**Engines are read-only.** Every engine validates before sending and refuses anything starting with `.`
(control commands). Don't add a write path to an engine. Writing lives only in `KustoLoader`, only inside
its own `cindertrace` folder, and never touches a table it didn't create.

**Collectors only read, and their scripts are code.** `cindertrace collect` installs nothing on a host
and its scripts never write, clear or configure anything. A collector script gets the same care as the
package: strict mode, every argument checked again inside the script, no command text built from
strings (programs start from an argument list, never through a shell), a time limit, no execution-policy
bypass, and tests (the PowerShell ones run under `pwsh` with a stand-in `Get-WinEvent`; the shell one under
every POSIX shell and awk found, with stand-in reading commands). Every line a script passes on from a reading
command is escaped as JSON text, so log contents can never look like a record. Collected host
logs are work data: they stay in local, git-ignored stores.

**Errors explain themselves.** Everything raised is a `CinderException` subclass from `errors.py`,
with a stable `code` and a `hint` that says what to try next. Give a new kind of failure its own
subclass rather than a bare `EngineError`. Messages and `details` never carry result rows or secrets;
settings-file errors name the file, line and variable, never the value.

**The lab follows Kusto.** When the lab and a real cluster or tenant disagree, the real engine is right.
Fix the lab, then record the real answer as an offline test in `tests/test_kusto_answers.py`. Known
behaviours to keep: a missing string is `""` (strings are never null), `dcount` and `make_set` keep `""`,
computed `by` keys are named `Column1` (only `bin`-style rounding keeps the name), parenthesised union
legs are `union_argN`, `partition` drops null keys. Anything the lab can't run raises
`LabUnsupportedError` naming the missing piece; it never guesses.

**The tree is the single source.** Operators add nodes; the renderer, validator and lab all read the same
tree. A new operator or function needs rendering, validation (what columns come out) and, where
possible, lab support, each with tests. Raw text (`q | "..."`) is the escape hatch, not a feature path.

**The pipe style comes first.** `Table | where(...) | summarize(...)` is the primary form; method chaining
mirrors it. Expressions raise if Python treats them as a bool: conditions combine with `&`, `|`, `~`
(comparisons in parentheses) or as comma-separated arguments to `where`. Keyword names become
PascalCase (`failures=` gives `Failures`); `.alias()` keeps a name exactly. `join` defaults to
`kind="inner"`.

**Generated files.** `docs/API.md`, `docs/CLI.md` and `docs/SCHEMA.md` come from the code, and
`schema/defender.py` comes from `defender.json`. Edit the source (docstrings, CLI help, the JSON), then
regenerate. `tests/test_docs.py` fails if they drift or if a link between docs breaks. Every public class,
function, method and CLI option has a description.

**The schema follows a live tenant.** Defender advanced hunting is the reference, not the shared docs
pages, which also list Sentinel-only columns (`TenantId`, `TimeGenerated`, `SourceSystem`, `Type`).
Column names are case-sensitive; use the tenant's spelling. Preview tables (such as `AgentsInfo`) may
drift and are reported, not failed.

**Python 3.10 to 3.14.** CI tests all five. Don't rely on 3.11+ behaviour: no `tomllib` in the package or
tests, and parse dates through the package's own parser (3.10's `fromisoformat` is strict).

**Naming.** Code, docs, docstrings and comments describe cindertrace on its own terms. Don't name other
libraries, frameworks or projects as comparisons or inspiration. Microsoft and Azure service names are
fine where the connectors need them. Results are a `Hearth`, not a "DataFrame".

**Secrets and data stay out of git.** Settings go in environment variables or a git-ignored `.env` /
`.env.work` (loaded with `--env-file` or `load_env`); a client secret only ever in the environment. Lab folders, `*.db`, `*.csv` and `play*.py`
scratch scripts are ignored by `.gitignore`. Integration tests print only counts, table names and column
names, never row contents; keep it that way. Never put real tenant output (users, devices, IPs, IDs) in
code, tests, docs or commit messages. Examples use the fake lab data.

**Versions and releases.** The version lives in `pyproject.toml` and `src/cindertrace/__init__.py`
(a test checks they match). Notable changes go under `## Unreleased` in `CHANGELOG.md`. Pushing a
`vX.Y.Z` tag publishes to PyPI through `release.yml`; see [docs/RELEASING.md](docs/RELEASING.md).
