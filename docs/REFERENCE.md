<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/reference.svg" alt="cindertrace: How it works" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# cindertrace project reference

How cindertrace works and how to use it: the ideas behind it, the lab, how it talks to Azure,
the Kusto behaviours it copies, common workflows, and the project's conventions.

The other documents go into detail:

| Document | Contents |
|---|---|
| [CLI.md](CLI.md) | every `cindertrace` command and option, environment variables, scripts |
| [API.md](API.md) | every class, function and method |
| [SCHEMA.md](SCHEMA.md) | every Defender table and column |
| [TESTING.md](TESTING.md) | testing offline, on a free Azure cluster, and on a live tenant |
| [RELEASING.md](RELEASING.md) | publishing to PyPI |

## Contents

1. [What cindertrace is](#1-what-cindertrace-is)
2. [Install and set up](#2-install-and-set-up)
3. [How a hunt is built](#3-how-a-hunt-is-built)
4. [Naming rules](#4-naming-rules)
5. [Checking queries](#5-checking-queries)
6. [Running queries: engines](#6-running-queries-engines)
7. [Results and Hearth](#7-results-and-hearth)
8. [The lab](#8-the-lab)
9. [Azure: sign-in, clusters and tenants](#9-azure-sign-in-clusters-and-tenants)
10. [Kusto behaviours the lab copies](#10-kusto-behaviours-the-lab-copies)
11. [Workflows](#11-workflows)
12. [Testing](#12-testing)
13. [Project conventions](#13-project-conventions)
14. [Glossary](#14-glossary)

---

## 1. What cindertrace is

A Python library and command for writing KQL threat hunts as Python code, checking them before they
run, and running them in three places with the same answers:

- **the offline lab**: fake Defender data with planted attacks, on your machine
- **Azure Data Explorer**: a real Kusto cluster, such as the free personal one
- **your tenant**: Microsoft Defender XDR advanced hunting, or a Sentinel / Log Analytics workspace

```python
from cindertrace import F, col, summarize, top, where
from cindertrace.schema.defender import DeviceLogonEvents as Logon

failures = (Logon
            | where(Logon.Timestamp > F.ago("7d"), Logon.ActionType == "LogonFailed")
            | summarize(failures=F.count(), sources=F.dcount(Logon.RemoteIP), by=Logon.AccountName)
            | top(10, col("Failures")))

print(failures.kql())
```

```kql
DeviceLogonEvents
| where Timestamp > ago(7d) and ActionType == "LogonFailed"
| summarize Failures = count(), Sources = dcount(RemoteIP) by AccountName
| top 10 by Failures desc
```

**Design goals**

- **Python first, KQL underneath.** Every query becomes ordinary KQL you can read (`.kql()`), copy into
  a portal, or keep in a ticket.
- **Mistakes caught early.** Columns are tracked through every step, so a wrong name stops the query
  before it reaches a service.
- **One set of answers.** The lab copies Kusto's rules, and the integration tests compare the lab
  with a real cluster so the two stay in step.
- **No dependencies.** Only the Python standard library (3.10+), including sign-in and the REST calls.
- **Read-only by default.** Query engines refuse control commands; only the test-data uploader
  writes, and only into its own folder.

## 2. Install and set up

```bash
git clone https://github.com/EthicSyber/cindertrace.git
cd cindertrace
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'          # the dev extra adds pytest, pyflakes and build
pytest                           # offline tests; the integration tests show as skipped
cindertrace --version
```

`-e` (editable) means changes to the source take effect without reinstalling. Import the package as
`cindertrace`, not through a path like `src.cindertrace`; that would load a second copy and table
classes from the two copies wouldn't match.

**Settings for Azure** go in environment variables, never in the code or the repository. A `.env`
file in the project root (git ignores it) keeps them together:

```bash
CINDERTRACE_TENANT_ID=organizations
CINDERTRACE_CLIENT_ID=<app id>
CINDERTRACE_ADX_CLUSTER=https://<name>.<region>.kusto.windows.net
CINDERTRACE_ADX_DATABASE=<database>
```

Load it for one command with `--env-file .env`, or into the current terminal, once per window:

```bash
eval "$(cindertrace env export .env)"                                    # bash, zsh
cindertrace env export .env --shell pwsh | Out-String | Invoke-Expression  # PowerShell
```

A variable already set in the terminal wins over the file, and a file holding a secret is refused.
`cindertrace env check .env` shows where each setting comes from, without values. The full list of
variables is in [CLI.md](CLI.md#environment-variables); `load_env(".env")` does the same from Python.

## 3. How a hunt is built

### Tables and columns

Tables are classes and columns are attributes. The 23 Defender Advanced Hunting tables are in
`cindertrace.schema.defender`:

```python
from cindertrace.schema.defender import DeviceProcessEvents as Proc

Proc.FileName            # a column
Proc.schema()            # {column name: KqlType}
```

A short alias (`Proc`, `Logon`, `Net`) keeps queries readable. For a column you create along the way,
refer to it by name with `col("Failures")`. To add your own table, such as a Sentinel table:

```python
from cindertrace import Column, Table

class SigninLogs(Table):
    TimeGenerated = Column("datetime")
    UserPrincipalName = Column("string")
    ResultType = Column("string")
```

### Conditions

Comparisons and methods on columns build conditions:

```python
Proc.FileName == "powershell.exe"            # exact, case matters
Proc.FileName.ieq("powershell.exe")          # =~ , case ignored
Proc.ProcessCommandLine.contains("-enc")     # substring anywhere
Proc.ProcessCommandLine.has("IEX")           # whole term (faster: uses the term index)
Proc.FileName.in_ci(["cmd.exe", "pwsh.exe"]) # in~
```

Combine them with `&` (and), `|` (or) and `~` (not), or pass several to one `where(...)`, which joins
them with `and`. Python's own `and`, `or` and `not` don't work: Python would have to decide true or
false before any data exists, so cindertrace raises an error instead. Because `&` and `|` bind more
tightly than `==` in Python, put brackets around comparisons you combine:

```python
where((Proc.FileName == "x") & (Proc.AccountName == "y"))   # right
where(Proc.FileName == "x", Proc.AccountName == "y")        # also right, and simpler
```

### Operators and pipes

Each KQL operator is a function you pipe into. The pipe starts from a table class:

```python
from cindertrace import F, col, project, sort, summarize, where

q = (Proc
     | where(Proc.Timestamp > F.ago("7d"), Proc.InitiatingProcessFileName.ieq("winword.exe"))
     | project(Proc.Timestamp, Proc.DeviceName, Proc.FileName, Proc.ProcessCommandLine)
     | sort(Proc.Timestamp))
```

The same query can be written with methods, `Proc.where(...).project(...)`; both build the same
thing. Queries are immutable: `q | take(5)` returns a new query and leaves `q` as it was, so you can
build variations from a common start.

Aggregation functions live in the `F` namespace (`F.count()`, `F.dcount(...)`, `F.make_set(...)`).
Any KQL function works through `F`, even ones without their own wrapper:
`F.series_decompose_anomalies(x)` renders as written.

### Several steps of aggregation

Each `summarize` works on the previous step's output. The `by` decides what one row of the result
is, and every aggregation is calculated from the events in that row's group:

```python
(Logon
 | where(Logon.ActionType == "LogonFailed")
 | summarize(failures=F.count(), by=[Logon.DeviceName, Logon.AccountName])   # one row per account
 | summarize(accounts=F.dcount(col("AccountName")),                           # then one per device
             total=F.sum(col("Failures")), busiest=F.max(col("Failures")),
             by=col("DeviceName")))
```

Maths on aggregations works inside `summarize`, such as a time span:
`span=F.max(Logon.Timestamp) - F.min(Logon.Timestamp)`.

### Joins, unions and lets

```python
from cindertrace import join, union, let

wins = Logon | where(Logon.ActionType == "LogonSuccess") | project(Logon.DeviceName, Logon.AccountName)
fails | join(wins, on=[Logon.DeviceName, Logon.AccountName], kind="inner")

union(emailed, on_disk) | sort(col("Timestamp").asc())

hashes = let("BadHashes", ["<sha256>", "<sha256>"])
Proc | where(Proc.SHA256.in_(hashes))
```

- **`join` defaults to `kind="inner"`**, not KQL's `innerunique`, which silently keeps only one row per
  key from the left side. Pass `kind=None` for KQL's default.
- **Columns with the same name on both sides** of a join: the right side's copy gets a `1` suffix
  (`DeviceName1`).
- **`let` values are hoisted:** each is written once at the top of the KQL, in dependency order, even
  when used several times.

### Hunts

A hunt is a function that returns a query, registered with `@hunt` so the CLI and tests can find it:

```python
from cindertrace.hunts import hunt

@hunt(tables=["DeviceLogonEvents"], mitre=["T1110"])
def failed_logon_burst(threshold: int = 20, lookback: str = "1d"):
    """Accounts with many failed logons from one IP."""
    return (Logon
            | where(Logon.Timestamp > F.ago(lookback), Logon.ActionType == "LogonFailed")
            | summarize(failures=F.count(), by=[Logon.AccountName, Logon.RemoteIP])
            | where(col("Failures") >= threshold))
```

Run it with `cindertrace lab my_hunts.py:failed_logon_burst -p threshold=10`. The 28 built-in hunts
are listed by `cindertrace hunts` and in [API.md](API.md#built-in-hunts).

Add `takes=("users", "upn")` to `@hunt` and other hunts' results can pivot to it: see
[Pivoting](COOKBOOK.md#pivoting).

## 4. Naming rules

| You write | Column name | Why |
|---|---|---|
| `failures=F.count()` | `Failures` | keyword names become PascalCase |
| `first_seen=F.min(...)` | `FirstSeen` | the same |
| `F.count().alias("failures")` | `failures` | `.alias()` keeps a name exactly |
| `F.count()` (unnamed) | `count_` | Kusto's own naming |
| `F.dcount(T.User)` | `dcount_User` | Kusto's own naming |
| `by=F.bin(T.Timestamp, "1h")` | `Timestamp` | rounding with `bin` keeps the column's name |
| `by=F.tolower(T.User)` | `Column1` | other computed keys get `Column1`, `Column2`… |
| `first=`, `last=` | `['First']` in KQL | names that clash with KQL keywords are quoted automatically |

A keyword name with a leading or trailing underscore (`where_=`) is kept as written. To find a column
you created, use its final name: `col("Failures")`.

## 5. Checking queries

Before anything runs, the validator follows the columns through every step:

```python
report = q.validate()
report.ok          # False if there are errors
print(report)      # errors and warnings, with the step they happen at
```

- **Errors** (the query is not sent): a column that doesn't exist at that point (misspelt, or dropped
  by an earlier `project`), something in `summarize` that isn't an aggregation (a plain column
  belongs in `by=`), `render` anywhere but last, and a function name that looks misspelled:
  `F.tolowr(...)` gives "Did you mean tolower?". If the name is right, such as a saved function of your
  own, write the call as text: `F.raw("tolowr(AccountName)")`.
- **Warnings** (the query still runs): habits worth fixing, such as having no time filter, in which
  case Defender searches the last 30 days, and function names that resemble nothing in KQL. Ignore that
  one for a function saved in your own workspace.

`cindertrace check <target>` does the same from the command line and exits with 1 on errors.
Engines validate automatically, so a mistyped column or function never costs a round trip. They act on
errors only: run `check` or `validate()` to see warnings.

## 6. Running queries: engines

| Engine | Runs on | Typical use |
|---|---|---|
| `LabEngine(store)` | your machine | developing and testing hunts; offline analysis |
| `KustoEngine(cluster, database, credential)` | Azure Data Explorer | the free cluster with uploaded fake data |
| `DefenderEngine(credential)` | Defender XDR advanced hunting (Microsoft Graph) | real hunting in your tenant |
| `LogAnalyticsEngine(workspace_id, credential)` | Sentinel / Log Analytics | Sentinel tables |

```python
rs = engine.execute(q)     # or q.run(engine)
```

The cloud engines use REST with the standard library, retry when the service asks them to slow down
(HTTP 429), and refuse anything starting with `.` (a control command). Results always come back as a
`ResultSet`.

### When something fails

Everything cindertrace raises is a `CinderException`, with the same fields on every error: `message`,
`hint` (what to try next), `code` (a short name to match on), `query` (the KQL, when there is one),
`details` and `to_dict()` for logs. Catch the base class, or one branch:

```python
from cindertrace import CinderException, QueryRejectedError, LimitExceededError

try:
    rs = engine.execute(q, timespan="7d")
except QueryRejectedError as e:      # a syntax or semantic error; str(e) marks the spot with ^
    print(e)
except LimitExceededError as e:      # e.limit: result_size, memory, timeout, quota, ...
    print(e.limit, e.hint)
```

| Error | When |
|---|---|
| `QueryBuildError` | a value or argument doesn't fit while building the query |
| `QueryValidationError` | the validator found errors, so nothing was sent; `issues` lists them by step |
| `LabUnsupportedError` | the lab doesn't run this piece yet; a real engine may |
| `AuthError` | sign-in failed |
| `PermissionDeniedError` | signed in, but not allowed (HTTP 401 or 403) |
| `QueryRejectedError` | the engine couldn't parse or resolve the query; `line` and `position` say where |
| `ThrottledError` | still HTTP 429 after every retry; `retry_after` in seconds |
| `LimitExceededError` | a result-size, memory or time limit, or a quota that takes more than two minutes to reset |
| `ControlCommandRefusedError` | the text starts with `.`; cindertrace only sends read queries |
| `EngineUnavailableError` | network failure, timeout or a 5xx from the service |
| `EnvFileError`, `SecretInEnvFileError` | a settings file can't be read, or holds a secret |

All engine errors are also `EngineError`. The command line prints an error as `Error:` and `Hint:`
lines, then a dim summary line to search for (`[query_rejected engine=loganalytics status=400
server_code=SYN0002 line=2 position=3]`, also `e.summary()`), and exits with 1. Set
`CINDERTRACE_ERROR_LOG=errors.jsonl` to keep every error as a JSON line (time, version, `to_dict()`)
for later; it holds query text but never result rows or secrets, and git ignores `*.jsonl`. The 0.1 names (`KqlError`, `KqlValueError`, `KqlSchemaError`,
`KqlLengthMismatchError`, `KqlUnevenArgumentError`) still work with a deprecation warning until 0.3.

## 7. Results and Hearth

A `ResultSet` holds the rows as dicts with Python values: datetimes, timedeltas, numbers, and lists
or dicts for `dynamic` columns.

```python
rs.show()                                   # a table in the terminal
rs.show(vertical=True, skip_empty=True)     # one "Column : value" block per row, for wide results
rs.rows[0]                                  # one row as a dict
rs["DeviceName"]                            # one column
rs.first(), rs.scalar()                     # the first row; the single value of a 1x1 result
rs.to_csv("out.csv"); rs.to_json("out.json")
rs.check("SHA256", iocs).show()             # which indicators appear
rs.compare(baseline, key="DeviceName")      # what was added, removed or changed
```

**The terminal is narrow.** A table with many columns squeezes each column to a few characters, so
`project` the columns you need, or use the vertical view.

A `ResultSet` is a **Hearth**, cindertrace's table class for analysis in Python:

```python
h = rs                                         # or store.hearth("DeviceLogonEvents")
failed = h[h["ActionType"] == "LogonFailed"]   # filter with a mask
failed.groupby("AccountName", "RemoteIP").size().sort_values("count", ascending=False).head(5).show()
failed.value_counts("LogonType").show()
failed.pivot_table(index="DeviceName", columns="LogonType", aggfunc="count", fill_value=0).show()
h.groupby("RemoteIP").agg(failures=("AccountName", "count"), accounts=("AccountName", "nunique"))
```

cindertrace operators also pipe straight into a Hearth (`h | where(...) | summarize(...)`) and run
with the lab's Kusto rules. A good split: filter with KQL where the data is, then explore what came
back with Hearth. The full method list is in [API.md](API.md#11-hearth-analysis-in-python).

## 8. The lab

The lab runs queries on your machine with Kusto's rules. It has two parts: a **store** holding tables
and an **engine** that interprets queries.

### Data

```python
import datetime as dt
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce, plant_phishing_attachment

store = LabStore.fake(rows=1000, seed=7, days=5, now=dt.datetime.now(dt.timezone.utc))
phish = plant_phishing_attachment(store)
brute = plant_bruteforce(store)
print(phish)                                  # what was planted: IOCs, victims, rows per table
rs = LabEngine(store).execute(q)
```

- **Fake data.** Every Defender table is filled from one shared set of users, devices, files and
  emails, so joins across tables match. The same `seed` gives the same data.
- **Time.** `now` is the store's clock, so `ago()` is measured from it. `LabStore.fake()` without
  `now` uses 2026-06-01 12:00 UTC, which keeps tests repeatable. Pass the real time, as above, when
  the data is going to Azure.
- **Planted scenarios.** Each plant returns a `Scenario` with its IOCs and victims, so tests can
  check that a hunt finds them:

| Scenario | What happens |
|---|---|
| `plant_phishing_attachment` | `Invoice_88213.docm` from `billing@invoices-fabrikarn.com` reaches 3 people; one opens it; Word starts a hidden, encoded PowerShell, which connects to `185.220.101.47` |
| `plant_bruteforce` | 25 failed logons for `administrator` on a server from `203.0.113.77` within a few minutes, then a success |
| `plant_inbox_rule` | a sign-in to a mailbox from `198.51.100.23`, then two inbox rules named `.` and `..` that hide mail, one recorded the way Outlook on the web does and one the way desktop Outlook does |
| `plant_password_spray` | `192.0.2.66` tries 12 Entra accounts; one password is right but MFA stops it, another account lets it in, and that mailbox is set to forward to an outside address |

The background data is random. Generic hunts therefore also find noise, which is realistic practice
in telling an attack from everyday activity.

### Where data can come from

| Source | How |
|---|---|
| fake data | `LabStore.fake(...)` |
| your own rows | `store.add_table("MyTable", {"A": "string", "N": "long"}, rows)` |
| a CSV | `store.load_csv("DeviceLogonEvents", "export.csv", mapping=CsvMapping(...))`; preview with `cindertrace csv` |
| a real service | `store.snapshot(engine, query, name="DeviceLogonEvents")` |
| a saved lab | `LabStore.load("folder")`, after `store.save("folder")` |
| a view | `store.create_view("Failures", query)`: a named table computed from a query |
| externaldata | `store.register_external(url, rows_or_path)` |

Set `store.now` before saving a snapshot, so `ago()` keeps meaning "before the pull" when you come
back to it later.

### SQLite

`SqliteStore("lab.db")` is the same lab kept in a SQLite file, for data too big to hold comfortably
in memory. The first `where` filters run inside SQLite when that gives exactly Kusto's answer, and
the rest runs in Python; `LabEngine(store).explain(q)` shows what was pushed down. `map_table` exposes
SQL tables you already have, read-only, and `sql()` runs SQL directly.

### Coverage

The lab runs every operator cindertrace wraps, about 200 scalar functions, every aggregation but `buildschema` and the
window functions; [API.md Appendix A](API.md#appendix-a-what-the-lab-engine-runs) lists them. A
function it can't run raises `LabUnsupportedError`, and that function still works on the real
engines. The `series_*` anomaly functions are approximations.

## 9. Azure: sign-in, clusters and tenants

### Sign-in

cindertrace signs in to Microsoft Entra ID itself, with no extra packages:

| Method | When | How |
|---|---|---|
| browser (default on a desktop) | you, interactively | opens the sign-in page; a local page receives the answer |
| device code (`--device`) | over SSH, no browser | prints a code to enter at microsoft.com/devicelogin |
| client secret | unattended jobs | set `CINDERTRACE_CLIENT_SECRET` (environment only, never the command line) |

`cindertrace login` signs in once; tokens refresh on their own after that. Refresh tokens are kept in
`~/.cindertrace/tokens.json`, readable only by you. `cindertrace logout` deletes them, and
`CINDERTRACE_TOKEN_CACHE=off` keeps nothing on disk.

Which app to sign in through:

- **Free Data Explorer cluster:** no app registration needed. Use tenant `organizations` and the
  public client ID of Microsoft's own Kusto tools (see [SETUP.md, path A](SETUP.md#4-path-a-a-free-azure-data-explorer-cluster)).
- **Defender in your tenant:** your own app registration (Mobile and desktop platform, redirect
  `http://localhost`, public client flows on) with the delegated Microsoft Graph permission
  `ThreatHunting.Read.All`, approved by an admin. Keep its settings in a separate file such as
  `.env.work`. [SETUP.md, path B](SETUP.md#5-path-b-your-defender-tenant) has every step.

### Fake Defender data in a cluster

```bash
cindertrace adx upload --scenario phishing --scenario bruteforce
```

This generates fake data with the current time as `now` and uploads it as real tables in a
`cindertrace` folder in your test database. Then hunts and your own KQL run on real Kusto against
data where you know the answers; the tables also appear in the Data Explorer web page. Running
`upload` again replaces them, and `cindertrace adx drop` removes them.

The uploader (`KustoLoader`) is the only part of cindertrace that writes. It creates and drops tables
only inside its own folder and refuses to touch any table outside it, so a table of yours with the
same name is left alone. Use a database that holds only test data.

## 10. Kusto behaviours the lab copies

Each of these was confirmed against a real cluster and is covered by tests (offline in
`tests/test_kusto_answers.py`, live in `tests/integration/`). Many are easy to trip over when writing
hunts:

| Behaviour | Example | Effect |
|---|---|---|
| strings are never null | a missing `string` value is `""` | use `isempty()` for strings, `isnull()` for numbers and dates |
| `has` matches whole terms | `has("enc")` matches `-enc`, not `encode` | use `contains` for substrings |
| string operators ignore case; `==` doesn't | `ieq`, `has`, `contains` vs `==` | use `.ieq()` when case may vary |
| comparisons with null are false | `Port > 100` on a null `Port` | the row is filtered out |
| long ÷ long truncates | `7 / 2` is `3` | multiply by `100.0` first for a percentage |
| `dcount` counts `""` | an empty user counts as one value | filter with `isnotempty()` first if it shouldn't |
| `make_set` keeps `""`, skips nulls | after a leftouter join with no match | `make_set_if(x, isnotempty(x))` for clean lists |
| a computed `by` key is `Column1` | `by tolower(User)` | name it: `by=F.tolower(T.User).alias("User")` |
| `bin()` keeps the name | `by bin(Timestamp, 1h)` → `Timestamp` | |
| `union withsource` names | legs in brackets are `union_arg0`, `union_arg1` | a bare table name is used as is |
| `partition` skips null keys | rows whose key is null are dropped | |
| `prev()`/`next()` past the edge | `""` for strings, null otherwise | |
| `innerunique` join (KQL default) | keeps one left row per key | cindertrace defaults to `inner` |
| sort order | nulls first ascending, last descending | |
| dates inside `dynamic` | come back as text: `2026-06-01T10:00:00.0000000Z` from Data Explorer and the lab, `2026-06-01T10:00:00Z` from Defender | convert with `todatetime()`, which reads both |
| `top` with ties | which tied rows are kept isn't defined | add a second sort key for a stable answer |

## 11. Workflows

### Write a hunt and test it offline

1. Write it as a function in a file, with `@hunt` if you want it in the catalogue.
2. `cindertrace show my_hunts.py:name` to read the KQL; `cindertrace check my_hunts.py:name` to validate.
3. `cindertrace lab my_hunts.py:name --scenario <one that should match>` to see that it finds the attack.
4. Add a test that plants the scenario and asserts the hunt finds it (see `examples/my_hunts.py`).

### Run it on real Kusto

```bash
eval "$(cindertrace env export .env)"
cindertrace adx upload --scenario phishing --scenario bruteforce
cindertrace run my_hunts.py:name --engine adx
```

If the cluster and the lab disagree, that's a gap in the lab worth fixing; add the query as a case in
`tests/integration/parity_cases.py`.

### Explore in Python

Pull once, then work offline:

```python
store = LabStore()
store.now = dt.datetime.now(dt.timezone.utc)
store.snapshot(engine, Logon | where(Logon.Timestamp > F.ago("7d")), name="DeviceLogonEvents")
store.save("lab_pull")
# later, without the cluster:
store = LabStore.load("lab_pull")
h = store.hearth("DeviceLogonEvents")
rs = LabEngine(store).execute(q)     # the same queries, on the saved copy
```

### Investigate an incident

Hunting is a chain of small questions, where each answer leads to the next:

1. **Find something unusual.** An Office app starting PowerShell; a rare program; one IP with many
   failures.
2. **Describe it with numbers:** how many, from how many places, over how long
   (`count`, `dcount`, `max - min`).
3. **Pivot on what you found.** A hash leads to which devices have it, a device to its timeline, an
   IP to who else talked to it.
4. **Line up a timeline** across tables with `union` and `sort(col("Timestamp").asc())`.
5. **Check indicators** across results: `rs.check("SHA256", iocs)`.

### Keep a baseline

```python
today = engine.execute(q)
baseline = Hearth.from_json("baseline.json")
today.compare(baseline, key="DeviceName").show()
today.to_json("baseline.json")
```

## 12. Testing

| Stage | Needs | Command |
|---|---|---|
| offline | nothing | `pytest` |
| Azure Data Explorer | a free cluster | `pytest tests/integration -m adx -v` |
| fake data in the cluster | the same, and permission to write | `CINDERTRACE_ADX_ALLOW_WRITE=1 pytest tests/integration -m adx -k hunts -v` |
| live tenant | the app registration | `CINDERTRACE_DEFENDER=1 pytest tests/integration -m tenant -v` |

Before committing, run the same checks CI would:

```bash
python -m pyflakes src tests examples scripts && pytest && python scripts/make_reference.py --check
```

[TESTING.md](TESTING.md) has the setup for each stage and how to read a failure.

## 13. Project conventions

- **No dependencies.** The package uses only the standard library; `pyproject.toml` lists none.
  Development tools (pytest, pyflakes, build) are in the `dev` extra.
- **Secrets stay out of the repository.** Tenant, client and cluster settings go in environment
  variables or a git-ignored `.env`; client secrets only ever in the environment (`load_env` refuses
  a file that holds one).
- **Errors explain themselves.** Every error is a `CinderException` with a `code` and a `hint`. A new
  failure gets its own subclass in `errors.py` rather than a bare `EngineError`, and never carries
  result rows or secrets.
- **Data stays out of the repository.** Lab folders (`lab*/`, `mylab/`, `snapshots/`, `data/`),
  `*.db`, `*.csv` (except test fixtures), and `play*.py` scratch scripts are ignored by git.
- **Read-only by default.** Engines refuse control commands. Writing happens only in `KustoLoader`,
  only inside the `cindertrace` folder.
- **The lab follows Kusto.** When the lab and a real cluster disagree, the cluster is right: fix the
  lab and record the real answer as an offline test.
- **Generated docs.** `docs/API.md`, `docs/CLI.md` and `docs/SCHEMA.md` come from the code; change
  docstrings or the CLI, then run `python scripts/make_reference.py`.
- **Versions and changes.** The version is in `pyproject.toml` and `cindertrace/__init__.py`; notable
  changes go in `CHANGELOG.md`.

## 14. Glossary

| Term | Meaning |
|---|---|
| **advanced hunting** | Defender XDR's KQL query feature over your tenant's security data |
| **ADX / Data Explorer** | Azure Data Explorer, Microsoft's Kusto service; the free personal cluster is one |
| **C2** | command and control: the attacker's server that malware talks to |
| **control command** | KQL starting with `.` that changes things (`.create`, `.drop`, `.ingest`); query engines refuse them |
| **engine** | what runs a query: the lab, a Kusto cluster, Defender, Log Analytics |
| **Hearth** | cindertrace's table class for analysis in Python; every result is one |
| **hunt** | a registered function that returns a query |
| **IOC** | indicator of compromise: a hash, IP, domain or address tied to an attack |
| **KQL** | Kusto Query Language |
| **lab** | the offline engine and its data |
| **pinned now** | a store's fixed clock, so `ago()` gives the same answer every time |
| **scenario** | an attack planted into lab data, with known IOCs |
| **snapshot** | rows pulled from a real engine into a lab store |
| **term index** | Kusto's word index; `has` uses it, `contains` doesn't |

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/reference.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
