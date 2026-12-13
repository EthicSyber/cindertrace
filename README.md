<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.png">
    <img alt="cindertrace" src="docs/images/banner-light.png" width="640">
  </picture>
</p>

<p align="center"><b>Follow the trace.</b></p>

# cindertrace

Write KQL threat hunts in Python, with tables as classes and queries built from pipes:

- **Typed tables** for the Defender XDR advanced hunting schema (23 tables, ~790 columns), with autocomplete and "did you mean" on typos.
- **Safe query building.** Every value is escaped, so an IOC list pasted from a ticket can't break the query.
- **Static checks** before anything runs, such as a column dropped by an earlier `project`, `count_` vs your alias, a join key missing on one side, or a hunt with no time filter.
- **A local lab.** A Python interpreter for the same query tree runs your hunts against linked fake data (or data you snapshot from your tenant), and you can plant attack scenarios with known IOCs.
- **Connectors** for Defender XDR (Microsoft Graph `runHuntingQuery`), Sentinel / Log Analytics, and Azure Data Explorer, all returning the same `ResultSet`.
- **Results you can work with.** Boxed terminal tables, `check()` against IOC lists, `compare()` against a baseline, CSV/JSON export.

Everything uses only Python's standard library, including the Microsoft sign-in and the cloud connectors. There is nothing else to install.

```bash
pip install -e .                 # everything
pip install -e '.[dev]' && pytest   # plus the tools to run the tests
```

## A first hunt

```python
from cindertrace import F, col, sort, summarize, where
from cindertrace.schema.defender import DeviceLogonEvents as L

failed = (
    L
    | where(L.Timestamp > F.ago("10d"), L.ActionType == "LogonFailed")
    | summarize(failures=F.count(), sources=F.make_set(L.RemoteIP), by=[L.DeviceName, L.AccountName])
    | where(col("Failures") > 3)
    | sort(col("Failures"))
)
print(failed.kql())
```

```kql
DeviceLogonEvents
| where Timestamp > ago(10d) and ActionType == "LogonFailed"
| summarize Failures = count(), Sources = make_set(RemoteIP) by DeviceName, AccountName
| where Failures > 3
| sort by Failures desc
```

Run it without a tenant:

```python
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce

store = LabStore.fake(rows=500)        # linked, seeded fake telemetry for every table
plant_bruteforce(store)                # 25 failures for administrator from 203.0.113.77
failed.run(LabEngine(store)).show()
```

## Writing queries

**Tables** are classes. The class is the table, so you don't need to instantiate it:

```python
from cindertrace import Table, Column

class DeviceLogonEvents(Table):
    Timestamp = Column("datetime", "When the event was recorded")
    DeviceName = Column("string")
    ip = Column("string", name="RemoteIP")      # Python name -> KQL name

class SigninLogs(Table):                         # any Sentinel / custom table
    __tablename__ = "SigninLogs"
    ...

Table("Custom_CL") | take(10)                    # ad-hoc table, no schema
```

**Conditions.** Python can't overload `and`/`or`/`not`, so use `&`, `|` and `~`, and wrap each comparison in parentheses (Python binds `&` tighter than `==`). Several arguments to `where()` are joined with `and`:

```python
where((L.LogonType == "Network") | (L.LogonType == "RemoteInteractive"), ~L.AccountName.startswith("svc"))
```

| Python | KQL |
|---|---|
| `c == "x"`, `c != "x"` | `==`, `!=` (case-sensitive) |
| `c.ieq("x")`, `c.ine("x")` | `=~`, `!~` |
| `c == None` | `isnull(c)` |
| `c.has("x")`, `c.has("x", case_sensitive=True, negate=True)` | `has`, `!has_cs` |
| `c.contains / startswith / endswith / hasprefix / hassuffix` | same, with the same flags |
| `c.has_any("a", "b")`, `c.has_all(...)` | `has_any (...)` |
| `c.in_([...])`, `c.in_ci(...)`, `c.not_in(...)` | `in`, `in~`, `!in` (list, `let`, or subquery) |
| `c.between(a, b)` | `between (a .. b)` |
| `c.matches_regex(r"...")` | `matches regex` |
| `c["Key"]`, `c[0]` | dynamic access |
| `c.bin("1h")`, `c.tostring()`, `c.to("long")`, `c.extract(rx, 1)` | functions |
| `c.count() / dcount() / make_set() / min() / max() / ...` | aggregations |
| `c.alias("Name")`, `c.asc()`, `c.desc(nulls="last")` | naming / sort keys |

**Functions** live on `F`: `F.ago("7d")`, `F.datetime("2026-05-01T10:00Z")`, `F.iff(...)`, `F.case(...)`, `F.coalesce(...)`, `F.strcat(...)`, `F.split(x, "@")[0]`, `F.arg_max(T.Timestamp)` (`*` by default), `F.percentiles(x, 50, 95)`... Anything not wrapped still works: `F.series_decompose_anomalies(x)` renders as is.

**Operators**: `where`, `project`, `project_away` (wildcards), `project_keep`, `project_rename`, `project_reorder`, `extend`, `summarize`, `sort`/`order_by`, `top`, `top_nested`, `top_hitters`, `take`/`limit`, `sample`, `sample_distinct`, `distinct`, `count`, `join`, `lookup`, `union`, `mv_expand`, `mv_apply`, `partition`, `parse`, `make_series`, `serialize`, `search`, `find`, `evaluate` (with `bag_unpack`, `pivot`, `narrow` helpers), `render`, `getschema`, `as_`, plus sources `datatable`, `externaldata`, `range_`, `print_`, `search`, `find`, `union`.

**Method chaining** works too, if you prefer it or want autocomplete after the dot. It builds the same query as the pipe form:

```python
L.where(L.Timestamp > F.ago("1d")).summarize(F.count(), by=L.DeviceName).top(5, col("count_"))
```

Every operator is available as a method. The chart operator is `.render_chart(...)`, because `.render()` returns the query text.

**More operators**, briefly:

```python
from cindertrace import (bag_unpack, externaldata, find, let_function, mv_apply, nested,
                         partition, pivot, search, top, top_nested)

D | partition(D.DeviceName, top(3, D.Timestamp))                  # latest 3 events per device
D | top_nested(nested(5, D.DeviceName), nested(3, D.ActionType))  # top 5 devices, top 3 actions each
D | mv_apply(s=D.Scores, to_type="long", on=[top(1, col("S"))])  # best element per row
D | bag_unpack(D.AdditionalFields)                                # property bag -> columns
find(FE.SHA256 == h, tables=[DeviceProcessEvents, DeviceFileEvents])   # one condition, many tables
search("mimikatz", tables=[DeviceProcessEvents])                  # free-text term search

iocs = externaldata({"Ip": "string"}, "https://intel.example/ips.csv", format="csv")
D | where(D.RemoteIP.in_(iocs))

is_admin_port = let_function("IsAdminPort", {"port": "long"}, lambda p: p.in_(22, 3389, 5985))
D | where(is_admin_port(D.RemotePort))       # renders `let IsAdminPort = (port:long) { ... };`

# Functions that return several values: (Flags, Score, Baseline) = series_decompose_anomalies(...)
D | extend(F.series_decompose_anomalies(col("Counts")).alias(("Flags", "Score", "Baseline")))
```

Naming rules worth knowing:

- Keyword names become PascalCase (`first_seen=` becomes `FirstSeen`, `failures=` becomes `Failures`). Use `.alias("exact_name")` for anything else.
- Python doesn't allow `name=value` before positional arguments, so use `.alias()` when the column order matters: `project(T.A.alias("X"), T.B)`.
- Unnamed aggregates get KQL's names: `count_`, `dcount_DeviceName`, `set_FileName`, `max_Timestamp`.

**Joins** default to `kind="inner"`. KQL's own default, `innerunique`, silently keeps one left row per key, which has burned many hunts. Pass `kind=None` for KQL's behavior. Keys can be a shared column, `(left_col, right_col)` tuples, or `left(A) == right(B)`:

```python
from cindertrace.schema.defender import EmailEvents as E, IdentityInfo as I

# Same person, different column names on each side.
E | join(I | project(I.AccountUpn, I.Department), on=[(E.RecipientEmailAddress, I.AccountUpn)], kind="leftouter")
```

Right-side columns that clash get KQL's `1` suffix (`DeviceName1`), and the validator and the lab both know it.

**let** statements are hoisted for you: reference a `let` anywhere and its definition (and anything it depends on) lands at the top:

```python
from cindertrace import F, let, take, where
from cindertrace.schema.defender import DeviceFileEvents as FE

bad = let("MaliciousFileHashes", ["<sha256>", "<sha256>"])
recent = let("RecentFiles", FE | where(FE.Timestamp > F.ago("1d")))
q = recent | where(FE.SHA256.in_ci(bad)) | take(50)
```

The original `let({...}) + Table | ...` form still works.

## Checking before you run

```python
report = q.validate()
print(report)        # ERROR / WARNING / INFO lines, each tied to a pipe step
report.ok            # False if any errors
```

It catches unknown columns (with suggestions), columns removed by an earlier step, join keys missing on either side, non-aggregates in `summarize`, `render` not last, type mismatches (`LogonId == "abc"`, `Timestamp > "2026-01-01"`), a missing time filter, `contains` where `has` is faster, and joins with no `kind`. Every engine validates before sending and refuses to send a query with errors.

## The lab

```python
from cindertrace.lab import LabStore, plant_phishing_attachment
from cindertrace.engine import LabEngine
from cindertrace import hunts

store = LabStore.fake(rows=500, seed=7)           # deterministic per seed
phish = plant_phishing_attachment(store)          # docm mailed to 3 users, opened, encoded PowerShell, C2
print(phish)                                      # IOCs + victims + what was planted
engine = LabEngine(store)

rs = hunts.malicious_hash_spread([phish.iocs["sha256"]]).run(engine)
rs.check("SHA256", [phish.iocs["sha256"]]).show()
```

- **Linked data.** Users, devices, files, IPs and emails are shared across tables, so `EmailAttachmentInfo` hashes can appear in `DeviceFileEvents`, and every `DeviceId` exists in `DeviceInfo`.
- **Your own data.** Use `store.add_table(name, columns, rows)`, `store.insert(...)`, `store.load_csv(...)`, or `store.snapshot(DefenderEngine(...), DeviceLogonEvents | where(...))` to copy a slice of your tenant into the lab. `store.save("lab/")` and `LabStore.load("lab/")` persist it.
- **Kusto semantics where hunts depend on them:**
  - `has` is a whole-term match and `contains` a substring match.
  - String operators are case-insensitive unless you use `_cs`; `==` is case-sensitive.
  - Comparisons with null are false, and long/long division truncates.
  - `innerunique` de-duplicates the left side.
  - Sort puts nulls first for `asc` and last for `desc`.
  - `ago()` uses the store's pinned `now`, so results are reproducible.
- **Coverage.** The lab runs every operator the DSL has except `render` (kept as a chart hint), plus about 190 scalar functions and all 42 aggregations. That includes window functions (`row_window_session`, `row_cumsum`, `next`/`prev`, ranks), IP functions (`ipv4_is_in_any_range`, `has_ipv4`, ...), date math, dynamic arrays/bags/sets, and the common `series_*` functions.
- **Approximations.** `series_decompose_anomalies`, `series_decompose` and `series_outliers` use a simpler method than Kusto: linear trend, optional fixed seasonality, and Tukey fences. They flag the same kind of spikes, but the scores won't match Kusto's exactly. `evaluate` supports `bag_unpack`, `pivot` and `narrow`; ML plugins like `autocluster` only render.
- **externaldata** works offline. Register what a URL should return with `store.register_external(url, rows_or_local_path)`, or point it at a local CSV/TSV/JSON file.
- **Unsupported pieces** raise `LabUnsupportedError` naming what's missing, so the lab never guesses. Raw KQL text can't run in the lab.

## Results

```python
rs.show()                                   # boxed, colored table (NO_COLOR respected)
rs.check("RemoteIP", iocs)                  # hits and misses
rs.compare(yesterday, key="DeviceName")     # added / removed / changed
rs.assert_matches([{...}])                  # for unit-testing your hunts
rs.to_csv("out.csv"); rs.to_json("out.json")
rs["DeviceName"]; rs.first(); rs.scalar()
```

In Jupyter, a `ResultSet` renders as an HTML table.

## Hearth

Every `ResultSet` is a `Hearth`, cindertrace's own table for working with results: where the embers collect. It covers the moves hunting needs:

```python
from cindertrace import Hearth, col, where, summarize, F

h = rs                                             # or Hearth.from_csv(...), store.hearth("Table")
h[h["Failures"] > 10]                              # boolean masks, combine with & | ~
h[h["DeviceName"].isin(watchlist)]
h.groupby("DeviceName").agg(total=("Failures", "sum"), users=("AccountName", "nunique"))
h.pivot_table(index="DeviceName", columns="LogonType", aggfunc="count", fill_value=0)
h.merge(owners, on="DeviceName", how="left")       # inner | left | right | outer
h.assign(domain=lambda r: r["Upn"].split("@")[1])  # or an expression: assign(upper=col("User").toupper())
h.sort_values("Failures", ascending=False).head(10)
h.describe(); h.value_counts("ActionType"); h.drop_duplicates(["DeviceName"]); h.fillna(0)

# cindertrace operators work on a Hearth too, with full KQL semantics:
h | where(col("Failures") > 10) | summarize(F.count(), by=col("DeviceName"))
```


## Views

A view is a named table that other queries read like any table:

```python
store.create_view("FailedLogons", L | where(L.ActionType == "LogonFailed"))   # re-runs on each read
store.create_view("Watchlist", Hearth.from_csv("watchlist.csv"))             # a fixed table
Table("FailedLogons") | summarize(F.count(), by=col("DeviceName"))
store.materialize("FailedLogons")          # freeze the current rows as a real table
validate(query, store.schema())            # views and stored tables are checked too
```

## CSV mapping

Load CSVs whose headers and formats don't match the table:

```python
from cindertrace.lab import Col, CsvMapping

mapping = CsvMapping.for_table(DeviceLogonEvents, columns={
    "When": Col("Timestamp", format="%m/%d/%Y %I:%M:%S %p"),
    "Computer": "DeviceName",
    "Domain\\User": Col("AccountName", transform=lambda v: v.split("\\")[-1]),
}, defaults={"ActionType": "LogonSuccess"})
print(mapping.report("export.csv"))        # what matched, what was ignored, what stays empty
store.load_csv("DeviceLogonEvents", "export.csv", mapping=mapping)
store.load_csv("DeviceLogonEvents", "portal_export.csv", mapping="auto")   # match headers, type values
```

Headers you don't map are matched automatically when they only differ in case, spaces or punctuation ("Device Name" → `DeviceName`).
- **Types:** values are converted to each column's type: numbers (with commas), booleans (`yes`/`no`/`1`/`0`), dates (ISO, common US formats, an explicit `format`, or `unix`/`unix_ms`), JSON.
- **Bad values:** a value that doesn't convert stops the load with its line and column, or becomes null with `errors="null"`.
- **Time zones:** dates without a time zone are read as UTC unless you pass `timezone=`.
- **From the CLI:** `cindertrace csv DeviceLogonEvents export.csv` prints the report.
- **Output:** `CsvExport` controls CSV output: which columns, renames, and the date format.

## SQLite lab

`SqliteStore` is the same lab with its tables in a SQLite file (`sqlite3` comes with Python). Everything above works unchanged: fake data, scenarios, snapshots, CSV mapping, views, every query.

```python
from cindertrace.lab import SqliteStore

store = SqliteStore("lab.db")                       # ":memory:" also works
LabStore.fake(rows=20000).copy_into(store)          # or snapshot / load_csv straight into it
rs = hunts.bruteforce().run(LabEngine(store))
rs.stats["pushdown"]                                # the SQL that did the filtering
```

- **It persists.** Tables, types and the pinned `now` are kept in the file, so reopening the lab gives the same answers.
- **Pushdown.** Leading `where()` filters run inside SQLite, so non-matching rows never reach Python. A condition is pushed only when its SQL gives exactly the lab's answer, nulls included. `has`, `contains` and the other string operators use the lab's own functions inside SQL, so they match exactly too. Anything else stays in Python. 228 tests include a differential test comparing pushdown with Python on 60 tricky conditions. `store.explain("T", condition)` shows the split.
- **Map existing SQL tables.** Point cindertrace at tables other tools made, with renames, types and conversions:

  ```python
  store.map_table("auth_log", "AuthLog", {
      "Timestamp": ("ts", "datetime", "unix"), "DeviceName": "host", "Success": ("ok", "bool"),
  })
  ```

  Mapped tables are read-only to cindertrace. Unmapping never drops your table.
- **Raw SQL** when you want it: `store.sql("SELECT ...")` returns a Hearth.
- **CLI:** `cindertrace lab bruteforce --sqlite lab.db` creates and fills the database on first use and reuses it after.

## Your tenant

**Sign-in** is built in (`cindertrace.auth`) and works against your own app registration (docs/TESTING.md walks through creating one):

| Credential | When |
|---|---|
| `BrowserCredential(tenant_id, client_id)` | you, at your desk: opens the browser, returns to `http://localhost` (PKCE) |
| `DeviceCodeCredential(tenant_id, client_id)` | you, on a machine without a browser: shows a code to enter on any device |
| `SecretCredential(tenant_id, client_id, secret)` | unattended jobs, with application permissions |

`credential_from_env()` picks one from `CINDERTRACE_TENANT_ID`, `CINDERTRACE_CLIENT_ID` and, optionally, `CINDERTRACE_CLIENT_SECRET`. Tokens are refreshed automatically. Refresh tokens are kept in `~/.cindertrace/tokens.json`, readable only by you; `cindertrace logout` deletes it, and `CINDERTRACE_TOKEN_CACHE=off` stops it being written. `cindertrace login` signs in ahead of time.

**Defender XDR advanced hunting** (Graph `POST /security/runHuntingQuery`, permission `ThreatHunting.Read.All`):

```python
from cindertrace.auth import BrowserCredential
from cindertrace.engine import DefenderEngine

engine = DefenderEngine(BrowserCredential("<tenant-id>", "<client-id>"))
rs = hunts.bruteforce(threshold=10).run(engine, timespan="7d")
```

The engine retries on 429 throttling, turns timestamps into `datetime`, and refuses control commands (`.drop`, `.set`...). It only runs queries.

**Sentinel / Log Analytics**: `LogAnalyticsEngine(workspace_id, credential)` (Log Analytics API, `Data.Read`). **Azure Data Explorer**: `KustoEngine(cluster_url, database, credential)` (Azure Data Explorer, `user_impersonation`). A free Data Explorer cluster needs only a Microsoft account and is the first stage of testing.

**Testing against the real engines.** `tests/integration` runs the same queries in the lab and on Data Explorer or Defender and compares the answers. See docs/TESTING.md.

**Keeping schemas true to your tenant.** Microsoft adds columns over time. `cindertrace schema pull DeviceEvents DeviceLogonEvents -o tenant.json` runs `getschema` for each table, and `cindertrace schema gen tenant.json -o tenant_tables.py` turns that into Table classes. The bundled schema came from the Microsoft Learn reference and already uses `EntraIdSignInEvents`, which replaced `AADSignInEventsBeta`.

## Hunt library

`cindertrace.hunts` is a set of parameterized hunts (each returns a Query):

| Hunt | What it does |
|---|---|
| `malicious_hash_spread(hashes)` | attachment hash → recipients, subjects → devices with the file → executions |
| `sender_campaign_summary(senders)` | per sender: emails, delivered/blocked, clicks, attachments |
| `emails_by_message_id`, `emails_by_sender`, `emails_by_internet_message_id` | quick lookups |
| `file_on_disk`, `file_origin`, `file_execution(file_name)` | evidence on disk → download origin → was it opened (pivots by hash automatically) |
| `office_spawning_shell`, `encoded_powershell` | macro follow-through, `-enc` payloads extracted |
| `last_logon_devices(account)`, `conditional_access_blocks(upn)` | identity lookups |
| `bruteforce`, `logon_burst`, `logons_after_malware_email` | the DeviceLogonEvents notes' queries |

Write your own the same way and decorate with `@hunt(tables=[...])` to list them in the CLI.

## CLI

```bash
cindertrace hunts                                     # list hunts with parameters
cindertrace show malicious_hash_spread -p hashes='["abc","def"]'
cindertrace check path/to/my_hunts.py:suspicious      # validate your own query, exit 1 on errors
cindertrace lab office_spawning_shell --scenario phishing --save lab/
cindertrace lab my_hunts.py:suspicious --load lab/ --check DeviceName=ws-1,ws-2 --csv hits.csv
cindertrace run bruteforce --engine defender --timespan 7d --tenant-id <id>
cindertrace schema tables | pull | gen
cindertrace adx upload --scenario phishing            # fake Defender data into your test database
cindertrace adx tables | drop
```

`python -m cindertrace ...` works too.

## Moving from the original project

| Before | Now |
|---|---|
| `DeviceEvents = DeviceEventsSchema()` then pipe | pipe straight off the class: `DeviceEvents \| where(...)` (instances still work) |
| `Column()` with no type | `Column("string")` / `Column(str)`; types drive checks and the lab |
| shared `SchemaRegistry.X` columns | still fine: each table gets its own bound copy |
| operators returned strings | they return nodes; `str(query)` / `query.kql()` give the text |
| values wrapped in `'...'` unescaped | double-quoted and escaped |
| `sort(..., order=["dsc"])` | `dsc` is accepted and becomes `desc`; `T.Col.asc()` also works |
| `extend(start_time=...)` → `StartTime` | same, and now applies to every keyword name |
| `join_kind("inner", q, on=col)` | still works; `join(q, on=..., kind=...)` is the main form |
| `let({...}) + Table \| ...` | still works; plain `let("Name", value)` references hoist themselves |
| `countif(col, " > 10")` | `F.countif(T.Col > 10)`, matching KQL's `countif(predicate)` |
| `datatable(columns, rows)` | same idea; the `isinstance(value, None)` crash is gone |
| `Terminal.write(q, color="Red")` | same API; `Terminal.kql(q)` adds syntax coloring |

## Layout

```
src/cindertrace/
  table.py        Table / Column (a metaclass binds columns; pipe straight off the class)
  expr.py         expression tree + Python operator overloading
  functions.py    the F namespace
  operators.py    where, project, summarize, join, ... (each a node)
  query.py        Query pipeline, let hoisting, datatable / range / print / externaldata
  chain.py        method-chaining versions of every operator
  literals.py     escaping and literal rendering
  kqltypes.py     KqlType and type inference
  validate.py     schema-flow checks and lint
  results.py      ResultSet, IOC checks, diffs, export
  hearth.py       Hearth, the built-in table class (ResultSet extends it)
  auth.py         Microsoft sign-in: browser (PKCE), device code, client secret; token cache
  errors.py       the exception classes
  engine/         LabEngine (local.py + lab_functions.py), DefenderEngine, LogAnalyticsEngine,
                  KustoEngine (REST), KustoLoader (uploads lab data to a test database)
  lab/            LabStore, SqliteStore, CSV mapping, fake data, scenarios
  schema/         registry, codegen, getschema pull, defender.json + generated defender.py
  hunts/          the hunt library
  console/        colour registry, Terminal, table renderer
  cli.py          the `cindertrace` command
tests/            offline tests; tests/integration/ for the cluster and tenant
examples/         quickstart.py, my_hunts.py, tenant.py
scripts/          make_reference.py (regenerates the reference docs)
docs/             see below
```

## Documentation

| File | What's in it |
|---|---|
| [docs/REFERENCE.md](docs/REFERENCE.md) | How cindertrace works: concepts, the lab, Kusto behaviours, workflows, conventions |
| [docs/CLI.md](docs/CLI.md) | Every `cindertrace` command and option, with examples; environment variables; scripts |
| [docs/API.md](docs/API.md) | Every class, function and method in the library |
| [docs/SCHEMA.md](docs/SCHEMA.md) | Every Defender table and column |
| [docs/TESTING.md](docs/TESTING.md) | The three test stages: offline, Azure Data Explorer, live tenant |
| [docs/RELEASING.md](docs/RELEASING.md) | Publishing to PyPI (later) |

The logo, banners, icons and the social preview image are in `docs/images/`.

`API.md`, `CLI.md` and `SCHEMA.md` are generated from the code: change the docstrings or the CLI,
then run `python scripts/make_reference.py`.
