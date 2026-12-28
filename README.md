<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.png">
    <img alt="cindertrace" src="docs/images/banner-light.png" width="640">
  </picture>
</p>

<!-- cindertrace:badges -->
<p align="center">
  <a href="https://pypi.org/project/cindertrace/"><img alt="PyPI: v0.2.0" src="docs/images/badges/pypi.svg" height="28"></a>
  <a href="https://pypi.org/project/cindertrace/"><img alt="Python: 3.10 – 3.14" src="docs/images/badges/python.svg" height="28"></a>
  <a href="#what-it-gives-you"><img alt="dependencies: none" src="docs/images/badges/dependencies.svg" height="28"></a>
  <a href="LICENSE"><img alt="licence: MIT" src="docs/images/badges/licence.svg" height="28"></a>
  <a href="https://ethicsyber.github.io/cindertrace/"><img alt="website: docs + lab" src="docs/images/badges/website.svg" height="28"></a>
</p>
<p align="center">
  <a href="https://github.com/EthicSyber/cindertrace/actions/workflows/ci.yml"><img alt="tests" src="https://github.com/EthicSyber/cindertrace/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/EthicSyber/cindertrace/actions/workflows/site.yml"><img alt="website deployment" src="https://github.com/EthicSyber/cindertrace/actions/workflows/site.yml/badge.svg?branch=main"></a>
</p>
<!-- /cindertrace:badges -->

<p align="center"><b>Follow the trace.</b></p>

<p align="center">
  Write KQL threat hunts in Python, prove them against planted attacks, then run them on Kusto and Defender.
</p>

<p align="center">
  <a href="https://ethicsyber.github.io/cindertrace/">Website</a> ·
  <a href="docs/QUICKSTART.md">Quick start</a> ·
  <a href="#following-a-trace">Following a trace</a> ·
  <a href="docs/COOKBOOK.md">Cookbook</a> ·
  <a href="docs/REFERENCE.md">Reference</a> ·
  <a href="docs/CLI.md">CLI</a> ·
  <a href="docs/API.md">API</a>
</p>

# cindertrace

## The story

Every intrusion burns something. Long after the fire, small things are left behind: a burst of failed
logons at 3 a.m., a document that started a shell, one connection to a server nobody recognises.
On their own they are **cinders**, small and easy to miss. Hunting is noticing them, and following
the **trace** from each one back to what started it.

cindertrace is built around that idea:

- **Cinders** are the signals your hunts pull out of the telemetry.
- **The trace** is the path between them: from an email to a file, a process, a connection.
- **The hearth** is where results gather so you can turn them over. Every result comes back as a
  `Hearth`, a table you can filter, group and pivot in Python.
- **The lab** is a controlled burn: fake Defender telemetry with planted attacks, so you know what a
  good hunt should find before you aim it at a real tenant.

## What it gives you

- **Hunts as Python.** Defender tables are classes and columns are attributes, so queries are built
  from pipes (`Table | where(...) | summarize(...)`) and become readable KQL with `.kql()`.
- **Checks before anything runs.** A misspelt column, a column dropped two steps earlier or a missing
  time filter is caught on your machine, not after a round trip.
- **An offline lab that follows Kusto's rules,** so a hunt that finds the planted attack in the lab
  finds it on a real cluster too. The two are compared by the tests.
- **One way to run everywhere:** the lab, Azure Data Explorer, Defender XDR advanced hunting and
  Sentinel, each returning the same kind of result.
- **Results you can work with:** IOC checks, baseline comparisons, CSV/JSON export, and the vertical
  view for wide rows.
- **No dependencies.** Only Python's standard library, sign-in to Microsoft included.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install cindertrace

cindertrace hunts                                          # the built-in hunts
cindertrace show office_spawning_shell                     # the KQL a hunt builds
cindertrace lab office_spawning_shell --scenario phishing  # run it on fake data with a planted attack
```

Then write your first hunt: **[the full quick start](docs/QUICKSTART.md)** takes about fifteen minutes
and needs no Azure account. To work on cindertrace itself, clone the repository and
`pip install -e '.[dev]'` instead.

## Following a trace

Here is a whole hunt in the lab, the way you would work an incident: one signal, then each answer
leading to the next question. The attack is planted but not printed, so you hunt it blind. The
lab's clock is fixed, so you'll see these exact results.

```python
import base64
from cindertrace import F, hunts, project, where
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_phishing_attachment
from cindertrace.schema.defender import DeviceFileEvents as File, DeviceNetworkEvents as Net

store = LabStore.fake(rows=500, seed=7)
plant_phishing_attachment(store)
lab = LabEngine(store)
```

**1. A cinder: an Office app starting a shell.**

```python
signal = hunts.office_spawning_shell().run(lab)
signal.show(vertical=True)
```
```
                  DeviceName : ws-1296.contoso.local
                 AccountName : awilson
                      Parent : winword.exe
                       Child : powershell.exe
          ProcessCommandLine : powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi…
InitiatingProcessCommandLine : "WINWORD.EXE" /n "Invoice_88213.docm"
```

Word started PowerShell with a hidden window and an encoded command, while `Invoice_88213.docm` was
open. Normal documents don't do that.

**2. What was it told to do?**

```python
payload = hunts.encoded_powershell().run(lab).first()["Payload"]
print(base64.b64decode(payload).decode("utf-16-le"))
```
```
IEX (New-Object Net.WebClient)
```

A download cradle: fetch code from the internet and run it straight from memory.

**3. Where did it go?** Follow the device to its network connections.

```python
device = signal.first()["DeviceName"]
(Net | where(Net.Timestamp > F.ago("7d"), Net.DeviceName == device,
             Net.InitiatingProcessFileName.ieq("powershell.exe"))
     | project(Net.Timestamp, Net.RemoteIP, Net.RemoteUrl)).run(lab).show()
```
```
│ 2026-05-27 11:23:54 │ 40.183.220.94  │ login.microsoftonline.com │
│ 2026-05-31 09:14:36 │ 185.220.101.47 │ cdn-update-check.net      │
```

Five seconds after the shell started, it reached `cdn-update-check.net`. The first row is ordinary
traffic from days before; telling the two apart is the job.

**4. Where did the document come from, and who else has it?** Take its hash back to email.

```python
sha = (File | where(File.DeviceName == device, File.FileName.endswith(".docm"))
            | project(File.SHA256)).run(lab).first()["SHA256"]
hunts.malicious_hash_spread([sha]).run(lab).show(vertical=True)
```
```
SenderFromAddress : billing@invoices-fabrikarn.com
       Recipients : ["avery.wilson@contoso.com","avery.silva@contoso.com","harper.nguyen@contoso.com"]
         Subjects : ["Overdue invoice #88213 - action required"]
        SenderIPs : ["45.61.137.12"]
  DevicesWithFile : ["ws-1296.contoso.local"]
```

**5. The trace, end to end.** One invoice email reached three people; only one opened it; Word
started a hidden PowerShell that downloaded and ran code from `185.220.101.47`. The next questions
write themselves: block the sender and the C2, check the other two mailboxes, isolate `ws-1296`.

Every query above is plain KQL underneath (`.kql()` prints it), so the same hunt runs unchanged on a
Kusto cluster or in Defender. The lab also has a brute-force scenario; try finding it with the hunts
in [the quick start](docs/QUICKSTART.md#3-write-a-hunt-in-python).

## How it fits together

```
  your hunt, in Python        tables, operators, F functions
          │
          ▼
        Query ──► validate ──► KQL text (.kql())
          │
          ├──► LabEngine           offline: fake, CSV or saved data, Kusto's rules
          ├──► KustoEngine         Azure Data Explorer (the free cluster works)
          ├──► DefenderEngine      Defender XDR advanced hunting
          └──► LogAnalyticsEngine  Sentinel / Log Analytics
                    │
                    ▼
          ResultSet (a Hearth) ──► show, check IOCs, compare, group, pivot, export
```

| Part | What it does | Read more |
|---|---|---|
| **Query building** | Tables as classes, operators you pipe into, `F` functions, lets, joins | [Cookbook: writing queries](docs/COOKBOOK.md#writing-queries) |
| **Validation** | Follows columns through every step; errors stop the query | [Cookbook: checking](docs/COOKBOOK.md#checking-before-you-run) |
| **The lab** | Fake data with planted attacks, your CSVs, saved snapshots, SQLite | [Reference: the lab](docs/REFERENCE.md#8-the-lab) |
| **Engines** | Lab, Data Explorer, Defender, Sentinel; read-only by design | [Reference: engines](docs/REFERENCE.md#6-running-queries-engines) |
| **Hearth** | Every result is one: filter, group, pivot, merge, save | [Cookbook: Hearth](docs/COOKBOOK.md#hearth) |
| **Sign-in** | Microsoft Entra ID with the standard library; browser, device code or secret | [Reference: Azure](docs/REFERENCE.md#9-azure-sign-in-clusters-and-tenants) |
| **Hunt library** | Twenty-eight ready hunts for email, mailboxes, endpoint and identity, and pivots from one to the next | [below](#hunt-library) |
| **Collection** | Reads a computer's logs on demand into the lab: Windows event logs as `WindowsEvent`, Linux and macOS logs as `Syslog` and running processes as `DeviceProcessEvents`; read-only, nothing installed; other Windows computers too, with `--computer` | [COLLECT.md](docs/COLLECT.md) |
| **CLI** | `show`, `check`, `lab`, `run`, `login`, `schema`, `adx`, `csv`, `collect` | [CLI.md](docs/CLI.md) |

## Hunt library

`cindertrace.hunts` holds parameterised hunts; each returns a Query:

| Hunt | What it does |
|---|---|
| `who_had_attachment(name or hash)` | everyone who was sent a file or had it on a device, one row per person |
| `short_inbox_rules(shorter_than=5)` | inbox rules created recently with a very short name, and what they do |
| `who_visited(site or IP)`, `who_ran(program or hash)` | everyone who reached a site or clicked a link to it; everyone who ran a program, renamed copies included |
| `mail_forwarding()` | mailboxes sending their mail elsewhere, by a rule or a setting |
| `password_spray`, `logon_triage`, `many_countries` | one IP trying many accounts; failed logons per account and whether one got in; sign-ins from several countries in a day |
| `device_timeline(device)` | programs, files, connections and logons on one device, in one list |
| `inbox_rules`, `mailbox_activity`, `sign_ins_by_user(users)`, `accounts_from_ip(ips)` | where to go next from a user or an IP address |
| `malicious_hash_spread(hashes)` | attachment hash → recipients, subjects → devices with the file → executions |
| `sender_campaign_summary(senders)` | per sender: emails, delivered/blocked, clicks, attachments |
| `emails_by_message_id`, `emails_by_sender`, `emails_by_internet_message_id` | quick lookups |
| `file_on_disk`, `file_origin`, `file_execution(file_name)` | evidence on disk → download origin → was it opened (pivots by hash automatically) |
| `office_spawning_shell`, `encoded_powershell` | macro follow-through, `-enc` payloads extracted |
| `last_logon_devices(account)`, `conditional_access_blocks(upn)` | identity lookups |
| `bruteforce`, `logon_burst`, `logons_after_malware_email` | password guessing, logon spikes, logons right after a malware email |

One hunt's result fills in the next (more in [the cookbook](docs/COOKBOOK.md#pivoting)):

```python
rules = hunts.short_inbox_rules().run(lab)         # who made a rule named "."?
rules.pivot("accounts_from_ip").run(lab).show()     # who else used that IP address?
```

`cindertrace hunts` lists them with their parameters. Write your own as a function decorated with
`@hunt(tables=[...])` and the CLI and tests pick it up; [the quick start](docs/QUICKSTART.md#4-make-it-a-reusable-hunt)
shows how.

## Tested against the real thing

The lab is only useful if it gives Kusto's answers, so the tests compare the two:

| Stage | What runs | Status |
|---|---|---|
| Offline | the whole library, the lab, sign-in and the REST engines against fake servers | passing |
| Azure Data Explorer | 44 single-feature queries and the first 15 hunts, in the lab and on a real cluster, compared | 44/44 and 15/15 match |
| Defender XDR tenant | sign-in, schema drift, every hunt whose tables the tenant has, the same 44 comparisons | run for 0.1.1; for 0.2.0 the schema check passed again, and 22 of 28 hunts ran without errors, 6 skipped (tables not in the tenant) |

Every difference the real cluster turned up is fixed in the lab and kept as an offline test. The
Kusto behaviours worth knowing are listed in [the reference](docs/REFERENCE.md#10-kusto-behaviours-the-lab-copies);
how to run each stage is in [TESTING.md](docs/TESTING.md).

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
  errors.py       CinderException and the error tree, reading engine error responses
  envfile.py      settings files (.env): load_env, shell export, settings check
  collect/        on-demand host collection: windows.py + collect_windows.ps1 (and _remote), unix.py + collect_unix.sh
  engine/         LabEngine (local.py + lab_functions.py), DefenderEngine, LogAnalyticsEngine,
                  KustoEngine (REST), KustoLoader (uploads lab data to a test database)
  lab/            LabStore, SqliteStore, CSV mapping, fake data, scenarios
  schema/         registry, codegen, getschema pull, defender.json + generated defender.py, windows.py
  hunts/          the hunt library
  console/        colour registry, Terminal, table renderer
  cli.py          the `cindertrace` command
tests/            offline tests; tests/integration/ for the cluster and tenant
examples/         quickstart.py, my_hunts.py, tenant.py, windows_hunts.py, unix_hunts.py
scripts/          make_reference.py (regenerates the reference docs)
docs/             see below
```

## Documentation

| Read this | When you want |
|---|---|
| [the lab terminal](https://ethicsyber.github.io/cindertrace/play.html) | to try it in your browser first, nothing installed |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | to install and write a first hunt |
| [docs/SETUP.md](docs/SETUP.md) | to connect to a free Azure cluster or your Defender tenant, step by step (Entra app included) |
| [docs/COOKBOOK.md](docs/COOKBOOK.md) | an example for a specific thing: joins, lets, CSVs, SQLite, your tenant |
| [docs/REFERENCE.md](docs/REFERENCE.md) | to understand how it works: the lab, Kusto behaviours, workflows, conventions |
| [docs/CLI.md](docs/CLI.md) | every command and option |
| [docs/API.md](docs/API.md) | every class, function and method |
| [docs/COLLECT.md](docs/COLLECT.md) | to collect a Windows, Linux or macOS computer's logs and hunt over them |
| [docs/SCHEMA.md](docs/SCHEMA.md) | every Defender, Windows event and Syslog table and column |
| [docs/TESTING.md](docs/TESTING.md) | to test offline, on a free Azure cluster, or in your tenant |
| [docs/RELEASING.md](docs/RELEASING.md) | to publish to PyPI |

`API.md`, `CLI.md` and `SCHEMA.md` are generated from the code: change the docstrings or the CLI,
then run `python scripts/make_reference.py`. The logo, banners and icons are in `docs/images/`.

The website, [ethicsyber.github.io/cindertrace](https://ethicsyber.github.io/cindertrace/), is built
from these same files by `python scripts/build_site.py` (standard library only; the theme is in
`site/`) and published to GitHub Pages on every push to `main`. Its
[lab terminal](https://ethicsyber.github.io/cindertrace/play.html) runs cindertrace in the browser on
fake data, with six challenges to practise on (`site/play/`; `--runtime` adds the browser's Python).
The header and footer on each doc come from `python scripts/doc_headers.py`.

## Status

Version 0.2.0 on PyPI, in active development. Tested against a free Azure Data Explorer cluster
(the 44 comparisons and the first 15 hunts) and a live Defender tenant. The 13 hunts added in 0.2.0
are tested in the lab. For 0.2.0, 22 of the 28 hunts ran on a live Defender tenant without errors; the
other 6 were skipped because it doesn't have their tables. What changed is in the [changelog](CHANGELOG.md).

## Licence and credit

cindertrace is created and maintained by **[EthicSyber](https://github.com/EthicSyber)** and released
under the [MIT licence](LICENSE).

You're free to use, change and share it, including in commercial work. The one condition: keep the
copyright notice, `Copyright (c) 2026 EthicSyber`, and the licence text with any copy or substantial
part of the code. If cindertrace helps your hunting, a mention or a link back is appreciated.
