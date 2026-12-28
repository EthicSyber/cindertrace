<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/cli.svg" alt="cindertrace: Command line" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# cindertrace command reference

Version 0.2.0. The command list and options are generated from the CLI itself by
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
| [`hunts`](#cindertrace-hunts) | list the built-in hunts |
| [`show`](#cindertrace-show) | print a query's KQL |
| [`check`](#cindertrace-check) | validate a query against the schema |
| [`lab`](#cindertrace-lab) | run a query in the local lab (fake data) |
| [`run`](#cindertrace-run) | run a query against Defender, Sentinel or ADX |
| [`schema gen`](#cindertrace-schema-gen) | generate Python Table classes from schema JSON |
| [`schema pull`](#cindertrace-schema-pull) | read schemas from Defender with getschema |
| [`schema tables`](#cindertrace-schema-tables) | list the built-in Defender tables |
| [`login`](#cindertrace-login) | sign in once and cache the token |
| [`logout`](#cindertrace-logout) | delete cached sign-in tokens |
| [`adx upload`](#cindertrace-adx-upload) | generate a lab (timestamps relative to now) and upload it as tables |
| [`adx tables`](#cindertrace-adx-tables) | list the tables cindertrace uploaded |
| [`adx drop`](#cindertrace-adx-drop) | drop every table cindertrace uploaded (nothing else) |
| [`collect windows`](#cindertrace-collect-windows) | read Windows event logs, on this computer or others, into WindowsEvent |
| [`collect linux`](#cindertrace-collect-linux) | read this Linux computer's journal or syslog files and running processes |
| [`collect macos`](#cindertrace-collect-macos) | read this Mac's unified log and running processes |
| [`csv`](#cindertrace-csv) | preview how a CSV maps onto a table |
| [`env export`](#cindertrace-env-export) | print a settings file as commands for your shell |
| [`env check`](#cindertrace-env-check) | list each setting and where it comes from, without values |

### `cindertrace hunts`

List the built-in hunts.

Each hunt's name, parameters (with defaults), description, tables and MITRE techniques.

```
cindertrace hunts [-h] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace hunts
```

### `cindertrace show`

Print a query's KQL.

Builds the query and prints its KQL; nothing runs. Use it to read what a hunt does, or to copy
KQL into the Defender or Data Explorer portal.

```
cindertrace show [-h] [-p PARAM] [--one-line] [--env-file PATH] target
```

| Option | Meaning |
|---|---|
| `target` | hunt name, file.py:attr, or package.module:attr |
| `-p, --param PARAM` | name=value (JSON or plain text) (repeatable) |
| `--one-line` | print the KQL on one line instead of one operator per line |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace show bruteforce
cindertrace show bruteforce -p threshold=5 -p lookback=3d
cindertrace show malicious_hash_spread -p 'hashes=["<sha256>","<sha256>"]'
cindertrace show examples/my_hunts.py:new_admin_logons --one-line
```

### `cindertrace check`

Validate a query against the schema.

Validates the query against the schema (unknown columns, wrong types, lint warnings) without
running it. Exits with 1 if there are errors.

```
cindertrace check [-h] [-p PARAM] [--env-file PATH] target
```

| Option | Meaning |
|---|---|
| `target` | hunt name, file.py:attr, or package.module:attr |
| `-p, --param PARAM` | name=value (JSON or plain text) (repeatable) |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace check bruteforce
cindertrace check my_hunts.py:suspicious_logons
```

### `cindertrace lab`

Run a query in the local lab (fake data).

Runs the query in the offline lab on fake Defender data. No network, no sign-in. The lab's
clock is fixed at 2026-06-01 12:00 UTC, so with the same `--seed` every run gives the same
rows and `ago()` means the same thing. `--save`/`--load` keep a lab between runs.

```
cindertrace lab [-h] [-p PARAM] [--rows ROWS] [--seed SEED] [--days DAYS] [--scenario {phishing,bruteforce,inbox_rule,password_spray}] [--save SAVE] [--load LOAD] [--sqlite SQLITE] [--csv CSV] [--json JSON] [--max-rows MAX_ROWS] [--max-width MAX_WIDTH] [--list] [--pivot HUNT] [--pivots] [--check CHECK] [--env-file PATH] target
```

| Option | Meaning |
|---|---|
| `target` | hunt name, file.py:attr, or package.module:attr |
| `-p, --param PARAM` | name=value (JSON or plain text) (repeatable) |
| `--rows ROWS` | fake rows per table (default 300) |
| `--seed SEED` | random seed; the same seed gives the same data (default 7) |
| `--days DAYS` | spread the fake events over this many days (default 7) |
| `--scenario {phishing,bruteforce,inbox_rule,password_spray}` | plant an attack scenario (repeatable) |
| `--save SAVE` | write the generated lab to a folder |
| `--load LOAD` | use a lab folder saved earlier instead of generating |
| `--sqlite SQLITE` | use (or create and fill) a SQLite lab database |
| `--csv CSV` | also write the results to this CSV file |
| `--json JSON` | also write the results (with column types) to this JSON file |
| `--max-rows MAX_ROWS` | rows to show in the terminal (default 25) |
| `--max-width MAX_WIDTH` | characters per column before cutting off (default 40) |
| `--list` | show each result as a list, one field per line with nothing cut off, instead of a table |
| `--pivot HUNT` | then run this hunt on the values found (repeat to go further; -p lookback applies to each) (repeatable) |
| `--pivots` | also list the hunts the result can lead to |
| `--check CHECK` | COLUMN=v1,v2 : report which values appear in COLUMN |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace lab bruteforce --scenario bruteforce
cindertrace lab office_spawning_shell --scenario phishing --rows 1000
cindertrace lab encoded_powershell --scenario phishing --save mylab
cindertrace lab encoded_powershell --load mylab
cindertrace lab bruteforce --sqlite lab.db --scenario bruteforce --csv out.csv
cindertrace lab malicious_hash_spread -p 'hashes=["..."]' --check SHA256=<sha256>
cindertrace lab short_inbox_rules --scenario inbox_rule --pivots
cindertrace lab short_inbox_rules --scenario inbox_rule --pivot accounts_from_ip --pivot sign_ins_by_user
cindertrace lab password_spray --scenario password_spray --list
```

### `cindertrace run`

Run a query against Defender, Sentinel or ADX.

Runs the query on a real service and shows the results. Query engines are read-only: control
commands are refused before anything is sent.

```
cindertrace run [-h] [-p PARAM] [--engine {defender,sentinel,adx}] [--timespan TIMESPAN] [--tenant-id TENANT_ID] [--client-id CLIENT_ID] [--device] [--workspace WORKSPACE] [--cluster CLUSTER] [--database DATABASE] [--csv CSV] [--json JSON] [--max-rows MAX_ROWS] [--max-width MAX_WIDTH] [--list] [--pivot HUNT] [--pivots] [--check CHECK] [--env-file PATH] target
```

| Option | Meaning |
|---|---|
| `target` | hunt name, file.py:attr, or package.module:attr |
| `-p, --param PARAM` | name=value (JSON or plain text) (repeatable) |
| `--engine {defender,sentinel,adx}` | where to run it (default defender) |
| `--timespan TIMESPAN` | e.g. 7d, P7D, or start/end ISO 8601 |
| `--tenant-id TENANT_ID` | directory (tenant) ID (default $CINDERTRACE_TENANT_ID) |
| `--client-id CLIENT_ID` | app registration's client ID (default $CINDERTRACE_CLIENT_ID) |
| `--device` | sign in with a device code instead of the browser |
| `--workspace WORKSPACE` | Log Analytics workspace ID (for --engine sentinel) |
| `--cluster CLUSTER` | Data Explorer cluster URL (for --engine adx; default $CINDERTRACE_ADX_CLUSTER) |
| `--database DATABASE` | database name (for --engine adx; default $CINDERTRACE_ADX_DATABASE) |
| `--csv CSV` | also write the results to this CSV file |
| `--json JSON` | also write the results (with column types) to this JSON file |
| `--max-rows MAX_ROWS` | rows to show in the terminal (default 25) |
| `--max-width MAX_WIDTH` | characters per column before cutting off (default 40) |
| `--list` | show each result as a list, one field per line with nothing cut off, instead of a table |
| `--pivot HUNT` | then run this hunt on the values found (repeat to go further; -p lookback applies to each) (repeatable) |
| `--pivots` | also list the hunts the result can lead to |
| `--check CHECK` | COLUMN=v1,v2 : report which values appear in COLUMN |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace run bruteforce --engine adx
cindertrace run bruteforce --engine defender --timespan 7d --csv out.csv
cindertrace run who_had_attachment -p attachment=Invoice.docm --engine defender --pivot inbox_rules
cindertrace run encoded_powershell --engine sentinel --workspace <workspace-id>
cindertrace run my_hunts.py:new_admin_logons --engine defender --device
```

### `cindertrace schema gen`

Generate Python Table classes from schema JSON.

Writes Python Table classes from a schema JSON file, to import in your hunts.

```
cindertrace schema gen [-h] -o OUT [--env-file PATH] json_file
```

| Option | Meaning |
|---|---|
| `json_file` | a schema JSON file (from `schema pull`) |
| `-o, --out OUT` | Python file to write (required) |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace schema gen tenant.json -o tenant_tables.py
```

### `cindertrace schema pull`

Read schemas from Defender with getschema.

Runs `getschema` against Defender for each table and writes the columns to JSON.
Use it to catch schema changes in your tenant.

```
cindertrace schema pull [-h] -o OUT [--tenant-id TENANT_ID] [--client-id CLIENT_ID] [--device] [--env-file PATH] tables [tables ...]
```

| Option | Meaning |
|---|---|
| `tables …` | table names, e.g. DeviceEvents DeviceLogonEvents |
| `-o, --out OUT` | schema JSON to write (required) |
| `--tenant-id TENANT_ID` | directory (tenant) ID (default $CINDERTRACE_TENANT_ID) |
| `--client-id CLIENT_ID` | app registration's client ID (default $CINDERTRACE_CLIENT_ID) |
| `--device` | sign in with a device code instead of the browser |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace schema pull DeviceEvents DeviceLogonEvents -o tenant.json
```

### `cindertrace schema tables`

List the built-in Defender tables.

Lists the 23 built-in Defender tables with their column counts and descriptions.
Every column is in [SCHEMA.md](SCHEMA.md).

```
cindertrace schema tables [-h] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace schema tables
```

### `cindertrace login`

Sign in once and cache the token.

Signs in once and caches the refresh token, so later commands don't open the browser.
The token for each service is separate: log in per engine.

```
cindertrace login [-h] [--engine {defender,sentinel,adx}] [--cluster CLUSTER] [--tenant-id TENANT_ID] [--client-id CLIENT_ID] [--device] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--engine {defender,sentinel,adx}` | which service to get a token for (default defender) |
| `--cluster CLUSTER` | Data Explorer cluster URL (for --engine adx; default $CINDERTRACE_ADX_CLUSTER) |
| `--tenant-id TENANT_ID` | directory (tenant) ID (default $CINDERTRACE_TENANT_ID) |
| `--client-id CLIENT_ID` | app registration's client ID (default $CINDERTRACE_CLIENT_ID) |
| `--device` | sign in with a device code instead of the browser |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace login
cindertrace login --engine adx --cluster $CINDERTRACE_ADX_CLUSTER
cindertrace login --device
```

### `cindertrace logout`

Delete cached sign-in tokens.

Deletes `~/.cindertrace/tokens.json`.

```
cindertrace logout [-h] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace logout
```

### `cindertrace adx upload`

Generate a lab (timestamps relative to now) and upload it as tables.

Generates fake Defender data with timestamps relative to now (so `ago()` works) and
uploads it as real tables in your test database, inside a `cindertrace` folder. It
replaces earlier uploads, and refuses to touch tables outside that folder.

```
cindertrace adx upload [-h] [--cluster CLUSTER] [--database DATABASE] [--tenant-id TENANT_ID] [--client-id CLIENT_ID] [--device] [--rows ROWS] [--seed SEED] [--days DAYS] [--scenario {phishing,bruteforce,inbox_rule,password_spray}] [--tables [TABLES ...]] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--cluster CLUSTER` | default: $CINDERTRACE_ADX_CLUSTER |
| `--database DATABASE` | default: $CINDERTRACE_ADX_DATABASE |
| `--tenant-id TENANT_ID` | directory (tenant) ID (default $CINDERTRACE_TENANT_ID) |
| `--client-id CLIENT_ID` | app registration's client ID (default $CINDERTRACE_CLIENT_ID) |
| `--device` | sign in with a device code instead of the browser |
| `--rows ROWS` | fake rows per table (default 1000) |
| `--seed SEED` | random seed (default 7) |
| `--days DAYS` | spread the events over the last N days (default 5) |
| `--scenario {phishing,bruteforce,inbox_rule,password_spray}` | plant an attack scenario (repeatable) |
| `--tables TABLES` | only these tables |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace adx upload --scenario phishing --scenario bruteforce
cindertrace adx upload --rows 5000 --days 14 --seed 3
cindertrace adx upload --tables DeviceLogonEvents DeviceInfo --scenario bruteforce
```

### `cindertrace adx tables`

List the tables cindertrace uploaded.

Lists the tables in the `cindertrace` folder.

```
cindertrace adx tables [-h] [--cluster CLUSTER] [--database DATABASE] [--tenant-id TENANT_ID] [--client-id CLIENT_ID] [--device] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--cluster CLUSTER` | default: $CINDERTRACE_ADX_CLUSTER |
| `--database DATABASE` | default: $CINDERTRACE_ADX_DATABASE |
| `--tenant-id TENANT_ID` | directory (tenant) ID (default $CINDERTRACE_TENANT_ID) |
| `--client-id CLIENT_ID` | app registration's client ID (default $CINDERTRACE_CLIENT_ID) |
| `--device` | sign in with a device code instead of the browser |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace adx tables
```

### `cindertrace adx drop`

Drop every table cindertrace uploaded (nothing else).

Drops every table in the `cindertrace` folder, and nothing else.

```
cindertrace adx drop [-h] [--cluster CLUSTER] [--database DATABASE] [--tenant-id TENANT_ID] [--client-id CLIENT_ID] [--device] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--cluster CLUSTER` | default: $CINDERTRACE_ADX_CLUSTER |
| `--database DATABASE` | default: $CINDERTRACE_ADX_DATABASE |
| `--tenant-id TENANT_ID` | directory (tenant) ID (default $CINDERTRACE_TENANT_ID) |
| `--client-id CLIENT_ID` | app registration's client ID (default $CINDERTRACE_CLIENT_ID) |
| `--device` | sign in with a device code instead of the browser |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace adx drop
```

### `cindertrace collect windows`

Read Windows event logs, on this computer or others, into WindowsEvent.

Reads Windows event log channels on this computer into the `WindowsEvent` table of a local
lab store (`collected.db` unless you name one), then the lab runs hunts over them. Nothing is
installed and nothing on the computer changes: it runs the read-only PowerShell script that ships
with cindertrace, without a shell and with a time limit, and leaves the execution policy alone.
Events already stored are skipped. A channel that can't be read is reported after the others
are stored. [COLLECT.md](COLLECT.md) explains the script and its output.

```
cindertrace collect windows [-h] [--computer NAME] [--user NAME] [--use-ssl] [--channel NAME] [--since SINCE] [--event-id ID] [--max-events MAX_EVENTS] [--timeout TIMEOUT] [--sqlite FILE | --save DIR] [--from-file FILE] [--powershell PATH] [--dry-run] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--computer NAME` | read this computer instead, over PowerShell remoting: a name or IPv4 address (repeat for more, up to 32; they are read one after another) (repeatable) |
| `--user NAME` | the account to connect with, such as LAB-VM\ct_reader; its password is asked for and never stored (default: the account you are signed in with) |
| `--use-ssl` | connect over HTTPS; the computer's certificate must be trusted here |
| `--channel NAME` | a channel to read, such as Security, System or Microsoft-Windows-Sysmon/Operational (repeat for more, up to 16) (repeatable) |
| `--since SINCE` | how far back: 30m, 12h, 7d, 1d12h, or an ISO 8601 time (default 1d) |
| `--event-id ID` | only this event ID (repeat for more, up to 20) (repeatable) |
| `--max-events MAX_EVENTS` | the most events per channel, newest first (default 5000, at most 200000) |
| `--timeout TIMEOUT` | stop the collector after this many seconds; nothing is stored then (default 300) |
| `--sqlite FILE` | the SQLite lab database to add the events to (default collected.db) |
| `--save DIR` | a lab folder to add the events to instead |
| `--from-file FILE` | store a file the collector script wrote, instead of running it |
| `--powershell PATH` | full path of the PowerShell to use (default: Windows PowerShell under %%SystemRoot%%) |
| `--dry-run` | check the arguments and print the command that would run; read nothing |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace collect windows --channel Security --channel System --since 1d
cindertrace collect windows --channel Security --event-id 4624 --event-id 4625 --since 12h
cindertrace collect windows --channel Microsoft-Windows-Sysmon/Operational --since 2h --dry-run
cindertrace collect windows --from-file events.jsonl --sqlite collected.db
cindertrace lab examples/windows_hunts.py:failed_logons --sqlite collected.db
```

### `cindertrace collect linux`

Read this Linux computer's journal or syslog files and running processes.

Reads this Linux computer's logs into the `Syslog` table and its running processes into
`DeviceProcessEvents`, in a local lab store (`collected.db` unless you name one). Logs come from
the journal, or from syslog text files when there is no `journalctl`. Nothing is installed and
nothing on the computer changes: it runs the read-only shell script that ships with cindertrace
with `/bin/sh`, without a shell command line, with a fixed PATH and a time limit. Rows already
stored are skipped. A source that can't be read is reported after the others are stored.
[COLLECT.md](COLLECT.md) explains the script and its output.

```
cindertrace collect linux [-h] [--logs {auto,journal,files,none}] [--log-file PATH] [--unit NAME] [--identifier NAME] [--priority LEVEL] [--no-processes] [--since SINCE] [--max-entries MAX_ENTRIES] [--timeout TIMEOUT] [--sqlite FILE | --save DIR] [--from-file FILE] [--dry-run] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--logs {auto,journal,files,none}` | which logs: auto (the journal, or syslog text files when there is no journalctl), journal, files or none (default auto) |
| `--log-file PATH` | a syslog text file to read, as an absolute path (repeat for more, up to 16; default: whichever of /var/log/syslog, messages, auth.log and secure exist) (repeatable) |
| `--unit NAME` | journal: only this systemd unit, such as ssh.service (repeat for more, up to 16) (repeatable) |
| `--identifier NAME` | journal: only this syslog identifier, such as sshd or sudo (repeat, up to 16) (repeatable) |
| `--priority LEVEL` | journal: this level and more severe: 0-7 or emerg, alert, crit, err, warning, notice, info, debug |
| `--no-processes` | read only the logs |
| `--since SINCE` | how far back to read logs: 30m, 12h, 7d, 1d12h, or an ISO 8601 time (default 1d) |
| `--max-entries MAX_ENTRIES` | the most log entries per source, newest first (default 5000, at most 100000) |
| `--timeout TIMEOUT` | stop the collector after this many seconds; nothing is stored then (default 300) |
| `--sqlite FILE` | the SQLite lab database to add the rows to (default collected.db) |
| `--save DIR` | a lab folder to add the rows to instead |
| `--from-file FILE` | store a file the collector script wrote, instead of running it |
| `--dry-run` | check the arguments and print the command that would run; read nothing |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace collect linux --since 1d
cindertrace collect linux --since 12h --identifier sshd --identifier sudo --priority warning
sudo cindertrace collect linux --logs files --log-file /var/log/auth.log --no-processes
cindertrace collect linux --since 2h --dry-run
cindertrace collect linux --from-file host.jsonl --sqlite collected.db
cindertrace lab examples/unix_hunts.py:ssh_failed_logons --sqlite collected.db
```

### `cindertrace collect macos`

Read this Mac's unified log and running processes.

Reads this Mac's unified log into the `Syslog` table and its running processes into
`DeviceProcessEvents`, like `collect linux`. The unified log is large, so the default window
is one hour and Info and Debug entries are left out unless you ask for them; `--subsystem`
and `--process` narrow it further.

```
cindertrace collect macos [-h] [--no-logs] [--subsystem NAME] [--process NAME] [--info] [--debug] [--no-processes] [--since SINCE] [--max-entries MAX_ENTRIES] [--timeout TIMEOUT] [--sqlite FILE | --save DIR] [--from-file FILE] [--dry-run] [--env-file PATH]
```

| Option | Meaning |
|---|---|
| `--no-logs` | read only the running processes |
| `--subsystem NAME` | only this subsystem, such as com.apple.xpc.launchd (repeat for more, up to 16) (repeatable) |
| `--process NAME` | only entries from this process, such as sshd (repeat for more, up to 16) (repeatable) |
| `--info` | include Info entries (left out by default) |
| `--debug` | include Debug entries (left out by default) |
| `--no-processes` | read only the logs |
| `--since SINCE` | how far back to read logs: 30m, 12h, 7d, 1d12h, or an ISO 8601 time (default 1h) |
| `--max-entries MAX_ENTRIES` | the most log entries per source, newest first (default 5000, at most 100000) |
| `--timeout TIMEOUT` | stop the collector after this many seconds; nothing is stored then (default 300) |
| `--sqlite FILE` | the SQLite lab database to add the rows to (default collected.db) |
| `--save DIR` | a lab folder to add the rows to instead |
| `--from-file FILE` | store a file the collector script wrote, instead of running it |
| `--dry-run` | check the arguments and print the command that would run; read nothing |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace collect macos --since 1h
cindertrace collect macos --since 6h --subsystem com.apple.TCC --subsystem com.apple.xpc.launchd
cindertrace collect macos --since 30m --process sshd --process sudo --info
cindertrace collect macos --no-logs
cindertrace lab examples/unix_hunts.py:running_from_temp --sqlite collected.db
```

### `cindertrace csv`

Preview how a CSV maps onto a table.

Shows which table column each CSV header maps to (matched ignoring case and punctuation),
which headers are ignored, and which table columns would stay empty. Nothing is loaded; use
`CsvMapping` in Python to rename or convert columns, then `LabStore.load_csv`.

```
cindertrace csv [-h] [--env-file PATH] table file
```

| Option | Meaning |
|---|---|
| `table` | table name, e.g. DeviceLogonEvents |
| `file` | the CSV file |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace csv DeviceLogonEvents exported_logons.csv
```

### `cindertrace env export`

Print a settings file as commands for your shell.

Prints a settings file as commands for your shell, with every value quoted so nothing in
it runs. Load the output into the current terminal as shown. A file that holds a secret
(a name ending in SECRET, PASSWORD or _TOKEN) is refused.

```
cindertrace env export [-h] [--shell {sh,bash,zsh,pwsh,powershell,cmd}] [--env-file PATH] [file]
```

| Option | Meaning |
|---|---|
| `file` | settings file (default: --env-file, then $CINDERTRACE_ENV_FILE, then .env) |
| `--shell {sh,bash,zsh,pwsh,powershell,cmd}` | shell to write for (default: pwsh on Windows, sh elsewhere) |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
eval "$(cindertrace env export .env)"
cindertrace env export .env.work --shell pwsh | Out-String | Invoke-Expression
```

### `cindertrace env check`

List each setting and where it comes from, without values.

Lists every setting cindertrace reads, and any extra name in the file, with where its value
comes from: `environment`, `file` (only the file has it), `environment (file differs)` or
`not set`. Values are never printed, so the output is safe to paste.

```
cindertrace env check [-h] [--env-file PATH] [file]
```

| Option | Meaning |
|---|---|
| `file` | settings file to compare (default: --env-file, then $CINDERTRACE_ENV_FILE) |
| `--env-file PATH` | load settings from this file first; variables already set win (default $CINDERTRACE_ENV_FILE) |

Examples:

```bash
cindertrace env check
cindertrace env check .env.work
```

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

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/cli.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
