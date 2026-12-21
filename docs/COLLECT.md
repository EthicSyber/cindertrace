# Collecting Windows events

`cindertrace collect windows` reads event log channels on the Windows computer it runs on and adds the
events to a local lab store, as rows of a `WindowsEvent` table. The lab then runs the same pipe-style
hunts over them that you write for Defender or Sentinel.

```powershell
cindertrace collect windows --channel Security --channel System --since 1d
cindertrace lab examples/windows_hunts.py:failed_logons --sqlite collected.db
```

- **Nothing is installed.** It runs when you ask, and only then.
- **It only reads.** The collector calls `Get-WinEvent` and nothing else that touches the system: no
  file is written by the script, no log is cleared, no setting changes.
- **The data stays here.** Events go into `collected.db` (or the file or folder you name). `*.db`,
  `*.jsonl` and lab folders are in `.gitignore`. Collected logs are work data: don't commit, upload or
  paste them.

## 1. What happens when you run it

1. **The arguments are checked** in Python before anything runs: channel names (letters, digits, space
   and `. _ / -`, up to 16), `--since` (`30m`, `12h`, `7d`, `1d12h` or an ISO 8601 time), event IDs (0 to
   65535, up to 20) and `--max-events` (1 to 200000 per channel). A bad value stops here.
2. **PowerShell starts without a shell.** cindertrace passes the program and each argument as separate
   items, so no value is ever read as code. It uses Windows PowerShell at its fixed place under
   `%SystemRoot%` (never whatever is first on `PATH`), or the absolute path you give with `--powershell`.
   The flags are `-NoLogo -NoProfile -NonInteractive -File`: no profile scripts run, nothing can wait
   for input, and the execution policy is left as it is.
3. **The script checks the arguments again**, because a person may run it by hand.
4. **Events stream back** as JSON lines and are turned into rows as they arrive. After `--timeout`
   seconds (default 300) the process is stopped and nothing from that run is stored.
5. **The output is checked as a whole.** It must start with a `start` line, give every channel a
   `channel_start` and `channel_end` whose count matches the events that arrived, and finish with an
   `end` line. Anything cut short or out of place is refused, so a half-finished run never looks complete.
6. **Rows are stored**, skipping events already there (same computer, channel and record ID), so
   collecting overlapping windows is safe.
7. **Each channel's result is shown.** A channel that couldn't be read (not found, access denied,
   turned off) is listed, the others are still stored, and the command ends with an error naming it.

`--dry-run` stops after step 1 and prints the exact command.

## 2. The script

The script is `src/cindertrace/collect/collect_windows.ps1`; `python -c "from cindertrace.collect import
windows; print(windows.SCRIPT)"` prints where it is installed. It runs on Windows PowerShell 5.1 (part of
Windows) and PowerShell 7, with `Set-StrictMode -Version 3.0` and `$ErrorActionPreference = 'Stop'`.

Run it by hand to see what it reads:

```powershell
$script = python -c "from cindertrace.collect import windows; print(windows.SCRIPT)"
& $script -Channel System -StartUtc 2026-12-20T00:00:00Z -MaxEvents 5
& $script -Channel Security,System -StartUtc 2026-12-20T00:00:00Z -EventId 4624,4625 > events.jsonl
cindertrace collect windows --from-file events.jsonl
```

| Parameter | Meaning |
|---|---|
| `-Channel` | channel names; an array or one comma-separated string |
| `-StartUtc` | events created at or after this UTC time, `yyyy-MM-ddTHH:mm:ssZ` |
| `-MaxEvents` | the most events per channel, newest first (default 5000) |
| `-EventId` | only these event IDs; an array or one comma-separated string |

### Its output

One JSON object per line, ASCII only (other characters are `\uXXXX` escapes, so the console's code page
can't change them):

```
{"kind":"start","protocol":1,"computer":"WS-1037","powershell":"5.1.22621.4391","language_mode":"FullLanguage","start_utc":"2026-12-20T00:00:00Z","max_events":5000,"channels":["Security"],"event_ids":[4625]}
{"kind":"channel_start","channel":"Security"}
{"kind":"event","channel":"Security","level":"Information","xml":"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>...</Event>"}
{"kind":"channel_end","channel":"Security","status":"ok","count":1,"truncated":false,"message":""}
{"kind":"end","count":1}
```

| `status` | Meaning |
|---|---|
| `ok` | read to the end; `truncated: true` means `-MaxEvents` was reached and older events were not read |
| `not_found` | no channel by that name (`Get-WinEvent -ListLog *` lists them) |
| `access_denied` | this account can't read it |
| `disabled` | the channel exists but is turned off |
| `failed` | reading stopped part way; `message` says why and `count` how many arrived |

A bad argument gives one `{"kind":"error","code":"bad_request",...}` line and exit code 2; an unexpected
failure gives `"code":"unexpected"` and exit code 1.

## 3. The WindowsEvent table

Rows have the shape of the `WindowsEvent` table in a Sentinel workspace, without the workspace-only
columns (`TenantId`, `ManagementGroupName`, `EventOriginId` and the `_` ones). Every column is in
[SCHEMA.md](SCHEMA.md#windowsevent). The event's own fields are in `EventData`, by name and as text:

```python
from cindertrace import F, col, extend, summarize, where
from cindertrace.schema.windows import WindowsEvent as W

failed = (W
          | where(W.TimeGenerated > F.ago("1d"), W.EventID == 4625)
          | extend(user=F.tostring(W.EventData["TargetUserName"]))
          | summarize(failures=F.count(), by=col("User")))
```

- Named `<Data Name="X">` fields become `EventData.X`. Unnamed `<Data>` fields are a list in
  `EventData.Data`; `<Binary>` is `EventData.Binary`.
- Events that keep their fields in `<UserData>` (such as 1102, log cleared) have those fields in
  `EventData` too.
- `EventLevelName` is the level as Windows names it on that computer (so it may be in its language);
  where Windows has no name, it comes from the level number.
- XML that can't be read is kept whole in `RawEventData`, with `EventData` empty. XML with a DOCTYPE or
  entities is never parsed (event XML has neither).

This mapping follows Microsoft's description of the table; it hasn't been compared with rows from a
real workspace yet.

## 4. Querying what you collected

```powershell
cindertrace lab examples/windows_hunts.py:failed_logons --sqlite collected.db
cindertrace lab examples/windows_hunts.py:new_services --sqlite collected.db -p lookback='"7d"'
```

In Python:

```python
from cindertrace.engine import LabEngine
from cindertrace.lab import SqliteStore

with SqliteStore("collected.db") as store:
    LabEngine(store).execute(failed).show()
```

Or collect from Python:

```python
from cindertrace.collect import collect_windows

with SqliteStore("collected.db") as store:
    result = collect_windows(store, ["Security", "System"], since="1d", event_ids=[4624, 4625])
print(result.summary())
```

Keep collected events in their own file. A lab made with fake data has a fixed clock (1 June 2026), so
`ago()` there won't match real events; `collect` warns when it sees one.

## 5. When it doesn't work

Errors print a message, a hint and a code (see [REFERENCE.md](REFERENCE.md)).

| Code | What it means | What to do |
|---|---|---|
| `collect_bad_request` | an argument is out of range | `cindertrace collect windows --help` lists the limits |
| `collector_unavailable` | not Windows, or PowerShell isn't where expected | run it on the Windows computer, or pass `--powershell C:\full\path\pwsh.exe` |
| `collector_blocked` | the execution policy refused the script | `Get-ExecutionPolicy -List` shows which scope; cindertrace never bypasses it |
| `collect_timeout` | it ran past `--timeout` | a shorter `--since`, fewer channels, `--event-id`, or a larger `--timeout` |
| `collector_output` | the output was cut short or malformed | run the script by hand and look at its output |
| `channel_read` | a channel couldn't be read | the Security channel needs a terminal run as administrator, or an account in the local Event Log Readers group |

## 6. What has been tested where

The Python side runs in CI on every platform. The script is tested under PowerShell 7 with a stand-in
`Get-WinEvent` that serves fixed events, so its argument checks, filters, limits, per-channel statuses
and output format are covered. Running it against real event logs, under Windows PowerShell 5.1, and with
locked-down settings (AllSigned execution policy, Constrained Language mode) is checked by hand on Windows.
