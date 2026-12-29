<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/collect.svg" alt="cindertrace: Host collection" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Collecting from Windows, Linux and macOS

`cindertrace collect` reads a computer's own logs on demand into a local lab store, so the lab runs the same
pipe-style hunts over them that you write for Defender or Sentinel. Each collector runs on the computer it
reads, installs nothing and only reads. On Windows it can also read other computers.

| Command | Reads | Into |
|---|---|---|
| `collect windows` | event log channels | `WindowsEvent` |
| `collect windows --computer NAME` | the same, on another Windows computer | `WindowsEvent` |
| `collect linux` | the journal (or syslog text files), and running processes | `Syslog`, `DeviceProcessEvents` |
| `collect macos` | the unified log, and running processes | `Syslog`, `DeviceProcessEvents` |

Windows is sections 1 to 6; [Linux and macOS](#linux-and-macos) are sections 7 to 12;
[another Windows computer](#another-windows-computer), with a test lab on a VM, is sections 13 to 17.

# Windows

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

# Linux and macOS

`cindertrace collect linux` and `cindertrace collect macos` read the computer they run on: log entries go
into a `Syslog` table and the processes running at that moment into `DeviceProcessEvents`.

```bash
cindertrace collect linux --since 1d
cindertrace lab examples/unix_hunts.py:ssh_failed_logons --sqlite collected.db

cindertrace collect macos --since 1h --subsystem com.apple.TCC
cindertrace lab examples/unix_hunts.py:running_from_temp --sqlite collected.db
```

- **Nothing is installed.** It runs when you ask, and only then.
- **It only reads.** The script runs `journalctl`, `tail`, `log show`, `ps`, `id` and `readlink` with fixed
  arguments, and nothing else that touches the system. It writes no file, and changes no setting or log.
- **The data stays here.** Rows go into `collected.db` (or the file or folder you name), which `.gitignore`
  covers, as it does `*.jsonl`. Collected logs and process lists are work data: don't commit, upload or
  paste them.

## 7. What happens when you run it

1. **The arguments are checked** in Python before anything runs: `--since`, `--max-entries` (1 to 100000 per
   source), unit, identifier, subsystem and process names (letters, digits and a few marks, up to 16 of
   each), `--priority` (0 to 7 or a level name) and log file paths (absolute, no `.` or `..` parts).
2. **`/bin/sh` runs the script, without a shell command line.** cindertrace passes the program and each
   argument as separate items, so no value is ever read as code. It sets a fixed `PATH`
   (`/usr/bin:/bin:/usr/sbin:/sbin`) and the C locale, so nothing in your own environment changes which
   programs run or how text is read.
3. **The script checks the arguments again**, because a person may run it by hand, then turns off
   filename expansion and splits words only at newlines.
4. **Each source is read by one command** and its output passes through `awk`, which numbers the lines,
   keeps the newest `--max-entries`, and wraps each one as an escaped JSON string. A log message or a
   command line can hold any text, but it always arrives as text: it can never look like a record.
5. **The output is checked as a whole.** It must start with a `start` line, give every section a
   `section_start`, lines numbered 1, 2, 3 with none missing, a `section_lines` count that matches, and a
   `section_end`, and finish with an `end` line. Anything cut short or out of place is refused, so a
   half-finished run never looks complete. After `--timeout` seconds (default 300) the script and every
   command it started are stopped and nothing is stored.
6. **Lines become rows** (section 10), and rows already stored are skipped, so collecting overlapping
   windows is safe.
7. **Each source's result is shown.** A source that couldn't be read is listed, the others are still
   stored, and the command ends with an error naming it.

`--dry-run` stops after step 1 and prints the exact command.

## 8. The script

The script is `src/cindertrace/collect/collect_unix.sh`, one POSIX shell script for both systems;
`python -c "from cindertrace.collect import unix; print(unix.SCRIPT)"` prints where it is installed. It runs
under any POSIX `sh`, the macOS `/bin/sh` included, with `set -u`, and uses no shell extensions.

What it runs for each source:

| Section | Command |
|---|---|
| `journal` | `journalctl --output=json --no-pager --quiet --since <start> --lines <max+1>`, plus `--unit=`, `--identifier=`, `--priority=` |
| `file:<path>` | `tail -n <max+1> <path>`; by default whichever of `/var/log/syslog`, `messages`, `auth.log` and `secure` exist |
| `unified_log` | `log show --style ndjson --start <start>`, plus `--info`, `--debug` and a `--predicate` built from `--subsystem` and `--process` |
| `processes` | `ps -A -ww -o pid= -o ppid= -o uid= -o lstart= -o args=` |
| `process_names` | `ps -A -o pid= -o comm=` |
| `process_users` | `id -nu <uid>` for each account that runs a process |
| `process_images` | `readlink /proc/<pid>/exe` for each process (Linux only) |

Run it by hand to see what it reads:

```bash
script=$(python -c "from cindertrace.collect import unix; print(unix.SCRIPT)")
sh "$script" --os linux --source logs --start-utc 2026-12-20T00:00:00Z --max-entries 5
sh "$script" --os linux --source logs --source processes --start-utc 2026-12-20T00:00:00Z > host.jsonl
cindertrace collect linux --from-file host.jsonl
```

| Option | Meaning |
|---|---|
| `--os` | `linux` or `macos`; the script refuses to run on the other system |
| `--source` | `logs` (the journal, or text files when there is no `journalctl`; the unified log on macOS), `journal`, `syslog_files`, `unified_log`, `processes`; repeat for more |
| `--start-utc` | log entries from this UTC time, `yyyy-mm-ddTHH:MM:SSZ` |
| `--max-entries` | the most entries kept per log source, newest first (default 5000) |
| `--unit`, `--identifier`, `--priority` | narrow the journal |
| `--file` | a syslog text file, as an absolute path |
| `--subsystem`, `--process`, `--info`, `--debug` | narrow the unified log |

### Its output

One JSON object per line:

```
{"kind":"start","protocol":1,"os":"linux","hostname":"web-01","kernel":"6.8.0-49-generic","uid":1000,"pid":5120,"journal_access":"full","utc_offset":"-0800","now_utc":"2026-12-21T08:00:00Z","start_utc":"2026-12-20T08:00:00Z","max_entries":5000,"sections":["journal","processes","process_names","process_users","process_images"]}
{"kind":"section_start","section":"journal"}
{"kind":"line","section":"journal","n":1,"text":"{\"__REALTIME_TIMESTAMP\":\"1766217600000000\",\"MESSAGE\":\"Failed password for root ...\",...}"}
{"kind":"section_lines","section":"journal","lines":1,"seen":1}
{"kind":"section_end","section":"journal","status":"ok","exit":0,"message":""}
...
{"kind":"end","sections":5}
```

`seen` larger than `lines` means `--max-entries` was reached and older entries were left out. `pid` is the
script's own process, so its `ps`, `awk` and other children are left out of the process list.

| `status` | Meaning |
|---|---|
| `ok` | read to the end |
| `limited` | the journal was read, but this account sees only its own entries (not root, nor in `systemd-journal`, `adm` or `wheel`) |
| `not_found` | the command or file isn't there |
| `access_denied` | this account can't read the file |
| `failed` | the command stopped with an error; `exit` is its status |

A bad argument gives one `{"kind":"error","code":"bad_request",...}` line and exit code 2; running it on the
other system gives `"code":"unsupported"` and exit code 1.

## 9. Why these tables

**Logs go into `Syslog`**, the table Azure Monitor and Sentinel use for Linux logs, without the
workspace-only columns. A hunt written against it runs unchanged on a workspace that collects syslog.

**Processes go into `DeviceProcessEvents`**, Defender's process table. Two other Microsoft tables were
considered: `VMProcess` (VM insights) describes running processes too, but has no parent process, which most
process hunts need; Defender's Linux and macOS sensors report processes in `DeviceProcessEvents`, so hunts
you already have for those machines read the collected rows as they are. The difference: Defender records
each process when it starts, and the collector records the processes running when it runs. So:

- `Timestamp` is when the collector saw the process; `ProcessCreationTime` is when it started. A hunt
  filtered on `Timestamp > ago(1d)` sees everything running now, however long ago it started.
- `ActionType` is `ProcessRunning` (Defender's own rows say `ProcessCreated`).
- A process that started and ended between two runs is never seen. Collecting again adds the processes
  that are new since; one seen before keeps its first row.

## 10. The rows

**Journal entries** (Linux): `Facility` and `SeverityLevel` use syslog's names (`auth`, `authpriv`,
`daemon`; `err`, `warning`, `notice`), `ProcessName` is the syslog identifier (`sshd`, `sudo`) or else the
command name, `HostName` the host the entry names. A message the journal stores as bytes is decoded as
UTF-8, with `\ufffd` for anything that isn't.

**Syslog text files** (Linux without a journal, or with `--logs files`): both the classic
`Dec 20 18:00:00 host sshd[812]: ...` lines and lines with an ISO 8601 time are read. A classic line has no
year or offset, so it is read in the computer's own offset, in the year that puts it at most a day after
the collection. Only lines inside the window are kept. Text files don't say the facility or severity, so
those stay empty; prefer the journal where there is one.

**Unified log entries** (macOS): `Facility` holds the subsystem (`com.apple.xpc.launchd`), because the
unified log has no syslog facility; the category is not kept. `SeverityLevel` maps the message type: Fault
is `crit`, Error `err`, Default `notice`, Info `info`, Debug `debug`. `ProcessName` is the process image's
file name.

**Processes:** `FileName` and `FolderPath` come from the process image (on Linux `/proc/<pid>/exe`, which
only root can read for other accounts' processes; on macOS from `ps`). `ProcessCommandLine` is the full
command line, `AccountName` the account, and the `InitiatingProcess*` columns describe the parent (and
`InitiatingProcessParent*` the grandparent) from the same snapshot. `AdditionalFields` holds `Uid`,
`SnapshotTime`, `KernelThread: true` for Linux kernel threads and `ImageDeleted: true` for a process whose
file has been deleted since it started, a common sign of something hiding.

```python
from cindertrace import F, project, where
from cindertrace.schema.defender import DeviceProcessEvents as P
from cindertrace.schema.syslog import Syslog as S

sudo = (S | where(S.TimeGenerated > F.ago("1d"), S.ProcessName == "sudo", S.SyslogMessage.contains("COMMAND=")))
temp = (P | where(P.FolderPath.startswith("/tmp/")) | project(P.DeviceName, P.ProcessCommandLine, P.AccountName))
```

This mapping follows Microsoft's description of the tables; it hasn't been compared with rows from a real
workspace or a Defender sensor.

## 11. When it doesn't work

| Code | What it means | What to do |
|---|---|---|
| `collect_bad_request` | an argument is out of range | `cindertrace collect linux --help` lists the limits |
| `collector_unavailable` | not the system you named, or no `/bin/sh` | run it on that computer, or run the script there and use `--from-file` |
| `collect_timeout` | it ran past `--timeout` | a shorter `--since`, a filter, a lower `--max-entries`, or a larger `--timeout` |
| `collector_output` | the output was cut short or malformed | run the script by hand and look at its output |
| `source_read` | a source couldn't be read | `sudo` for `auth.log` or `secure`; `journalctl` or `log` must be on the computer |

Seeing only some of the journal is not an error: the summary says so (`limited`), and `sudo` or an account
in the `systemd-journal` or `adm` group reads it all. Without root, processes of other accounts have no
`FolderPath` on Linux; the summary counts them.

On macOS, `log show` over a long window is slow: start with `--since 1h` or a `--subsystem`, and raise
`--timeout` for longer windows. Messages the system marks private show as `<private>`.

## 12. What has been tested on Linux and macOS

The script runs in CI on every push under four POSIX shells and four versions of `awk`, against stand-in
reading commands (`tests/collect_unix/fake_host.sh`) that serve fixed journal, unified log and `ps`
output. That covers its argument checks, filters, limits, escaping, statuses and output format. Two more CI
jobs run it against the real computer: one on Ubuntu (journal and processes) and one on macOS (unified log
and processes).

# Another Windows computer

`--computer` reads another Windows computer over PowerShell remoting, the way Windows administrators already
run commands on other machines:

```powershell
cindertrace collect windows --computer LAB-VM --user LAB-VM\ct_reader --channel Security --channel System --since 1d
cindertrace lab examples/windows_hunts.py:failed_logons --sqlite collected.db
```

It starts from a Windows computer. Only read computers you own or are allowed to read: remote collection
signs in over the network, and security tools notice it.

## 13. What happens when you run it

1. **Everything is checked first**: the names, then the same limits as a local run. With `--user` you are
   asked for the password once. It is never stored, and never on a command line: it goes to the one
   PowerShell process that connects, in its environment, and is removed from there as the script starts.
2. **One session opens to the computer.** The collector script is sent over it and runs there in memory. No
   file is copied to the computer and nothing is installed. The script itself is the one a local run uses, so
   it only calls `Get-WinEvent`.
3. **The events come back** as the same JSON lines, are checked the same way, and go into the store on the
   computer you ran the command on.
4. **The session closes.** The other computer's own logs will show the sign-in and the script, as they should.

Repeat `--computer` for more (up to 32); they are read one after another. One that can't be reached doesn't
stop the others. A refused sign-in does stop the run, because repeating it could lock the account.

| Your computers | Use |
|---|---|
| in the same domain | `--computer NAME`; you connect as yourself |
| not in a domain, such as a VM at home | `--user` as well, and the setup in section 14 |
| over HTTPS | `--use-ssl`; the computer needs an HTTPS listener and a certificate this computer trusts |

Execution policy applies to script files, so it is checked on the computer you run the command on. The other
computer receives commands over its session, not a file, so its own policy doesn't come into it. Who may
connect is what protects it.

From Python: `collect_windows(store, ["Security"], computer="LAB-VM", user=r"LAB-VM\ct_reader", password=...)`.

## 14. A test lab on a VM

You need a Windows computer and a Windows VM that can reach each other. Neither has to be a work machine, and
the scripts refuse to change a computer that is joined to a domain. They are in `scripts/windows` of the
repository (**Code > Download ZIP** on GitHub gets them without git).

| Script | Where | What it does |
|---|---|---|
| `setup_target.ps1` | the VM, once, as administrator | makes the account `ct_reader`, which can only connect and read logs; turns on remoting for the VM's own subnet; records logons and new processes |
| `setup_controller.ps1` | your computer, once, as administrator | adds the VM to TrustedHosts and checks that it answers |
| `make_test_activity.ps1` | the VM, whenever you like, as administrator | makes 6 failed logons and one new service, all harmless |
| `collect_and_hunt.ps1` | your computer | collects from this computer and the VM, then runs the example hunts |

Windows doesn't run scripts until you allow it. To allow them in one PowerShell window only, then unblock the
downloaded files:

```powershell
Set-ExecutionPolicy -Scope Process RemoteSigned
Get-ChildItem .\scripts\windows\*.ps1 | Unblock-File
```

**In the VM**, in Windows PowerShell as administrator. Take a snapshot of the VM first if you can. It asks you
to choose a password and ends by printing the VM's name and address:

```powershell
.\scripts\windows\setup_target.ps1
.\scripts\windows\make_test_activity.ps1
```

**On your computer**, in Windows PowerShell as administrator, once:

```powershell
.\scripts\windows\setup_controller.ps1 -Computer LAB-VM
```

**Then collect and hunt**, with cindertrace installed:

```powershell
.\scripts\windows\collect_and_hunt.ps1 -Computer LAB-VM -User LAB-VM\ct_reader -Since 2h
```

`failed_logons` should show `ct_nobody` and `new_services` should show `cindertrace-lab-test`, both on the VM.
Without `-Computer` the script reads only this computer, which needs no setup at all. If the VM's name isn't
found, use its IP address in its place after `-Computer`, and keep its name in `-User`.

**To put everything back:** `setup_target.ps1 -Undo` in the VM and `setup_controller.ps1 -Computer LAB-VM -Undo`
on your computer.

## 15. What the setup changes, and why it is limited

- **The account isn't an administrator.** It is in two built-in groups: Remote Management Users (may connect)
  and Event Log Readers (may read logs, Security included).
- **Only the VM's own subnet can connect.** The firewall rules for remoting are narrowed to it.
- **TrustedHosts holds the names you gave, never `*`.** Outside a domain, a listed computer isn't asked to
  prove who it is, so keep the list to your own test machines. PowerShell remoting encrypts what it sends
  after sign-in, over HTTP too.
- **`setup_target.ps1` saves what was there** in `C:\ProgramData\cindertrace-lab` before it changes anything,
  and `-Undo` puts it back.

## 16. When connecting doesn't work

A failed connection is a `remote_connect` error with a hint. Its `reason` is PowerShell's own name for it.

| `reason` | What it means | What to do |
|---|---|---|
| `AccessDenied`, `LogonFailure` | wrong name or password, or the account may not connect | write a local account as `LAB-VM\ct_reader`; run `setup_target.ps1` on the VM |
| `ServerNotTrusted`, `CannotUseIPAddress` | outside a domain, and not in TrustedHosts | run `setup_controller.ps1`, and use `--user` |
| `CannotConnect`, `NetworkPathNotFound`, `ComputerNotFound`, `WinRMOperationTimeout` | it doesn't answer | is it on, on the same network, and set up? `Test-WSMan LAB-VM` tries the connection alone |
| `12175` | the HTTPS certificate isn't trusted here | trust the certificate; there is no option to skip the check |
| `-2146959355` | the account isn't an administrator and connected to the computer it is on, which [Windows refuses](https://devblogs.microsoft.com/powershell/windows-security-change-affecting-powershell/) | to read this computer, leave out `--computer`; connecting to another computer isn't affected |
| `ConnectionLost` | it dropped part way | nothing from that computer was stored; run it again |

`collector_blocked` is about the computer you ran the command on: PowerShell refused the script there.

## 17. What has been tested for remote collection

The remoting script runs in CI under PowerShell 7, over a real remoting session into a second process on the
same computer, with a stand-in `Get-WinEvent`. A separate workflow, `windows-remote.yml`, does it for real on a
Windows Server machine that connects to itself. Windows allows that only for administrators, so it collects over
remoting as a temporary administrator, and checks `ct_reader` in two parts: that its sign-in is accepted, and
that it can read the logs when it runs the collector directly. `ct_reader` collecting from a second computer, Windows 10 or 11 as the target, a domain and
`--use-ssl` are checked by hand.

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/collect.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
