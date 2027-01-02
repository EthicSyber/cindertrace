<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="docs/images/headers/changelog.svg" alt="cindertrace: Changelog" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="docs/QUICKSTART.md">Docs</a> · <a href="docs/API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Changelog

## Unreleased

**Collecting from other Windows computers**

- `cindertrace collect windows --computer NAME` reads another Windows computer's event logs over PowerShell
  remoting, into the same local store. Nothing is copied to it or installed on it. `--user` connects as another
  account (the password is asked for and never stored), `--use-ssl` uses HTTPS, and `--computer` can repeat.
  In Python: `collect_windows(store, channels, computer=..., user=..., password=...)`.
- Ready scripts in `scripts/windows` to try it on a VM: `setup_target.ps1`, `setup_controller.ps1`,
  `make_test_activity.ps1` and `collect_and_hunt.ps1`. The two setup scripts have `-Undo`.
- `RemoteConnectError` (`remote_connect`) says why a computer couldn't be read and what to try.
- [COLLECT.md](docs/COLLECT.md#another-windows-computer) has the VM walkthrough.

**Function names**

- **Changed:** a function name that looks misspelled now stops the query before it's sent. `F.tolowr(...)` gives
  "Did you mean tolower?", in subqueries, lets and steps after raw text too. If the name is right, write the
  call as text with `F.raw(...)`. A name that resembles nothing in KQL, such as a function saved in your
  workspace, only gets a warning. A misspelled aggregation was already an error; it now gets a suggestion too.
- `buildschema`, `count_distinctif`, `percentilew`, `percentilesw`, `percentilesw_array` and `variancepif` are
  accepted in `summarize`; they were refused as "not an aggregation". All but `percentilew` have their own `F`
  helper. The lab runs all of them except `buildschema`.
- Columns from an unnamed `percentiles(...)`, such as `percentile_Port_95`, can be used in later steps. The
  validator used to say they didn't exist.

## 0.2.0: hunts that pivot, host collection and clearer errors

Thirteen new hunts whose results lead into the next one, logs collected from Windows, Linux and macOS
computers into the lab, errors that say what to try next, and one way to load settings on every system.

**Upgrading from 0.1**

- The error classes have new names (listed under Errors). The old names still import, with a
  `DeprecationWarning`, and are removed in 0.3.
- A network failure now raises `EngineUnavailableError`, not `URLError`. Code that catches `URLError`
  around a query should catch `EngineUnavailableError` or `EngineError`.
- The lab's fake `CloudAppEvents` rows and the planted phishing attack hold more detail, so results saved
  from an earlier lab can differ for those.

The new hunts are tested in the lab. All 28 built-in hunts were also sent to a live Defender tenant, with
placeholder values and a one-day lookback: 22 ran without errors and 6 were skipped because the tenant doesn't
have their tables. That shows the queries are accepted there, not that their answers match the lab's. The new
hunts haven't been compared with a real cluster yet. The schema check passed on the same tenant, for the
tables it has.

**Hunts**

- Pivots: a result fills in the next hunt. `rs.pivots()` lists the hunts it can lead to,
  `rs.pivot("inbox_rules")` returns that hunt as a Query, and `cindertrace lab` and `run` take `--pivot HUNT`
  (repeatable) and `--pivots`. Your own hunts join in with `@hunt(takes=("users", "upn"))`.
- Email and mailboxes: `who_had_attachment` (a file name or SHA256: everyone who was sent it or had it on a
  device), `short_inbox_rules` (rules created recently with a name under 5 characters), `inbox_rules`,
  `mailbox_activity` and `mail_forwarding`.
- Endpoint: `who_visited` (a site or IP address), `who_ran` (a program or hash, renamed copies included) and
  `device_timeline`.
- Identity: `sign_ins_by_user`, `accounts_from_ip`, `password_spray`, `logon_triage` and `many_countries`.
- `--list` on `cindertrace lab` and `run` shows each result one field per line with nothing cut off.
- Lab: `plant_inbox_rule` (`--scenario inbox_rule`) and `plant_password_spray` (`--scenario password_spray`).
  Fake `CloudAppEvents` rows now carry a raw audit record with the user and, for inbox rules, the rule's
  settings. The planted phishing attack's programs and connections now carry the victim's full user name,
  as Defender records it.

**Collection**

- Linux and macOS: `cindertrace collect linux` reads the journal (or syslog text files
  where there is no `journalctl`) into a `Syslog` table, and `cindertrace collect macos` reads the
  unified log into the same table; both add the processes running at that moment to
  `DeviceProcessEvents`, with the parent's details in the `InitiatingProcess*` columns. The tables
  have the Sentinel and Defender shapes, so the same hunts run over them (`examples/unix_hunts.py`).
  Nothing is installed and the collector only reads: one bundled POSIX shell script
  (`collect_unix.sh`) runs under `/bin/sh` with a fixed PATH, arguments checked on both sides, every
  line of output numbered and escaped, and a time limit that stops the script and everything it
  started. Filters: `--unit`, `--identifier`, `--priority`, `--log-file` (Linux), `--subsystem`,
  `--process`, `--info`, `--debug` (macOS). Rows already stored are skipped. New error
  `SourceReadError` (`source_read`) under `CollectError`. How it works in `docs/COLLECT.md`.
- Windows: `cindertrace collect windows --channel ... --since ...` reads event log channels on the
  Windows computer it runs on into a `WindowsEvent` table in a local lab store (`collected.db` by
  default), in the shape of the Sentinel table, so the same pipe-style hunts run over it. Nothing is
  installed and the collector only reads: it runs the bundled `collect_windows.ps1` (strict mode,
  arguments checked on both sides) without a shell, with a time limit, and without touching the
  execution policy. Output is checked line by line and a cut-short run stores nothing. Duplicate events
  are skipped; channels that can't be read are reported after the rest are stored. `--from-file` stores
  output from running the script by hand, `--dry-run` prints the command. New errors under
  `CollectError`: `CollectorUnavailableError`, `CollectorBlockedError`, `CollectTimeoutError`,
  `CollectorOutputError`, `ChannelReadError`. Example hunts in `examples/windows_hunts.py`; how it works
  in `docs/COLLECT.md`.

**Errors**

- Every exception is now a `CinderException`, with `message`, `hint`, `code`, `query`,
  `details` and `to_dict()`. New engine errors replace the plain `EngineError` messages:
  `PermissionDeniedError` (401/403), `QueryRejectedError` (with `line`, `position` and a `^` under
  the spot when the engine reports it), `ThrottledError` (`retry_after`), `LimitExceededError`
  (`limit`: result size, memory, timeout, quota), `ControlCommandRefusedError` and
  `EngineUnavailableError` (5xx, and network failures, which used to surface as raw `URLError`).
  All of them are still `EngineError`. `QueryValidationError` carries the validator's `issues`.
- Renamed: `KqlError` is `CinderException`, `KqlValueError` is `QueryBuildError`, `KqlSchemaError`
  is `QueryValidationError`, `KqlLengthMismatchError` is `LengthMismatchError` and
  `KqlUnevenArgumentError` is `UnevenArgumentsError`. The old names still import, with a
  `DeprecationWarning`, and are removed in 0.3. `AuthError` moved to `cindertrace.errors` (it still
  imports from `cindertrace.auth`).
- Engine error messages read nested error bodies from Graph, Log Analytics and Data Explorer and
  keep the most specific reason (for example Kusto's `@message`), not just the outer "Bad request".
- A 429 for too many calls a minute is waited out and retried for as long as the engine says, in the
  `Retry-After` header or the message ("You can request again in 21 seconds"). A quota that takes more
  than two minutes to reset, or doesn't say when it does, raises `LimitExceededError` straight away.
- The command line prints cindertrace errors as `Error:` and `Hint:` lines and a one-line summary
  (`e.summary()`: code, engine, status, server code, position) with exit code 1, instead of a
  traceback. `CINDERTRACE_ERROR_LOG=path` appends each error to a JSON Lines file to search later.

**Settings files**

- `load_env()` and `--env-file PATH` (on every command, or `CINDERTRACE_ENV_FILE`)
  read `.env` files the same way on macOS, Linux and Windows. `cindertrace env export` prints a file
  for bash, zsh, PowerShell or cmd, with every value quoted. `cindertrace env check` shows where each
  setting comes from without printing values. Variables already set win over the file, and a file
  holding a secret is refused. SETUP, REFERENCE and TESTING use these instead of `set -a` and the
  PowerShell loop.

**Schema**

- 20 columns Microsoft documents for the email and click tables, which the validator used to refuse
  (now 833 columns). `EmailEvents`: `OriginalThreatTypes`, `OriginalDetectionMethods`,
  `OriginalConfidenceLevel`, `DistributionList`, `Context`, `To`, `Cc`, `ThreatClassification`,
  `RecipientDomain`, `IsFirstContact`. `EmailPostDeliveryEvents`: `ApproverUpn`, `SenderFromAddress`,
  `EmailDirection`, `SourceLocation`. `UrlClickEvents`: `AppName`, `AppVersion`, `SourceId`. `EmailUrlInfo`:
  `UrlChainId`, `UrlChainPosition`. `EmailAttachmentInfo`: `AdditionalFields`. They come from Microsoft's docs
  and haven't been compared with a live tenant yet. The lab's fake emails fill the ones it can; the same
  seed still gives the same data in every other column.

**Website and docs**

- The docs are also a website, [ethicsyber.github.io/cindertrace](https://ethicsyber.github.io/cindertrace/),
  with a [lab terminal](https://ethicsyber.github.io/cindertrace/play.html) that runs cindertrace in the
  browser on fake data, with six challenges to practise on.

## 0.1.1: fixes from the first live tenant

From the first full run against a live Defender tenant:

- Fix: Graph labels dynamic values with `"@odata.type"`, so an empty `{}` came back as a one-key dict.
  The Defender engine now removes those labels at any depth.
- Schema brought in line with a real tenant (now 813 columns):
  - removed Sentinel-only columns that advanced hunting doesn't have (`EntraIdSignInEvents`:
    `SourceSystem`, `TenantId`, `TimeGenerated`, `Type`; `IdentityInfo`: `TenantId`) and two that never
    existed on `DeviceEvents` (`InitiatingProcessIntegrityLevel`, `InitiatingProcessTokenElevation`);
  - `CloudAppEvents.Isp` is `ISP`, as the tenant returns it;
  - new columns on `AlertEvidence`, `AlertInfo`, `CloudAppEvents`, `DeviceEvents`, `DeviceFileEvents`,
    `DeviceInfo`, `EntraIdSpnSignInEvents`, `IdentityInfo` and `IdentityLogonEvents`.
- Tenant tests: new columns are reported rather than failed; drift in preview tables (`AgentsInfo`) is
  reported only; hunts whose tables the tenant lacks (no licence, or the role can't see them) are skipped
  with the reason. Dates inside dynamic values compare equal whichever engine wrote them.
- Fix: on Python 3.10, dates with a fraction and an offset (`...35.463000+00:00`) or Kusto's 7-digit
  fractions (`...50.7688641Z`) were left as text, or lost when a lab was saved, loaded or put in
  SQLite. The parser now reads only the fraction's digits. `F.datetime()` accepts Kusto's form too.
  New tests in `tests/test_dates.py`.
- Python 3.14 is tested in CI and listed as supported.
- `docs/SETUP.md`: step-by-step setup for the free Azure Data Explorer cluster and a Defender
  tenant (Entra app registration), for macOS, Linux and Windows, with notices at each step that
  commonly goes wrong and a troubleshooting table.

## 0.1.0: first release on PyPI

Since the start of the project:

- `cindertrace adx upload / tables / drop`: put the lab's fake Defender data, planted attacks
  included, into an Azure Data Explorer test database as real tables (only in its own `cindertrace` folder).
- Integration test that runs every hunt on that data in Azure and in the lab and compares the answers.
- The lab now treats a missing string as `""`, as Kusto does (strings are never null there).
- The lab matches a real cluster on all 44 parity cases and all 15 hunts (dcount and make_set keep
  `""`, `Column1` naming, `union_argN`, partition null keys, prev/next defaults, dates in dynamic).
- `Hearth.show(vertical=True, skip_empty=True)` for wide results.
- Reference documentation: `docs/REFERENCE.md` (concepts and workflows), `docs/CLI.md` (every
  command and option), `docs/API.md` (every class and function), `docs/SCHEMA.md` (every table and
  column). The last three are generated by `scripts/make_reference.py`, and a test keeps them current.
- Descriptions for every public class, function and method; the CLI options all have help text.
- `cindertrace login --engine adx` reads the cluster from `CINDERTRACE_ADX_CLUSTER` too.
- MIT licence (`LICENSE`, Copyright (c) 2026 EthicSyber); author and licence in the package metadata.
- New README (story, quick start, a worked hunt), `docs/QUICKSTART.md`, `docs/COOKBOOK.md`, logo and banners.

### The start of cindertrace (2026-12-11)

- Query building: tables as classes, pipe syntax and method chaining, escaped literals, let hoisting,
  let-functions, multi-assignment, ~40 tabular operators.
- Validation: column tracking through every step, join keys, aggregation checks, lint for time filters,
  `has` vs `contains`, join kinds.
- Lab: an interpreter with Kusto semantics, ~200 functions and all 42 aggregations, linked fake
  Defender data, planted attack scenarios.
- Data layer: Hearth tables, views, CSV mapping, SQLite store with exact filter pushdown.
- Engines: Defender XDR advanced hunting, Sentinel / Log Analytics, Azure Data Explorer, all over
  their REST APIs with built-in Microsoft sign-in (browser, device code, client secret).
  No dependencies outside the standard library.
- Hunt library: 15 parameterized hunts.
- CLI: `cindertrace hunts | show | check | lab | run | login | logout | schema | csv`.
- Integration tests that compare the lab with real Kusto engines (docs/TESTING.md).

<!-- cindertrace:footer -->
<p align="center"><img src="docs/images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/changelog.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
