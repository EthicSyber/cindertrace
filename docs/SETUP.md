<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/setup.svg" alt="cindertrace: Setup" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Setting up cindertrace

This guide takes you from nothing to running hunts against real data, step by step, on macOS,
Linux or Windows. There are two places to run hunts besides the offline lab:

| Path | What you get | Needs |
|---|---|---|
| [A. Free Data Explorer cluster](#4-path-a-a-free-azure-data-explorer-cluster) | real Kusto with fake Defender data you upload | a Microsoft account; no app, no subscription |
| [B. Your Defender tenant](#5-path-b-your-defender-tenant) | your organisation's real Defender data | an Entra app registration and an account that can run advanced hunting |

Do path A first if you can. It's free, it can't touch anything real, and everything you learn there
carries over to your tenant.

Boxes marked **Important**, **Warning** and **Tip** are the places where setup most often goes wrong.
Each one says what to make sure of before you move on.

Contents:

1. [Install](#1-install)
2. [Where settings live](#2-where-settings-live)
3. [Loading settings into a terminal](#3-loading-settings-into-a-terminal)
4. [Path A: a free Azure Data Explorer cluster](#4-path-a-a-free-azure-data-explorer-cluster)
5. [Path B: your Defender tenant](#5-path-b-your-defender-tenant)
6. [Your first live hunt](#6-your-first-live-hunt)
7. [Writing your own scripts](#7-writing-your-own-scripts)
8. [Troubleshooting](#8-troubleshooting)

## 1. Install

cindertrace needs Python 3.10 or newer and has no other dependencies. Make a folder for your hunts
and a virtual environment inside it.

macOS or Linux:

```bash
mkdir hunts && cd hunts
python3 -m venv .venv
source .venv/bin/activate
pip install cindertrace
cindertrace --version
```

Windows (PowerShell, including the terminal inside VS Code):

```powershell
mkdir hunts; cd hunts
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install cindertrace
cindertrace --version
```

> [!IMPORTANT]
> **Make sure the virtual environment is active in every new terminal.** The prompt starts with
> `(.venv)` when it is. If `cindertrace` is "not recognized" or Python can't find the package, run the
> activate line again.

> [!TIP]
> If PowerShell refuses to run `Activate.ps1` ("running scripts is disabled on this system"), allow
> scripts you create yourself, once, for your user only:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. Your organisation's policy may not allow this;
> ask before changing it on a managed machine.

In VS Code, choose the interpreter inside `.venv` (Command Palette → *Python: Select Interpreter*) so
the editor and the terminal use the same Python.

To work on cindertrace itself instead, clone the repository and run `pip install -e ".[dev]"` in it
(double quotes work in every shell). [REFERENCE.md](REFERENCE.md#2-install-and-set-up) has the details.

## 2. Where settings live

cindertrace reads its Azure settings from environment variables. The full list is in
[CLI.md](CLI.md#environment-variables); these are the ones you'll use:

| Variable | Holds |
|---|---|
| `CINDERTRACE_TENANT_ID` | the directory (tenant) ID, or `organizations` for the free cluster |
| `CINDERTRACE_CLIENT_ID` | the app (client) ID to sign in through |
| `CINDERTRACE_ADX_CLUSTER` | the free cluster's URI |
| `CINDERTRACE_ADX_DATABASE` | the database name in that cluster |

Keep them in a small text file in your hunts folder (or the root of the cloned repository), one file
per place you connect to:

```
hunts/
  .env          free cluster settings
  .env.work     Defender tenant settings
  .venv/
  triage_logons.py
```

> [!IMPORTANT]
> **Make sure `.env` files sit in the folder you run commands from**, not inside `src/` or a
> sub-folder. `--env-file` and `cindertrace env` read the path you give them, relative to the current folder.

> [!WARNING]
> **Make sure settings files never reach git.** The repository's `.gitignore` already ignores `.env`
> and `.env.*`; if your hunts live in a repository of your own, add the same lines to its
> `.gitignore`. Tenant and client IDs aren't passwords, but there's no reason to publish them.

> [!WARNING]
> **Make sure a client secret is never written to a file or a profile.** Interactive hunting doesn't
> need one (you sign in as yourself). If you ever do need a secret for an unattended job, set it only
> for that session (`$env:CINDERTRACE_CLIENT_SECRET = ...` in PowerShell, `export` in bash), never with
> `setx` and never in `.env`: `setx` stores it as plain text in your user profile, where it stays.

## 3. Loading settings into a terminal

cindertrace reads its settings from the environment. There are two ways to get a settings file there,
and both work the same on macOS, Linux and Windows.

**Per command:** add `--env-file` (before or after the command name). Nothing else changes in the
terminal:

```bash
cindertrace --env-file .env run bruteforce --engine adx
```

Set `CINDERTRACE_ENV_FILE` to a file's path and every command loads it without the option.

**Once per terminal window:** `cindertrace env export` prints the file as commands for your shell, and
your shell runs them.

bash or zsh (macOS, Linux):

```bash
eval "$(cindertrace env export .env)"
echo $CINDERTRACE_ADX_DATABASE
```

PowerShell (Windows):

```powershell
cindertrace env export .env.work --shell pwsh | Out-String | Invoke-Expression
$env:CINDERTRACE_CLIENT_ID
```

Check what's set, and where each value comes from, without printing any values:

```bash
cindertrace env check .env.work
```

The file is one `NAME=value` per line. Lines starting with `#` are comments, `export NAME=value` is
fine, and quotes are optional. A variable already set in the terminal wins over the file, so a quick
`export` or `$env:NAME = ...` still takes effect. A file holding a secret (a name ending in `SECRET`,
`PASSWORD` or `_TOKEN`) is refused with the file and line number, never the value.

> [!TIP]
> On a cindertrace older than 0.2, use `set -a; source .env; set +a` in bash or zsh instead.

In PowerShell you can also set them directly for this window:

```powershell
$env:CINDERTRACE_TENANT_ID = "<directory id>"
$env:CINDERTRACE_CLIENT_ID = "<application id>"
```

> [!IMPORTANT]
> **Make sure you know which kind of variable you set.** `$env:NAME = ...` lasts only until the window
> closes. `setx NAME value` saves it for the future but does **not** change any window that's already
> open: close VS Code completely and reopen it before the new value appears. Use `setx` only for the
> tenant and client IDs, never for a secret.

## 4. Path A: a free Azure Data Explorer cluster

A free cluster is real Kusto: same language, same functions, same answers as Defender's advanced
hunting. It needs only a Microsoft account, no subscription or app registration.

**1. Create the cluster.** Go to https://dataexplorer.azure.com/freecluster and create one. The page
shows two addresses and a database.

> [!IMPORTANT]
> **Make sure you copy the cluster URI**, which looks like `https://<name>.<region>.kusto.windows.net`.
> The *data ingestion URI* (it starts with `https://ingest-`) isn't used by cindertrace.

> [!IMPORTANT]
> **Make sure you copy the database name exactly as it appears in the tree on the left** of the Data
> Explorer page. It may not be `MyDatabase`. A wrong name makes every query fail with
> `Entity ID '<name>' of kind 'Database' was not found`.

**2. Write `.env`.** The free cluster lets you sign in through the public client ID that Microsoft's
own Kusto tools use, so you don't need an app of your own:

```
CINDERTRACE_TENANT_ID=organizations
CINDERTRACE_CLIENT_ID=db662dc1-0cfe-4e1c-a843-19a68e65be58
CINDERTRACE_ADX_CLUSTER=https://<name>.<region>.kusto.windows.net
CINDERTRACE_ADX_DATABASE=<database>
```

Use `common` instead of `organizations` if the cluster belongs to a personal Microsoft account
(outlook.com, hotmail.com and so on).

**3. Sign in.** Load `.env` ([section 3](#3-loading-settings-into-a-terminal)), then:

```bash
cindertrace login --engine adx
```

A browser page opens; sign in, and the terminal confirms it.

> [!IMPORTANT]
> **Make sure you sign in with the same account that created the cluster.** Another account gets a
> permission error even though sign-in itself succeeds.

**4. Put fake Defender data in it.** This uploads the lab's made-up Defender tables, with planted
attacks, into a `cindertrace` folder in your database:

```bash
cindertrace adx upload --scenario phishing --scenario bruteforce
cindertrace adx tables                      # what was uploaded
cindertrace run bruteforce --engine adx     # a built-in hunt on real Kusto
```

The tables also appear in the Data Explorer web page, under the **cindertrace** folder, where you can
write KQL by hand and compare it with what cindertrace generates. `cindertrace adx drop` removes them.

> [!WARNING]
> **Make sure only made-up data goes into the free cluster.** Its terms say not to store personal data
> there. Upload lab data, never results pulled from a real tenant.

## 5. Path B: your Defender tenant

To query Defender, cindertrace signs in through an **app registration** in your organisation's
Microsoft Entra ID. You sign in as yourself and see only what your account may see; the app holds no
password of its own.

> [!IMPORTANT]
> **Make sure you have permission before you start.** Registering an app in a work tenant and granting
> it access to security data usually needs your security or identity team's approval, and an
> administrator has to grant consent (step 4). Check your organisation's policy, too, on where work
> data and query results may be kept.

**1. Register the app.** In the Microsoft Entra admin center (entra.microsoft.com), open **App
registrations** (under *Entra ID*, or *Identity → Applications* in older menus) and choose
**New registration**.

- Name: `cindertrace` (anything you'll recognise).
- Supported account types: **Accounts in this organizational directory only**. (If your admin center
  offers *Multiple Entra ID tenants* with a list of allowed tenants, allowing only your own tenant
  works the same way; single-tenant is simpler.)
- Leave the redirect URI empty for now and select **Register**.

Copy the **Application (client) ID** and **Directory (tenant) ID** from the Overview page.

**2. Add the sign-in platform.** **Authentication → Add a platform → Mobile and desktop
applications.** Under custom redirect URIs, add exactly:

```
http://localhost
```

> [!IMPORTANT]
> **Make sure the platform is "Mobile and desktop applications" and the redirect URI is
> `http://localhost`**: `http`, not `https`, no port, no path. Without it, sign-in stops with
> `AADSTS500113: No reply address is registered for the application`. Don't use the *Web* or
> *Single-page application* platforms: the desktop platform is the one that lets an app with no
> secret sign you in through a local page, on whatever port cindertrace picks.

**3. Allow public client flows.** Still under **Authentication**, at the bottom (*Advanced settings*),
set **Allow public client flows** to **Yes** and save. This lets you sign in with a device code
(`cindertrace login --device`) on a machine without a browser.

**4. Add the permission.** **API permissions → Add a permission → Microsoft Graph → Delegated
permissions →** `ThreatHunting.Read.All` → **Add permissions**. Then **Grant admin consent for
<your organisation>**; this needs an administrator.

> [!IMPORTANT]
> **Make sure the permission is Delegated, not Application.** *Delegated* means queries run as you,
> limited to what your account can see. *Application* would let anything holding the app's secret run
> hunts across the whole tenant with nobody signed in, which interactive hunting never needs.

> [!IMPORTANT]
> **Make sure the status column shows "Granted for <your organisation>"** with a green tick. If
> sign-in asks for approval or says an administrator must consent, this step is the one missing.

**5. Don't create a client secret.** Skip *Certificates & secrets* entirely.

> [!WARNING]
> **If you created a secret earlier, delete it** from *Certificates & secrets*, and make sure
> `CINDERTRACE_CLIENT_SECRET` isn't set on your machine (`echo $env:CINDERTRACE_CLIENT_SECRET` in
> PowerShell should print nothing). When that variable is set, cindertrace signs in as the app instead
> of as you.

**6. (Recommended) Limit who can use the app.** In **Enterprise applications** (next to App registrations), open `cindertrace`,
go to **Properties**, and set:

- **Enabled for users to sign-in?** **Yes**
- **Assignment required?** **Yes**
- **Visible to users?** **No** (keeps it out of the My Apps portal; it's a tool, not an app people open)

Save, then under **Users and groups**, add only the account you hunt with. Everyone else in the tenant,
administrators included, is refused at sign-in with `AADSTS50105`.

> [!IMPORTANT]
> **Make sure the account you assign is your everyday account, not an administrator account.** The
> app needs nothing more than a read-only hunting role on that account (step 7).

**7. Give your account a read-only hunting role.** The account you sign in with needs permission to run
advanced hunting, and nothing more. In the Defender portal (security.microsoft.com), with an account
that can manage roles:

1. Open **Permissions** (under *System* or *Settings*, depending on your portal) → **Microsoft Defender
   XDR** → **Roles** → **Create custom role**.
2. Name it, for example `Threat hunting (read-only)`, and select **Next**.
3. Choose **Select custom permissions** and check only what your hunts need:

   | Permission | Gives you | Needed for |
   |---|---|---|
   | Security operations → Security data → **Security data basics (read)** | the hunting tables: devices, identities, alerts | every hunt (required) |
   | Security posture → Posture management → **Vulnerability management (read)** | the `DeviceTvm*` vulnerability tables | hunts on vulnerabilities and exposure (optional) |
   | Security operations → Raw data → **Email & collaboration metadata (read)** | `EmailEvents`, `EmailUrlInfo` and the other email tables | phishing hunts, such as the built-in ones on email (optional) |

4. On **Assignments**, select **Add assignment**: add your account, leave the data sources as
   Defender pre-selects them, and leave device groups and identity scopes at **All**. Then **Add**,
   **Next**, **Save**.

> [!IMPORTANT]
> **Make sure every permission you check ends in "(read)".** The role should let you look, never act:
> no response actions, no settings, no live response.

> [!TIP]
> Leaving the scopes at **All** doesn't widen what you can do, only what you can see; the read-only
> permissions still decide that. Narrow scopes hide rows from your hunts, which looks like "no
> results" rather than an error. Identity scopes affect only the `Identity*` tables.

If your tenant hasn't switched on Defender XDR's own permissions (unified RBAC), use the Entra role
**Security Reader** instead; it is read-only too.

A quick test: if you can open **Advanced hunting** in the Defender portal with that account and run
`DeviceInfo | take 5`, cindertrace will work too.

**8. Write `.env.work` and sign in.**

```
CINDERTRACE_TENANT_ID=<directory id>
CINDERTRACE_CLIENT_ID=<application id>
```

Load it ([section 3](#3-loading-settings-into-a-terminal)), then:

```bash
cindertrace login             # opens the browser once; tokens refresh by themselves after that
cindertrace login --device    # or: a code to type at microsoft.com/devicelogin
```

The refresh token is kept in `~/.cindertrace/tokens.json` (`%USERPROFILE%\.cindertrace\tokens.json`
on Windows). `cindertrace logout` deletes it, and `CINDERTRACE_TOKEN_CACHE=off` keeps nothing on disk.

> [!WARNING]
> **If you had to sign in with an administrator account, run `cindertrace logout` when you finish.**
> A cached token for a privileged account is worth protecting. For everyday hunting, ask for a
> read-only role (such as Security Reader) on your normal account and sign in with that instead.

**9. Check the connection.** Save this as `check_tenant.py` and run `python check_tenant.py`:

```python
from cindertrace import F, project, take, where
from cindertrace.engine import DefenderEngine
from cindertrace.schema.defender import DeviceInfo as D

q = (D | where(D.Timestamp > F.ago("1d")) | take(5)
       | project(D.Timestamp, D.DeviceName, D.OSPlatform, D.OnboardingStatus))
print(q.kql())
q.run(DefenderEngine()).show()
```

It prints the KQL it sends and then up to five of your devices. If you see them, setup is done.

**10. Switch the app off between hunting sessions (optional).** If you hunt only now and then, go to
**Enterprise applications** → `cindertrace` → **Properties** and set **Enabled for users to sign-in?**
to **No** when you're done, and back to **Yes** next time. While it's off, nobody can sign in through
it, you included, and saved sign-ins stop working (`AADSTS7000112`). Run `cindertrace logout` too.

## 6. Your first live hunt

Built-in hunts run straight from the command line:

```bash
cindertrace hunts                                    # what's available
cindertrace show bruteforce                          # the KQL and its parameters, without running it
cindertrace run bruteforce --timespan 7d
cindertrace run bruteforce --timespan 7d --csv bruteforce.csv
```

> [!TIP]
> **Make sure you know whether you're seeing everything.** The table shows the first 25 rows and then
> `… N more row(s)`; use `--max-rows 200` to see more, or `--csv` to keep them all. A query that uses
> `take(25)` returns at most 25 rows, so exactly 25 usually means there were more.

> [!TIP]
> Built-in hunts cast a wide net on purpose. `bruteforce` lists every device and account with more
> than 3 failed logons, so a real tenant returns dozens of mostly harmless rows (expired passwords,
> stale service accounts). Raise the threshold with `-p threshold=10`, or write your own ranking, as
> in the [triage example](#7-writing-your-own-scripts) below.

> [!WARNING]
> **Make sure real results stay where they belong.** Output from your tenant is real data: device
> names, accounts, IP addresses. Keep CSV and JSON files on the work machine, out of git (the
> repository's `.gitignore` covers `*.csv`, lab folders and SQLite files, but not JSON or a folder of
> your own), and
> remove names, IDs and addresses before sharing a result with anyone or pasting it anywhere.

## 7. Writing your own scripts

A small script, saved as `triage_logons.py`, that ranks failed-logon groups by how attack-like they
look:

```python
from cindertrace import F, col, extend, sort, summarize, take, where
from cindertrace.engine import DefenderEngine
from cindertrace.schema.defender import DeviceLogonEvents as L

hours = col("Span") / F.totimespan("1h")
rate = F.round(col("Failures") / (hours + 1), 1)

q = (L
     | where(L.Timestamp > F.ago("7d"), L.ActionType == "LogonFailed")
     | summarize(failures=F.count(),
                 sources=F.dcount(L.RemoteIP),
                 span=F.max(L.Timestamp) - F.min(L.Timestamp),
                 first_seen=F.min(L.Timestamp),
                 by=[L.DeviceName, L.AccountName, L.LogonType])
     | where(col("Failures") >= 10)
     | extend(per_hour=rate)
     | sort(col("PerHour"))
     | take(25))

print(q.kql())
q.run(DefenderEngine()).show(max_width=28)
```

Try it on fake data first: swap `DefenderEngine()` for `LabEngine(store)` as in
[the quick start](QUICKSTART.md#3-write-a-hunt-in-python), and use `KustoEngine` for the free cluster.

> [!IMPORTANT]
> **Make sure you save scripts as files and run them** (`python triage_logons.py`) rather than pasting
> them into the `>>>` Python prompt. The prompt runs each statement as soon as it looks complete, so a
> multi-line query can be cut in half, and indentation pasted from elsewhere can confuse it.

> [!IMPORTANT]
> **Make sure positional arguments come before keyword arguments** in every call. Python stops with
> `SyntaxError: positional argument follows keyword argument` otherwise:
>
> ```python
> summarize(F.count(), by=[L.DeviceName])       # fine
> summarize(by=[L.DeviceName], F.count())       # SyntaxError
> ```
>
> The same message appears when a `(` isn't closed: Python then reads the next lines as more arguments
> to the unfinished call. Check that every bracket on the line it names, and the lines above it, is
> closed. VS Code highlights the matching bracket when the cursor sits next to one.

> [!TIP]
> **Build long calculations as variables first**, as `hours` and `rate` are above. Expressions are
> ordinary Python objects until the query is sent, so you can name them, reuse them in several
> queries, and keep each pipe step short. The KQL sent is the same either way.

> [!TIP]
> Columns you name with keywords become PascalCase: `failures=` becomes `Failures`, `per_hour=` becomes
> `PerHour`. Refer to them later with `col("Failures")`. Use `.alias("exact_name")` to choose the name
> yourself. [The cookbook](COOKBOOK.md) has examples of every kind of query.

## 8. Troubleshooting

| You see | Cause | Fix |
|---|---|---|
| `AADSTS500113: No reply address is registered` | the app has no desktop redirect URI | [Path B, step 2](#5-path-b-your-defender-tenant): add *Mobile and desktop applications* with `http://localhost` |
| a request for admin approval, or "consent required" | the permission isn't granted | [Path B, step 4](#5-path-b-your-defender-tenant): an administrator grants admin consent |
| `AADSTS7000218` ... `client_assertion` or `client_secret` | public client flows are off | [Path B, step 3](#5-path-b-your-defender-tenant): Allow public client flows = Yes |
| `AADSTS50105` ... not assigned to a role for the application | the account isn't assigned to the app | [Path B, step 6](#5-path-b-your-defender-tenant): add it under *Users and groups* |
| `AADSTS7000112` ... application is disabled | sign-in for the app is switched off | [Path B, step 10](#5-path-b-your-defender-tenant): set *Enabled for users to sign-in* to Yes |
| email or `DeviceTvm*` tables are missing, or "tables not available to you" | the hunting role doesn't include them | [Path B, step 7](#5-path-b-your-defender-tenant): add the optional permission |
| a 403 from Graph after signing in | your account can't run advanced hunting, or the permission is Application instead of Delegated | [Path B, steps 4 and 7](#5-path-b-your-defender-tenant) |
| `Entity ID '...' of kind 'Database' was not found` | wrong database name | copy the name from the Data Explorer tree into `CINDERTRACE_ADX_DATABASE` |
| a setting is "required" though you wrote it in `.env` | the file isn't loaded in this window | [section 3](#3-loading-settings-into-a-terminal); check with `cindertrace env check .env` |
| a value set with `setx` is missing | open windows don't see `setx` changes | close VS Code completely and reopen it |
| `Activate.ps1 cannot be loaded` | PowerShell script policy | [section 1](#1-install), the tip about `Set-ExecutionPolicy` |
| `SyntaxError: positional argument follows keyword argument` | argument order, or an unclosed `(` | [section 7](#7-writing-your-own-scripts) |
| `UnicodeEncodeError` when printing a table on Windows | the console isn't using UTF-8 | `$env:PYTHONUTF8 = "1"` before running |
| sign-in or queries time out at work | a web proxy | `$env:HTTPS_PROXY = "http://<proxy>:<port>"` (ask IT for the address) |
| `429` messages | advanced hunting's query quota | cindertrace waits and retries; run fewer or smaller queries |

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/setup.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
