<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/testing.svg" alt="cindertrace: Testing" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Testing cindertrace

Three stages, each building on the last. All of it uses only read-only queries.

| Stage | Needs | Command |
|---|---|---|
| 0. Offline | nothing | `pytest` |
| 1. Azure Data Explorer | a free cluster (no app registration needed) | `pytest tests/integration -m adx -v` |
| 1b. Hunts on fake data in Azure | the same, plus permission to write | `CINDERTRACE_ADX_ALLOW_WRITE=1 pytest tests/integration -m adx -k hunts -v` |
| 2. Live tenant | app registration + Defender access | `CINDERTRACE_DEFENDER=1 pytest tests/integration -m tenant -v -s` |

## Stage 0: offline

```bash
pip install -e '.[dev]'
pytest
```

Everything runs locally: rendering, validation, the lab, SQLite, sign-in flows (against fake servers),
and the REST engines (against fake responses). Integration tests show as skipped.

## One-time setup: an app registration

For a live tenant (stage 2) cindertrace signs in through your own app registration. You need an
Entra ID tenant where you can register apps (your work tenant may need IT's approval). The free
Data Explorer cluster (stage 1) doesn't need one: see the shortcut there. [SETUP.md](SETUP.md) walks
through both step by step, with notices where setup usually goes wrong, on Windows as well as macOS and Linux.

1. **Microsoft Entra admin center → App registrations → New registration.**
   Name it `cindertrace`, "Accounts in this organizational directory only".
2. **Authentication → Add a platform → Mobile and desktop applications.** Add the custom redirect
   URI `http://localhost`. Under *Advanced settings*, turn on **Allow public client flows** (for
   device-code sign-in).
3. **API permissions → Add a permission**, delegated:
   - stage 1: *APIs my organization uses* → **Azure Data Explorer** → `user_impersonation`
   - stage 2: **Microsoft Graph** → `ThreatHunting.Read.All`
   - optional: *APIs my organization uses* → **Log Analytics API** → `Data.Read` (Sentinel)

   Some of these need an administrator to **Grant admin consent**. If sign-in says consent is
   required, that's the step that's missing.
4. Copy the **Application (client) ID** and **Directory (tenant) ID** from the Overview page.

No client secret is needed: you sign in as yourself. Never put IDs or secrets in the repo; use
environment variables (a local `.env` file is already ignored by git).

```bash
export CINDERTRACE_TENANT_ID=<directory id>
export CINDERTRACE_CLIENT_ID=<application id>
cindertrace login                 # opens the browser once; tokens refresh after that
cindertrace login --device        # or a device code, for machines without a browser
cindertrace logout                # forget the cached tokens
```

## Stage 1: Azure Data Explorer (free)

A free Data Explorer cluster needs only a Microsoft account or an Entra identity: no subscription
or credit card.

1. Go to https://dataexplorer.azure.com/freecluster and create a cluster. Note the **cluster URI**
   (`https://<name>.<region>.kusto.windows.net`; the "data ingestion URI" isn't needed) and the
   exact **database** name shown in the left-hand tree. It may not be `MyDatabase`.
2. Sign in without an app registration, using the public client ID that Microsoft's own Kusto
   tools use. Put this in a `.env` file (git ignores it):

   ```bash
   CINDERTRACE_TENANT_ID=organizations        # or common, for a personal Microsoft account
   CINDERTRACE_CLIENT_ID=db662dc1-0cfe-4e1c-a843-19a68e65be58
   CINDERTRACE_ADX_CLUSTER=https://<name>.<region>.kusto.windows.net
   CINDERTRACE_ADX_DATABASE=<database>
   ```

   Sign in with the same account that created the cluster.
3. Load it into the terminal (once per window) and run:

```bash
eval "$(cindertrace env export .env)"
cindertrace login --engine adx
pytest tests/integration -m adx -v -rs
```

`-rs` shows why anything was skipped: a skip almost always means `.env` isn't loaded in this
terminal. If every case fails with `Entity ID '<name>' of kind 'Database' was not found`, the
database name in `.env` is wrong.

**What it tests.** `tests/integration/parity_cases.py` holds 44 queries: string operators, null
handling, joins of every kind, summarize naming, windows, make-series, mv-apply, scalar functions.
Each one runs in the lab and on the real cluster, and the answers (columns and rows) are compared.
The test data travels inside each query as a `datatable`, so nothing is created in the cluster.

**Reading a failure.** A mismatch prints both answers and the query:

```
[has_term] lab and real engine disagree:
rows differ
  real: [...]
  lab:  [...]
```

Either the lab has a semantic gap (fix it in `engine/local.py` and add the case to the offline
tests), or the difference is acceptable (then adjust the case). Add new cases to `parity_cases.py`
whenever you write a hunt that relies on an unusual function.

The free cluster's terms say not to put personal data in it; these tests only send made-up rows.

## Stage 1b: fake Defender data in Azure

Upload the lab's made-up Defender tables, planted attacks included, into your free database as real
tables. Then hunts and your own KQL run on real Kusto against data you know the answers to.

```bash
cindertrace adx upload --scenario phishing --scenario bruteforce      # ~1000 rows a table, last 5 days
cindertrace run bruteforce --engine adx                                # cluster/database from env
cindertrace adx tables                                                 # what cindertrace uploaded
cindertrace adx drop                                                   # remove them all
```

Timestamps are generated relative to now, so `ago()` lookbacks work. Run `upload` again whenever
you want fresh data; it replaces the earlier tables. The tables also show up in the Data Explorer
web UI under the **cindertrace** folder, where you can write KQL by hand.

**Every hunt, both engines.** This test uploads a seeded data set, runs every built-in hunt on the
cluster and in the lab on the same data, and compares the results:

```bash
CINDERTRACE_ADX_ALLOW_WRITE=1 pytest tests/integration -m adx -k hunts -v
```

**What it can write.** Uploading is separate from the query engines, which still refuse every
control command. The uploader creates and drops tables only in its own `cindertrace` folder: it
refuses to overwrite or drop a table that lives anywhere else, so a table of yours with the same
name (say `DeviceLogonEvents`) is left alone and the upload stops with an error. Use a database
that only holds test data.

## Stage 2: live tenant (Defender XDR)

Needs: the app registration with `ThreatHunting.Read.All` consented, and your account allowed to
run advanced hunting.

```bash
export CINDERTRACE_DEFENDER=1
cindertrace login --engine defender
pytest tests/integration -m tenant -v -s
```

What runs (all read-only, 1-day lookbacks, small results):

- **Sign-in and a small query** (`DeviceInfo | take 3`).
- **Schema drift.** `getschema` for every bundled table: new columns in your tenant are listed,
  and the test fails only if a bundled column no longer exists. Fix drift with
  `cindertrace schema pull <tables> -o tenant.json` and `cindertrace schema gen tenant.json -o ...`.
- **Every built-in hunt runs** without a query error (with placeholder values, so few or no rows).
- **The 44 parity cases** against advanced hunting itself.

Advanced hunting has query quotas; if you see 429s, the engine waits and retries. Run the tenant
stage occasionally, not on every change. It's never run in CI.

After this stage, try your own hunts: `cindertrace run bruteforce --engine defender --timespan 1d`.

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/testing.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
