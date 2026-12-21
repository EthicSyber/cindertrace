<!-- cindertrace:header -->
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><img src="images/headers/quickstart.svg" alt="cindertrace: Quick start" width="100%"></a></p>
<p align="center"><a href="https://ethicsyber.github.io/cindertrace/"><b>Website</b></a> · <a href="QUICKSTART.md">Docs</a> · <a href="API.md">API</a> · <a href="https://github.com/EthicSyber/cindertrace">GitHub</a></p>
<!-- /cindertrace:header -->

# Quick start

From nothing to your first hunt in about fifteen minutes. Everything here runs on your own machine
against the offline lab: no Azure account, no tenant and no sign-in needed.

You need Python 3.10 or newer and git.

## 1. Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install cindertrace
cindertrace --version
```

cindertrace has no dependencies, so that one package is all that gets installed. In a new terminal
window, activate the environment again with `source .venv/bin/activate`.

**To work on cindertrace itself** (or to run its tests), install from the repository instead:

```bash
git clone https://github.com/EthicSyber/cindertrace.git
cd cindertrace
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

`pytest` should finish with everything passed and some tests skipped; the skipped ones need Azure.

## 2. Run a hunt from the command line

List the built-in hunts, read one as KQL, then run it in the lab with a planted attack:

```bash
cindertrace hunts
cindertrace show office_spawning_shell
cindertrace lab office_spawning_shell --scenario phishing
```

`show` prints the KQL the hunt builds, and nothing runs. `lab` generates fake Defender data, plants
a phishing attack in it, and runs the hunt:

```
Scenario: phishing_attachment
  Invoice_88213.docm from billing@invoices-fabrikarn.com to 3 users; opened on ws-1296.contoso.local.
  ...
┌─────────────────────┬───────────────────────┬─────────────┬─────────────┬────────────────┬──────────────────────────────┐
│ Timestamp           │ DeviceName            │ AccountName │ Parent      │ Child          │ ProcessCommandLine           │
├─────────────────────┼───────────────────────┼─────────────┼─────────────┼────────────────┼──────────────────────────────┤
│ 2026-05-31 09:14:31 │ ws-1296.contoso.local │ awilson     │ winword.exe │ powershell.exe │ powershell.exe -nop -w hidd… │
└─────────────────────┴───────────────────────┴─────────────┴─────────────┴────────────────┴──────────────────────────────┘
```

Word starting a hidden PowerShell is the attachment doing its work. The lab's clock is fixed at
2026-06-01 12:00 UTC, so you'll see the same rows every time.

## 3. Write a hunt in Python

Save this as `first_hunt.py`:

```python
from cindertrace import F, col, summarize, top, where
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce
from cindertrace.schema.defender import DeviceLogonEvents as Logon

failures = (Logon
            | where(Logon.Timestamp > F.ago("7d"), Logon.ActionType == "LogonFailed")
            | summarize(failures=F.count(),
                        sources=F.dcount(Logon.RemoteIP),
                        span=F.max(Logon.Timestamp) - F.min(Logon.Timestamp),
                        by=[Logon.DeviceName, Logon.AccountName])
            | top(5, col("Failures")))

print(failures.kql())

store = LabStore.fake(rows=500)
plant_bruteforce(store)
failures.run(LabEngine(store)).show()
```

Run `python first_hunt.py`. First the KQL:

```kql
DeviceLogonEvents
| where Timestamp > ago(7d) and ActionType == "LogonFailed"
| summarize
    Failures = count(),
    Sources = dcount(RemoteIP),
    Span = max(Timestamp) - min(Timestamp)
    by DeviceName, AccountName
| top 5 by Failures desc
```

Then the results:

```
┌────────────────────────┬───────────────┬──────────┬─────────┬─────────────────────────┐
│ DeviceName             │ AccountName   │ Failures │ Sources │ Span                    │
├────────────────────────┼───────────────┼──────────┼─────────┼─────────────────────────┤
│ srv-1444.contoso.local │ administrator │ 25       │ 1       │ 0:03:36                 │
│ lt-1629.contoso.local  │ dsilva        │ 10       │ 8       │ 5 days, 9:20:57.334000  │
│ lt-1111.contoso.local  │ ssilva        │ 8        │ 7       │ 5 days, 11:30:24.726000 │
│ ws-1518.contoso.local  │ mpatel        │ 8        │ 8       │ 6 days, 3:35:42.264000  │
│ lt-1555.contoso.local  │ dsmith        │ 7        │ 6       │ 4 days, 7:30:51.895000  │
└────────────────────────┴───────────────┴──────────┴─────────┴─────────────────────────┘
```

The failure counts alone don't separate the attack from the noise, but the other two columns do:
25 tries from **one** source in under **four minutes**, against everyday typos spread over days from
many places. Describing the data before judging it is most of hunting.

A few things to notice in the code:

- **Tables are classes and columns are attributes**, so a typo like `Logon.RemotIP` fails straight
  away, before anything runs.
- **Several conditions in one `where(...)` are joined with `and`.** You can also use `&`, `|` and `~`;
  Python's `and`/`or`/`not` don't work on queries.
- **Keyword names become PascalCase:** `failures=` makes the column `Failures`, which you refer to
  with `col("Failures")`.
- **Maths works on aggregations:** `span` is the time between the first and last failure.

## 4. Make it a reusable hunt

Save this as `my_hunts.py`:

```python
from cindertrace import F, col, summarize, where
from cindertrace.hunts import hunt
from cindertrace.schema.defender import DeviceLogonEvents as Logon


@hunt(tables=["DeviceLogonEvents"], mitre=["T1110"])
def password_guessing(threshold: int = 10, lookback: str = "7d"):
    """Many failed logons for one account from one IP."""
    return (Logon
            | where(Logon.Timestamp > F.ago(lookback), Logon.ActionType == "LogonFailed")
            | summarize(failures=F.count(), by=[Logon.DeviceName, Logon.AccountName, Logon.RemoteIP])
            | where(col("Failures") >= threshold))
```

Now the command line can check it and run it, with parameters:

```bash
cindertrace check my_hunts.py:password_guessing
cindertrace lab my_hunts.py:password_guessing --scenario bruteforce
cindertrace lab my_hunts.py:password_guessing -p threshold=3 --scenario bruteforce
```

With the default threshold it finds only the planted attack; lower it to 3 and some ordinary noise
shows up too. Tuning a threshold against data where you know the answer is what the lab is for.

## 5. Look closer at the results

Every result is a `Hearth`, cindertrace's table class, so you can keep digging in Python:

```python
rs = failures.run(LabEngine(store))
rs.show(vertical=True, max_rows=1)            # one row as "Column : value" lines
rs[rs["Sources"] == 1].show()                 # filter rows
rs.to_csv("failures.csv")                     # or to_json(), check(), compare()
```

## Where next

| Next step | Where |
|---|---|
| Follow a whole attack, step by step | [README: Following a trace](../README.md#following-a-trace) |
| How to write every kind of query | [COOKBOOK.md](COOKBOOK.md) |
| How cindertrace works, and the Kusto behaviours it copies | [REFERENCE.md](REFERENCE.md) |
| Run your hunts on a real Kusto cluster, free | [SETUP.md, path A](SETUP.md#4-path-a-a-free-azure-data-explorer-cluster) |
| Run them in your Defender tenant (Entra app setup) | [SETUP.md, path B](SETUP.md#5-path-b-your-defender-tenant) |
| Every command, function and table | [CLI.md](CLI.md), [API.md](API.md), [SCHEMA.md](SCHEMA.md) |

<!-- cindertrace:footer -->
<p align="center"><img src="images/headers/footer.svg" alt="" width="100%"></p>
<p align="center"><sub><a href="https://ethicsyber.github.io/cindertrace/quickstart.html">Read this page on the website</a> · <b>cindertrace</b> · Follow the trace.</sub></p>
<!-- /cindertrace:footer -->
