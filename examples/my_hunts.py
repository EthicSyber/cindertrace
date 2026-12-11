"""Your own hunts, a custom (Sentinel) table, and a test that runs them in the lab.

    cindertrace show examples/my_hunts.py:new_admin_logons -p lookback='"3d"'
    cindertrace lab examples/my_hunts.py:new_admin_logons --scenario bruteforce
    pytest examples/my_hunts.py
"""
from cindertrace import Column, F, Table, col, join, project, sort, summarize, where
from cindertrace.hunts import hunt
from cindertrace.schema.defender import DeviceLogonEvents as L, DeviceNetworkEvents as N


class SigninLogs(Table):
    """A Sentinel table that isn't in the Defender schema: declare just the columns you use."""
    TimeGenerated = Column("datetime")
    UserPrincipalName = Column("string")
    IPAddress = Column("string")
    ResultType = Column("string")
    AppDisplayName = Column("string")


@hunt(tables=["DeviceLogonEvents"], mitre=["T1078.003"])
def new_admin_logons(lookback: str = "1d"):
    """Successful local-admin logons coming from a public IP."""
    return (L
            | where(L.Timestamp > F.ago(lookback), L.ActionType == "LogonSuccess", L.IsLocalAdmin == True,  # noqa: E712
                    L.RemoteIPType == "Public")
            | project(L.Timestamp, L.DeviceName, L.AccountName, L.RemoteIP, L.LogonType)
            | sort(L.Timestamp))


@hunt(tables=["DeviceNetworkEvents", "DeviceLogonEvents"])
def c2_after_logon(ip: str, lookback: str = "7d"):
    """Devices that talked to an IP, with who was logged on there."""
    talkers = (N | where(N.Timestamp > F.ago(lookback), N.RemoteIP == ip)
                 | summarize(first_contact=F.min(N.Timestamp), processes=F.make_set(N.InitiatingProcessFileName),
                             by=N.DeviceName))
    users = (L | where(L.Timestamp > F.ago(lookback), L.ActionType == "LogonSuccess")
               | summarize(users=F.make_set(L.AccountName), by=L.DeviceName))
    return talkers | join(users, on=N.DeviceName, kind="leftouter") | project_cols()


def project_cols():
    return project(col("DeviceName"), col("FirstContact"), col("Processes"), col("Users"))


risky_signins = (
    SigninLogs
    | where(SigninLogs.TimeGenerated > F.ago("1d"), SigninLogs.ResultType != "0")
    | summarize(failures=F.count(), apps=F.make_set(SigninLogs.AppDisplayName),
                by=[SigninLogs.UserPrincipalName, SigninLogs.IPAddress])
    | where(col("Failures") > 5)
)


# -- tests (pytest examples/my_hunts.py) ----------------------------------------------
def test_hunts_validate():
    for q in (new_admin_logons(), c2_after_logon("1.2.3.4"), risky_signins):
        assert q.validate().ok, q.validate()


def test_c2_after_logon_in_lab():
    from cindertrace.engine import LabEngine
    from cindertrace.lab import LabStore, plant_phishing_attachment

    store = LabStore.fake(rows=200, seed=1)
    phish = plant_phishing_attachment(store)
    rs = c2_after_logon(phish.iocs["c2_ip"]).run(LabEngine(store))
    assert rs.column("DeviceName") == [phish.victims["device"]]
    assert "powershell.exe" in rs.first()["Processes"]


def test_custom_table_in_lab():
    from cindertrace.engine import LabEngine
    from cindertrace.lab import LabStore

    store = LabStore()
    store.add_table("SigninLogs", SigninLogs.schema(), [
        {"TimeGenerated": store_now(), "UserPrincipalName": "a@contoso.com", "IPAddress": "198.51.100.9",
         "ResultType": "50126", "AppDisplayName": "Azure Portal"} for _ in range(6)])
    store.now = store_now()
    rs = risky_signins.run(LabEngine(store))
    rs.assert_matches([{"UserPrincipalName": "a@contoso.com", "Failures": 6}])


def store_now():
    import datetime as dt

    return dt.datetime(2026, 6, 1, 12, tzinfo=dt.timezone.utc)
