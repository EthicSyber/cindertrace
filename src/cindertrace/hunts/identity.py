"""Sign-in and logon hunts."""
from __future__ import annotations

from typing import Iterable

from .. import F, col, extend, join, project, sort, summarize, union, where
from ..query import Query
from ..schema.defender import CloudAppEvents, DeviceLogonEvents, EmailEvents, EntraIdSignInEvents
from ._registry import as_list, hunt


@hunt(tables=["DeviceLogonEvents"], tags=["identity", "lookup"], takes=("account_name", "account_name"))
def last_logon_devices(account_name: str, lookback: str = "30d") -> Query:
    """Which devices a user logs on to, newest first (account name without the @domain).

    Domain controllers and servers show up too; the user's own machine is usually the
    workstation-named one with interactive logons.
    """
    L = DeviceLogonEvents
    return (L | where(L.Timestamp > F.ago(lookback), L.AccountName.ieq(account_name),
                      L.ActionType == "LogonSuccess")
              | summarize(last_logon=F.max(L.Timestamp), logons=F.count(),
                          logon_types=F.make_set(L.LogonType), by=[L.DeviceName, L.AccountName, L.AccountDomain])
              | sort(col("LastLogon")))


@hunt(tables=["EntraIdSignInEvents"], mitre=["T1078"], tags=["identity", "entra"], takes=("upn", "upn"))
def conditional_access_blocks(upn: str, lookback: str = "7d") -> Query:
    """Sign-ins for a user blocked by Conditional Access (error 53003), with the policy details."""
    S = EntraIdSignInEvents
    return (S | where(S.Timestamp > F.ago(lookback), S.AccountUpn.ieq(upn), S.ErrorCode == 53003)
              | extend(failed_policy=F.tostring(S.ConditionalAccessPolicies))
              | project(S.Timestamp, S.Application, S.IPAddress, S.Country, S.DeviceName, col("FailedPolicy")))


@hunt(tables=["DeviceLogonEvents"], mitre=["T1110"], tags=["identity", "bruteforce"])
def bruteforce(threshold: int = 3, lookback: str = "10d") -> Query:
    """Devices/accounts with more than ``threshold`` failed logons."""
    L = DeviceLogonEvents
    return (L | where(L.Timestamp > F.ago(lookback), L.ActionType == "LogonFailed")
              | summarize(logon_failures=F.count(), sources=F.make_set(L.RemoteIP, 20),
                          first_seen=F.min(L.Timestamp), last_seen=F.max(L.Timestamp),
                          by=[L.DeviceName, L.AccountName, L.LogonType])
              | where(col("LogonFailures") > int(threshold))
              | sort(col("LogonFailures")))


@hunt(tables=["EmailEvents", "DeviceLogonEvents"], mitre=["T1566", "T1078"], tags=["identity", "email"])
def logons_after_malware_email(window: str = "30m", lookback: str = "7d") -> Query:
    """Users who logged on to a device within ``window`` of receiving a malware email."""
    E, L = EmailEvents, DeviceLogonEvents
    emails = (E | where(E.Timestamp > F.ago(lookback), E.ThreatTypes.has("Malware"))
                | project(E.Timestamp.alias("EmailReceivedTime"), E.Subject, E.SenderFromAddress,
                          account_name=F.tostring(F.split(E.RecipientEmailAddress, "@")[0])))
    logons = (L | where(L.Timestamp > F.ago(lookback), L.ActionType == "LogonSuccess")
                | project(L.DeviceName, L.AccountName, logon_time=L.Timestamp))
    gap = col("LogonTime") - col("EmailReceivedTime")
    return (emails
            | join(logons, on="AccountName", kind="inner")
            | where(gap.between(F.timespan("0m"), F.timespan(window)))
            | project(col("AccountName"), col("DeviceName"), col("EmailReceivedTime"), col("LogonTime"),
                      col("Subject"), col("SenderFromAddress")))


@hunt(tables=["DeviceLogonEvents"], tags=["identity", "anomaly"])
def logon_burst(threshold: int = 10, lookback: str = "1d", bucket: str = "1h") -> Query:
    """Accounts with an unusual number of logons on one device within a time bucket."""
    L = DeviceLogonEvents
    return (L | where(L.Timestamp > F.ago(lookback))
              | summarize(F.count(), by=[L.AccountName, L.DeviceName, L.Timestamp.bin(bucket)])
              | where(col("count_") > int(threshold))
              | sort(col("count_")))


@hunt(tables=["EntraIdSignInEvents"], mitre=["T1078.004"], tags=["identity", "entra"], takes=("users", "upn"))
def sign_ins_by_user(users: Iterable[str] | str, lookback: str = "30d") -> Query:
    """Where these users signed in from: one row per user, IP address and country, newest first."""
    S = EntraIdSignInEvents
    return (S | where(S.Timestamp > F.ago(lookback), S.AccountUpn.in_ci(as_list(users)))
              | summarize(first_seen=F.min(S.Timestamp), last_seen=F.max(S.Timestamp),
                          sign_ins=F.countif(S.ErrorCode == 0), failures=F.countif(S.ErrorCode != 0),
                          applications=F.make_set(S.Application, 20),
                          by=[S.AccountUpn, S.IPAddress, S.Country])
              | sort(col("LastSeen")))


@hunt(tables=["EntraIdSignInEvents", "CloudAppEvents"], mitre=["T1078.004"], tags=["identity", "entra", "cloud"],
      takes=("ips", "ip"))
def accounts_from_ip(ips: Iterable[str] | str, lookback: str = "30d") -> Query:
    """Every account that signed in or used a cloud app from these IP addresses."""
    S, C = EntraIdSignInEvents, CloudAppEvents
    wanted = as_list(ips)
    sign_ins = (S | where(S.Timestamp > F.ago(lookback), S.IPAddress.in_(wanted))
                  | project(S.Timestamp, S.IPAddress, S.AccountUpn.tolower().alias("Account"),
                            activity=F.iff(S.ErrorCode == 0, "Sign-in", "Failed sign-in")))
    cloud = (C | where(C.Timestamp > F.ago(lookback), C.IPAddress.in_(wanted))
               | project(C.Timestamp, C.IPAddress,
                         F.tolower(F.tostring(C.RawEventData["UserId"])).alias("Account"),
                         activity=C.ActionType))
    return (union(sign_ins, cloud, isfuzzy=True)
            | summarize(first_seen=F.min(col("Timestamp")), last_seen=F.max(col("Timestamp")), events=F.count(),
                        activities=F.make_set(col("Activity"), 30), by=[col("IPAddress"), col("Account")])
            | sort(col("LastSeen")))
