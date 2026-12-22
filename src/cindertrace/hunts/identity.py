"""Sign-in and logon hunts."""
from __future__ import annotations

from typing import Iterable

from .. import F, col, extend, join, project, sort, summarize, union, where
from ..query import Query
from ..schema.defender import CloudAppEvents, DeviceLogonEvents, EmailEvents, EntraIdSignInEvents
from ._match import filled_set
from ._registry import as_list, hunt

# Entra sign-in error codes. Wrong name or password, locked out, no such user:
WRONG_PASSWORD = [50126, 50053, 50034]
# The password passed, then: MFA needed (50074, 50076, 50079, 50158), Conditional Access block, expired password.
PASSWORD_ACCEPTED = [50074, 50076, 50079, 50158, 53003, 50055]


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


@hunt(tables=["DeviceLogonEvents"], mitre=["T1110"], tags=["identity", "bruteforce"],
      takes=("accounts", "account_name"))
def logon_triage(accounts: Iterable[str] | str = (), min_failures: int = 5, lookback: str = "1d") -> Query:
    """Failed device logons per account: how many, how fast, from where, and whether one got in afterwards.

    Leave ``accounts`` out for everyone. ``GotInAfter`` is true when a successful logon came after the
    account's last failure, which is also what a person who mistyped their password looks like.
    """
    L = DeviceLogonEvents
    wanted = as_list(accounts)
    failed = L.ActionType == "LogonFailed"
    hours = (col("LastFailure") - col("FirstFailure")) / F.timespan("1h")
    return (L | where(L.Timestamp > F.ago(lookback), L.ActionType.in_("LogonFailed", "LogonSuccess"),
                      *([L.AccountName.in_ci(wanted)] if wanted else []))
              | summarize(failures=F.countif(failed), successes=F.countif(~failed),
                          first_failure=F.minif(L.Timestamp, failed), last_failure=F.maxif(L.Timestamp, failed),
                          last_success=F.maxif(L.Timestamp, ~failed),
                          sources=F.make_set_if(L.RemoteIP, failed & F.isnotempty(L.RemoteIP), 50),
                          devices=F.make_set_if(L.DeviceName, failed, 50),
                          reasons=F.make_set_if(L.FailureReason, failed & F.isnotempty(L.FailureReason), 10),
                          by=[L.AccountName, L.AccountDomain])
              | where(col("Failures") >= int(min_failures))
              # under an hour counts as an hour, so a short burst isn't blown up into a huge rate
              | extend(failures_per_hour=F.round(col("Failures") / F.iff(hours > 1.0, hours, 1.0), 1),
                       got_in_after=F.iff(F.isnotnull(col("LastSuccess")), col("LastSuccess") > col("LastFailure"),
                                          False))
              | sort(col("Failures")))


@hunt(tables=["DeviceLogonEvents", "EntraIdSignInEvents"], mitre=["T1110.003"],
      tags=["identity", "entra", "bruteforce"])
def password_spray(min_accounts: int = 5, lookback: str = "1d") -> Query:
    """One IP address failing to log on to many accounts, on devices or in Entra ID, and which accounts let it in.

    ``SignedIn`` lists every account that succeeded from the same address. ``PasswordAccepted`` lists those
    whose password was right but who were stopped by MFA, Conditional Access or an expired password: change
    those passwords too. An office or VPN address shared by many people shows up as well, with most of its
    accounts in ``SignedIn``.
    """
    L, S = DeviceLogonEvents, EntraIdSignInEvents
    on_devices = (L | where(L.Timestamp > F.ago(lookback), L.ActionType.in_("LogonFailed", "LogonSuccess"),
                            F.isnotempty(L.RemoteIP))
                    | project(L.Timestamp, L.RemoteIP.alias("IPAddress"), F.tolower(L.AccountName).alias("Who"),
                              F.iff(L.ActionType == "LogonFailed", "failed", "in").alias("Outcome"))
                    | extend(source="device"))
    in_entra = (S | where(S.Timestamp > F.ago(lookback), S.ErrorCode.in_(0, *WRONG_PASSWORD, *PASSWORD_ACCEPTED),
                          F.isnotempty(S.IPAddress))
                  | project(S.Timestamp, S.IPAddress, F.tolower(S.AccountUpn).alias("Who"),
                            F.case(S.ErrorCode == 0, "in", S.ErrorCode.in_(WRONG_PASSWORD), "failed",
                                   "stopped").alias("Outcome"))
                  | extend(source="entra"))
    failed = col("Outcome") == "failed"
    return (union(on_devices, in_entra, isfuzzy=True)
            | summarize(accounts_tried=F.dcountif(col("Who"), failed), failures=F.countif(failed),
                        first_seen=F.minif(col("Timestamp"), failed), last_seen=F.maxif(col("Timestamp"), failed),
                        signed_in=F.make_set_if(col("Who"), col("Outcome") == "in", 100),
                        password_accepted=F.make_set_if(col("Who"), col("Outcome") == "stopped", 100),
                        tried=F.make_set_if(col("Who"), failed, 100), seen_in=F.make_set_if(col("Source"), failed),
                        by=col("IPAddress"))
            | where(col("AccountsTried") >= int(min_accounts))
            | sort(col("AccountsTried")))


@hunt(tables=["EntraIdSignInEvents"], mitre=["T1078.004"], tags=["identity", "entra", "anomaly"])
def many_countries(min_countries: int = 3, window: str = "1d", lookback: str = "7d") -> Query:
    """Users who signed in successfully from several countries within one ``window`` of time.

    Windows start on fixed boundaries (midnight UTC for ``1d``), so travel across one can be missed.
    A VPN or a phone on roaming can look the same.
    """
    S = EntraIdSignInEvents
    return (S | where(S.Timestamp > F.ago(lookback), S.ErrorCode == 0, F.isnotempty(S.Country))
              | summarize(country_count=F.dcount(S.Country), countries=F.make_set(S.Country, 50), sign_ins=F.count(),
                          first_seen=F.min(S.Timestamp), last_seen=F.max(S.Timestamp),
                          addresses=filled_set(S.IPAddress), applications=filled_set(S.Application, 20),
                          by=[S.AccountUpn, S.Timestamp.bin(window).alias("WindowStart")])
              | where(col("CountryCount") >= int(min_countries))
              | sort(col("CountryCount")))
