"""Hunts that answer one question directly: who visited, who ran, what happened on a device, who is spraying."""
import datetime as dt

import pytest

from cindertrace import QueryBuildError, hunts
from cindertrace.cli import main
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce, plant_password_spray, plant_phishing_attachment

from .conftest import NOW


@pytest.fixture(scope="module")
def case():
    store = LabStore.fake(rows=250, seed=11, now=NOW)
    return LabEngine(store), plant_phishing_attachment(store), plant_bruteforce(store), plant_password_spray(store)


def ago(**kw):
    return NOW - dt.timedelta(**kw)


# -- who visited / who ran ----------------------------------------------------------
def test_who_visited_by_domain_and_ip(case):
    engine, phish, *_ = case
    for site in ("cdn-update-check.net", phish.iocs["c2_ip"]):
        rs = hunts.who_visited(site).run(engine)
        assert rs.column("Person") == [phish.victims["upn"]], site
        assert rs.first()["Devices"] == [phish.victims["device"]] and rs.first()["Programs"] == ["powershell.exe"]
        assert rs.first()["Addresses"] == [phish.iocs["c2_ip"]]


def test_who_visited_joins_clicks_and_matches_whole_words(empty_lab):
    store, engine = empty_lab
    store.add_table("DeviceNetworkEvents")
    store.add_table("UrlClickEvents")
    net = {"Timestamp": ago(hours=1), "DeviceName": "ws-1", "ActionType": "ConnectionSuccess", "RemoteIP": "203.0.113.8"}
    store.insert("DeviceNetworkEvents", [
        {**net, "RemoteUrl": "www.evil.com", "InitiatingProcessAccountUpn": "A@x.com"},
        {**net, "RemoteUrl": "notevil.com", "InitiatingProcessAccountUpn": "b@x.com"}])
    store.insert("UrlClickEvents", [
        {"Timestamp": ago(hours=2), "Url": "https://evil.com/login", "AccountUpn": "a@x.com", "ActionType": "ClickBlocked"}])
    rs = hunts.who_visited("evil.com").run(engine)
    assert rs.column("Person") == ["a@x.com"]
    assert sorted(rs.first()["SeenIn"]) == ["click", "device"] and rs.first()["Addresses"] == ["203.0.113.8"]
    assert sorted(rs.first()["Outcomes"]) == ["ClickBlocked", "ConnectionSuccess"]


def test_who_ran_finds_renamed_copies_and_filters_commands(empty_lab):
    store, engine = empty_lab
    store.add_table("DeviceProcessEvents")
    row = {"Timestamp": ago(hours=1), "AccountName": "jdoe", "SHA256": "b" * 64}
    store.insert("DeviceProcessEvents", [
        {**row, "DeviceName": "ws-1", "FileName": "tool.exe", "ProcessCommandLine": "tool.exe -scan"},
        {**row, "DeviceName": "ws-2", "FileName": "x.exe", "ProcessVersionInfoOriginalFileName": "Tool.exe",
         "ProcessCommandLine": "x.exe -help"},
        {**row, "DeviceName": "ws-3", "FileName": "other.exe", "SHA256": "c" * 64}])
    assert sorted(hunts.who_ran("TOOL.EXE").run(engine).column("DeviceName")) == ["ws-1", "ws-2"]
    assert hunts.who_ran("tool.exe", command="-scan").run(engine).column("DeviceName") == ["ws-1"]
    assert hunts.who_ran("c" * 64).run(engine).column("DeviceName") == ["ws-3"]


@pytest.mark.parametrize("hunt", [hunts.who_visited, hunts.who_ran, hunts.device_timeline])
def test_blank_input_is_refused(hunt):
    with pytest.raises(QueryBuildError, match="needs"):
        hunt(" ")


# -- one device ---------------------------------------------------------------------
def test_device_timeline_around_a_moment(case):
    engine, phish, *_ = case
    short = phish.victims["device"].split(".")[0]
    rs = hunts.device_timeline(short, around="2026-05-31T09:14Z", window="2m").run(engine)
    assert set(rs.column("DeviceName")) == {phish.victims["device"]}
    assert {"process", "file", "network"} <= set(rs.column("Kind"))
    assert {"winword.exe", "powershell.exe", "update.dll", "cdn-update-check.net"} <= set(rs.column("What"))
    assert rs.column("Timestamp") == sorted(rs.column("Timestamp"), reverse=True)
    middle = dt.datetime(2026, 5, 31, 9, 14, tzinfo=dt.timezone.utc)
    assert all(abs(t - middle) <= dt.timedelta(minutes=2) for t in rs.column("Timestamp"))


def test_pivot_to_the_device(case):
    engine, phish, *_ = case
    had = hunts.who_had_attachment(phish.iocs["file_name"]).run(engine)
    query = had.pivot("device_timeline", around="2026-05-31T09:14Z")
    assert set(query.run(engine).column("DeviceName")) == {phish.victims["device"]}


# -- passwords ------------------------------------------------------------------------
def test_password_spray_and_where_it_leads(case):
    engine, _, _, spray = case
    rs = hunts.password_spray().run(engine)
    row = next(r for r in rs if r["IPAddress"] == spray.iocs["source_ip"])
    assert row["AccountsTried"] == 12 and row["SeenIn"] == ["entra"]
    assert row["SignedIn"] == [spray.victims["upn"]] and row["PasswordAccepted"] == [spray.victims["password_known"]]
    only = rs[rs["IPAddress"] == spray.iocs["source_ip"]]
    assert set(only.pivot("sign_ins_by_user").run(engine).column("AccountUpn")) == {
        spray.victims["upn"], spray.victims["password_known"]}
    assert spray.iocs["source_ip"] not in hunts.password_spray(min_accounts=13).run(engine).column("IPAddress")


def test_password_spray_on_devices(empty_lab):
    store, engine = empty_lab
    store.add_table("DeviceLogonEvents")
    store.insert("DeviceLogonEvents", [
        {"Timestamp": ago(minutes=i), "ActionType": "LogonFailed", "AccountName": f"user{i}", "RemoteIP": "10.0.0.9"}
        for i in range(5)] + [
        {"Timestamp": ago(minutes=9), "ActionType": "LogonFailed", "AccountName": "user1", "RemoteIP": "10.0.0.8"}])
    rs = hunts.password_spray().run(engine)
    assert rs.column("IPAddress") == ["10.0.0.9"] and rs.first()["SeenIn"] == ["device"] and rs.first()["SignedIn"] == []


def test_logon_triage(case, empty_lab):
    engine, _, brute, _ = case
    rs = hunts.logon_triage("ADMINISTRATOR").run(engine)
    row = rs.first()
    assert len(rs) == 1 and row["Failures"] == 25 and row["GotInAfter"] is True
    assert row["Sources"] == [brute.iocs["source_ip"]] and row["FailuresPerHour"] == 25  # a burst counts as one hour

    store, engine = empty_lab
    store.add_table("DeviceLogonEvents")
    fail = {"ActionType": "LogonFailed", "AccountName": "slow"}
    store.insert("DeviceLogonEvents", [{**fail, "Timestamp": ago(hours=h)} for h in range(1, 7)]
                 + [{**fail, "Timestamp": ago(hours=7), "ActionType": "LogonSuccess"}])
    row = hunts.logon_triage().run(engine).first()
    assert row["FailuresPerHour"] == 1.2 and row["GotInAfter"] is False  # 6 over 5 hours; the success came first
    assert hunts.logon_triage(min_failures=7).run(engine).empty


def test_many_countries(empty_lab):
    store, engine = empty_lab
    store.add_table("EntraIdSignInEvents")
    rows = [("a@x.com", "US", 0), ("a@x.com", "NL", 0), ("a@x.com", "RO", 0),
            ("b@x.com", "US", 0), ("b@x.com", "NL", 0), ("b@x.com", "RO", 50126), ("b@x.com", "", 0)]
    store.insert("EntraIdSignInEvents", [{"Timestamp": ago(hours=i + 1), "AccountUpn": u, "Country": c, "ErrorCode": e}
                                         for i, (u, c, e) in enumerate(rows)])
    rs = hunts.many_countries().run(engine)
    assert rs.column("AccountUpn") == ["a@x.com"] and rs.first()["CountryCount"] == 3


# -- mail leaving ------------------------------------------------------------------------
def test_mail_forwarding(case, empty_lab):
    engine, _, _, spray = case
    rs = hunts.mail_forwarding().run(engine)
    assert rs.column("Mailbox") == [spray.victims["upn"]] and spray.iocs["forward_to"] in rs.first()["ForwardsTo"]

    store, engine = empty_lab
    store.add_table("CloudAppEvents")

    def event(action, key, *pairs):
        return {"Timestamp": NOW, "ActionType": action, "RawEventData": {
            "UserId": "admin@x.com", key: [{"Name": n, "Value": v} for n, v in pairs]}}

    actions = '[{"ActionType":"Forward","Recipients":["out@y.com"]}]'
    store.insert("CloudAppEvents", [
        event("New-InboxRule", "Parameters", ("Name", "fwd"), ("ForwardTo", "out@y.com")),
        event("New-InboxRule", "Parameters", ("Name", "tidy"), ("MoveToFolder", "Archive")),
        event("Set-Mailbox", "Parameters", ("Identity", "m@x.com"), ("ForwardingSmtpAddress", "")),
        event("Set-Mailbox", "Parameters", ("Identity", "m@x.com"), ("ForwardingAddress", "n@x.com")),
        event("UpdateInboxRules", "OperationProperties", ("RuleOperation", "AddMailboxRule"), ("RuleName", "desk"),
              ("RuleActions", actions)),
        event("UpdateInboxRules", "OperationProperties", ("RuleOperation", "RemoveMailboxRule"), ("RuleName", "gone"),
              ("RuleActions", actions))])
    rs = hunts.mail_forwarding().run(engine)
    assert sorted(zip(rs.column("RuleName"), rs.column("ForwardsTo"))) == [
        ("", "n@x.com"), ("desk", actions), ("fwd", "out@y.com")]
    assert rs[rs["RuleName"] == ""].column("Mailbox") == ["m@x.com"]


# -- the list view --------------------------------------------------------------------------
def test_cli_list_view(capsys):
    argv = ["lab", "password_spray", "--scenario", "password_spray", "--rows", "50", "--max-rows", "1"]
    assert main([*argv, "--list", "--pivot", "accounts_from_ip"]) == 0
    out = capsys.readouterr().out
    assert "row 1 of" in out and "AccountsTried : 12" in out and "│" not in out and "…" not in out.split("Pivot")[0]
    assert main(argv) == 0
    assert "│ IPAddress" in capsys.readouterr().out  # the table is still the default
