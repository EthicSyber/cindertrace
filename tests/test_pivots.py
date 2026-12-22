"""The question-first hunts (attachment, inbox rules) and going from one result to the next."""
import pytest

from cindertrace import QueryBuildError, QueryValidationError, col, hunts, where
from cindertrace.cli import main
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_inbox_rule, plant_phishing_attachment
from cindertrace.results import ResultSet

from .conftest import NOW


@pytest.fixture(scope="module")
def case():
    store = LabStore.fake(rows=250, seed=11, now=NOW)
    return LabEngine(store), plant_phishing_attachment(store), plant_inbox_rule(store)


def rule_event(name, action="New-InboxRule", user="a@contoso.com", **raw):
    pairs = {"New-InboxRule": "Parameters", "Set-InboxRule": "Parameters"}.get(action, "OperationProperties")
    return {"Timestamp": NOW, "ActionType": action, "IPAddress": "203.0.113.5",
            "RawEventData": {"UserId": user, pairs: name, **raw}}


# -- who had an attachment ------------------------------------------------------
@pytest.mark.parametrize("by", ["file_name", "sha256"])
def test_who_had_attachment_by_name_or_hash(case, by):
    engine, phish, _ = case
    rs = hunts.who_had_attachment(phish.iocs[by].upper()).run(engine)
    assert sorted(rs.column("Person")) == sorted(phish.victims["recipients"])
    seen = {r["Person"]: r for r in rs}
    victim = seen[phish.victims["upn"]]
    assert sorted(victim["SeenIn"]) == ["device", "email"] and victim["Devices"] == [phish.victims["device"]]
    others = [r for p, r in seen.items() if p != phish.victims["upn"]]
    assert all(r["SeenIn"] == ["email"] and r["Devices"] == [] for r in others)
    assert all(r["Delivery"] == ["Delivered"] for r in seen.values())


def test_who_had_attachment_sources_and_partial(case):
    engine, phish, _ = case
    query = hunts.who_had_attachment("Invoice_88213.docm", sources="device")
    assert "Email" not in query.kql() and "union" not in query.kql()
    assert query.run(engine).column("Person") == [phish.victims["upn"]]
    assert len(hunts.who_had_attachment("88213").run(engine)) == 0
    assert len(hunts.who_had_attachment("88213", partial=True).run(engine)) == len(phish.victims["recipients"])


def test_who_had_attachment_arguments():
    assert '"Smith, John.pdf"' in hunts.who_had_attachment("Smith, John.pdf").kql()  # a comma is part of the name
    for bad in ("", [], "  "):
        with pytest.raises(QueryBuildError, match="file name or a SHA256"):
            hunts.who_had_attachment(bad)
    for sources in ("cloud", ""):
        with pytest.raises(QueryBuildError, match="email, device"):
            hunts.who_had_attachment("a.pdf", sources=sources)


def test_who_had_attachment_falls_back_to_account_name(empty_lab):
    store, engine = empty_lab
    store.add_table("DeviceFileEvents")
    store.insert("DeviceFileEvents", [{"Timestamp": NOW, "FileName": "a.pdf", "DeviceName": "ws-1",
                                       "InitiatingProcessAccountName": "JDoe"}])
    rs = hunts.who_had_attachment("a.pdf", sources="device").run(engine)
    assert rs.column("Person") == ["jdoe"]
    assert "last_logon_devices" in [p.name for p in rs.pivots()]
    assert "sign_ins_by_user" not in [p.name for p in rs.pivots()]  # not a full user name


# -- inbox rules ------------------------------------------------------------------
def test_short_inbox_rules_finds_only_the_planted_ones(case):
    engine, _, rule = case
    rs = hunts.short_inbox_rules().run(engine)
    assert sorted(rs.column("RuleName")) == sorted(rule.iocs["rule_names"])
    assert set(rs.column("Mailbox")) == {rule.victims["upn"]}
    assert rs[rs["RuleName"] == "."].first()["Settings"]["MoveToFolder"] == "RSS Subscriptions"


def test_short_inbox_rules_length_boundary_and_actions(empty_lab):
    store, engine = empty_lab
    store.add_table("CloudAppEvents")

    def named(name):
        return [{"Name": "Name", "Value": name}]

    def desktop(name, operation):
        return [{"Name": "RuleOperation", "Value": operation}, {"Name": "RuleName", "Value": name}]

    store.insert("CloudAppEvents", [
        rule_event(named("four")), rule_event(named("fives")),
        rule_event(named("x"), "Set-InboxRule"),
        rule_event(desktop("new", "AddMailboxRule"), "UpdateInboxRules", user="S-1-5-18", MailboxOwnerUPN="b@contoso.com"),
        rule_event(desktop("mod", "ModifyMailboxRule"), "UpdateInboxRules"),
        rule_event([{"Name": "MarkAsRead", "Value": "True"}]),
    ])
    rs = hunts.short_inbox_rules().run(engine)
    assert sorted(rs.column("RuleName")) == ["", "four", "new"]
    assert "fives" in hunts.short_inbox_rules(shorter_than=6).run(engine).column("RuleName")
    rs = hunts.inbox_rules("B@contoso.com").run(engine)  # the mailbox owner, not the acting account
    assert rs.column("RuleName") == ["new"] and rs.column("Mailbox") == ["b@contoso.com"]
    assert sorted(hunts.inbox_rules("a@contoso.com").run(engine).column("RuleName")) == ["", "fives", "four", "mod", "x"]


# -- pivots -------------------------------------------------------------------------
def test_rule_to_ip_to_user(case):
    engine, _, rule = case
    rules = hunts.short_inbox_rules().run(engine)
    accounts = rules.pivot("accounts_from_ip").run(engine)
    assert accounts.column("Account") == [rule.victims["upn"]]
    assert "Sign-in" in accounts.first()["Activities"] and "New-InboxRule" in accounts.first()["Activities"]
    sign_ins = accounts.pivot("sign_ins_by_user").run(engine)
    assert rule.iocs["source_ip"] in sign_ins.column("IPAddress")
    activity = rules.pivot("mailbox_activity").run(engine)
    assert {"MailItemsAccessed", "Send"} <= set(activity[activity["IPAddress"] == rule.iocs["source_ip"]].column("ActionType"))


def test_attachment_to_rules_execution_and_renamed_copies(case):
    engine, phish, _ = case
    rs = hunts.who_had_attachment(phish.iocs["file_name"]).run(engine)
    assert set(rs.pivot("inbox_rules").run(engine).column("Account")) <= set(phish.victims["recipients"])
    assert rs.pivot("file_execution").run(engine).column("DeviceName") == [phish.victims["device"]]
    assert phish.iocs["sha256"] in rs.pivot("who_had_attachment").kql()
    names = [p.name for p in rs.pivots()]
    assert {"inbox_rules", "file_execution", "malicious_hash_spread", "emails_by_sender"} <= set(names)
    assert "accounts_from_ip" not in names


def test_pivot_is_a_query_you_can_extend_and_narrow(case):
    engine, phish, _ = case
    rs = hunts.who_had_attachment(phish.iocs["file_name"]).run(engine)
    one = rs[rs["Person"] == phish.victims["upn"]]
    query = one.pivot("sign_ins_by_user", lookback="3d")
    assert "ago(3d)" in query.kql() and phish.victims["recipients"][1] not in query.kql()
    assert (query | where(col("Failures") > 1000)).run(engine).empty


def test_pivot_refuses_rather_than_dropping_values():
    rs = ResultSet({"AccountUpn": "string", "Owner": "string"},
                   [{"AccountUpn": "a@x.com", "Owner": "o@x.com"}, {"AccountUpn": "A@X.com"}, {"AccountUpn": "b@x.com"}])
    with pytest.raises(QueryBuildError, match="takes one upn.*has 2: a@x.com, b@x.com"):
        rs.pivot("conditional_access_blocks")
    assert '"o@x.com"' in rs.pivot("conditional_access_blocks", column="Owner").kql()
    assert "narrow to one first" in str(next(p for p in rs.pivots() if p.name == "conditional_access_blocks"))
    with pytest.raises(QueryBuildError, match="no column here"):
        rs.pivot("accounts_from_ip")
    with pytest.raises(QueryBuildError, match="doesn't take values"):
        rs.pivot("bruteforce")
    with pytest.raises(QueryBuildError, match="Nothing to pivot on"):
        rs[:0].pivot("inbox_rules")
    with pytest.raises(QueryValidationError, match="No column"):
        rs.pivot("inbox_rules", column="Nope")
    with pytest.raises(KeyError, match="Did you mean"):
        rs.pivot("inbox_rule")
    many = ResultSet({"AccountUpn": "string"}, [{"AccountUpn": f"u{i}@x.com"} for i in range(501)])
    with pytest.raises(QueryBuildError, match="501 values"):
        many.pivot("inbox_rules")


def test_every_takes_names_a_real_parameter():
    for h in hunts.catalog():
        if h.takes:
            assert h.takes[0] in h.params and h.takes[1] in hunts.PIVOT_COLUMNS, h.name


def test_cli_pivots(capsys):
    base = ["lab", "short_inbox_rules", "--scenario", "inbox_rule", "--rows", "50"]
    assert main([*base, "--pivots"]) == 0
    assert "--pivot accounts_from_ip" in capsys.readouterr().out
    assert main([*base, "-p", "lookback=2d", "--pivot", "accounts_from_ip", "--pivot", "sign_ins_by_user"]) == 0
    out = capsys.readouterr().out
    assert out.index("RuleName") < out.index("Pivot: accounts_from_ip") < out.index("Pivot: sign_ins_by_user")
    with pytest.raises(SystemExit, match="Did you mean"):
        main([*base, "--pivot", "account_from_ip"])
    with pytest.raises(SystemExit, match="doesn't take values"):
        main([*base, "--pivot", "bruteforce"])
