"""Attack stories you can plant in a LabStore, with the IOCs you'd expect a hunt to find.

    store = LabStore.fake()
    phish = plant_phishing_attachment(store)
    rs = hunts.malicious_hash_spread([phish.iocs["sha256"]]).run(LabEngine(store))
    assert rs.check("SHA256", [phish.iocs["sha256"]])
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import random
import uuid
from dataclasses import dataclass, field
from typing import Any

from .fake import AD_DOMAIN, DOMAIN


@dataclass
class Scenario:
    name: str
    description: str
    iocs: dict[str, Any] = field(default_factory=dict)
    victims: dict[str, Any] = field(default_factory=dict)
    rows: dict[str, int] = field(default_factory=dict)

    def __str__(self) -> str:
        lines = [f"Scenario: {self.name}", f"  {self.description}"]
        lines += [f"  IOC {k}: {v}" for k, v in self.iocs.items()]
        lines += [f"  victim {k}: {v}" for k, v in self.victims.items()]
        lines += [f"  planted {n} row(s) in {t}" for t, n in self.rows.items()]
        return "\n".join(lines)


def _victim(store: Any, rng: random.Random) -> tuple[dict[str, Any], dict[str, Any]]:
    """Pick a real user/device pair from the generated data so joins hit."""
    devices = [r for r in store.rows("DeviceInfo") if not str(r.get("DeviceName", "")).startswith("srv")]
    if not devices:
        raise ValueError("Generate data first (LabStore.fake()) so there are devices to target")
    dev = rng.choice(devices)
    users = dev.get("LoggedOnUsers") or [{"UserName": "victim"}]
    name = users[0]["UserName"]
    ident = next((r for r in store.rows("IdentityInfo") if r.get("AccountName") == name), None)
    upn = ident["AccountUpn"] if ident else f"{name}@{DOMAIN}"
    return dev, {"AccountName": name, "AccountUpn": upn,
                 "AccountSid": ident.get("OnPremSid") if ident else "S-1-5-21-0-0-0-1001",
                 "AccountObjectId": ident.get("AccountObjectId") if ident else str(uuid.uuid4())}


def plant_phishing_attachment(store: Any, *, seed: int = 99, at: _dt.datetime | None = None,
                              sender: str = "billing@invoices-fabrikarn.com",
                              file_name: str = "Invoice_88213.docm", c2_ip: str = "185.220.101.47",
                              extra_recipients: int = 2) -> Scenario:
    """A macro document is mailed to a few users; one opens it, Word spawns an encoded
    PowerShell, which drops a payload and calls out to a C2 address."""
    rng = random.Random(seed)
    now = at or (store.now - _dt.timedelta(days=1, hours=3))
    sha256 = hashlib.sha256(f"{file_name}|{seed}".encode()).hexdigest()
    payload_sha256 = hashlib.sha256(f"payload|{seed}".encode()).hexdigest()
    dev, victim = _victim(store, rng)
    others = [r["AccountUpn"] for r in rng.sample(store.rows("IdentityInfo"), extra_recipients)
              if r["AccountUpn"] != victim["AccountUpn"]]
    recipients = [victim["AccountUpn"], *others]
    planted: dict[str, int] = {}

    def add(table: str, rows: list[dict[str, Any]]) -> None:
        if table not in store:
            store.add_table(table)
        planted[table] = planted.get(table, 0) + store.insert(table, rows)

    sender_domain = sender.split("@")[1]
    message_ids = {}
    for i, rcpt in enumerate(recipients):
        nmid = str(uuid.UUID(int=rng.getrandbits(128)))
        message_ids[rcpt] = nmid
        t = now + _dt.timedelta(seconds=i * 7)
        add("EmailEvents", [{
            "Timestamp": t, "NetworkMessageId": nmid, "InternetMessageId": f"<{nmid[:12]}@{sender_domain}>",
            "SenderFromAddress": sender, "SenderMailFromAddress": sender, "SenderDisplayName": "Billing Dept",
            "SenderFromDomain": sender_domain, "SenderMailFromDomain": sender_domain, "SenderIPv4": "45.61.137.12",
            "RecipientEmailAddress": rcpt, "Subject": "Overdue invoice #88213 - action required",
            "EmailDirection": "Inbound", "DeliveryAction": "Delivered", "DeliveryLocation": "Inbox/folder",
            "AttachmentCount": 1, "UrlCount": 0, "ThreatTypes": "", "To": rcpt,
            "RecipientDomain": rcpt.split("@")[1], "IsFirstContact": 1,
            "AuthenticationDetails": '{"SPF":"softfail","DKIM":"none","DMARC":"fail"}',
        }])
        add("EmailAttachmentInfo", [{
            "Timestamp": t, "NetworkMessageId": nmid, "SenderFromAddress": sender, "RecipientEmailAddress": rcpt,
            "FileName": file_name, "FileType": "docm", "FileExtension": "docm", "SHA256": sha256, "FileSize": 48211,
        }])
    opened = now + _dt.timedelta(minutes=14)
    folder = f"C:\\Users\\{victim['AccountName']}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\X1Y2Z3"
    base = {"DeviceId": dev["DeviceId"], "DeviceName": dev["DeviceName"]}
    word = {"InitiatingProcessFileName": "outlook.exe", "InitiatingProcessAccountName": victim["AccountName"],
            "InitiatingProcessAccountDomain": AD_DOMAIN.lower(),
            "InitiatingProcessAccountUpn": victim["AccountUpn"]}
    add("DeviceFileEvents", [{
        **base, **word, "Timestamp": opened - _dt.timedelta(seconds=20), "ActionType": "FileCreated",
        "FileName": file_name, "FolderPath": f"{folder}\\{file_name}", "SHA256": sha256, "FileSize": 48211,
    }, {
        **base, "Timestamp": opened + _dt.timedelta(seconds=40), "ActionType": "FileCreated",
        "FileName": "update.dll", "FolderPath": f"C:\\Users\\{victim['AccountName']}\\AppData\\Roaming\\update.dll",
        "SHA256": payload_sha256, "FileSize": 311296, "InitiatingProcessFileName": "powershell.exe",
        "InitiatingProcessAccountName": victim["AccountName"],
    }])
    encoded = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
    add("DeviceProcessEvents", [{
        **base, "Timestamp": opened, "ActionType": "ProcessCreated", "FileName": "winword.exe",
        "FolderPath": r"C:\Program Files\Microsoft Office\root\Office16\winword.exe",
        "AccountUpn": victim["AccountUpn"],
        "ProcessCommandLine": f'"WINWORD.EXE" /n "{folder}\\{file_name}" /o ""',
        "AccountName": victim["AccountName"], "AccountDomain": AD_DOMAIN.lower(),
        "InitiatingProcessFileName": "outlook.exe", "InitiatingProcessAccountName": victim["AccountName"],
        "SHA256": hashlib.sha256(b"winword").hexdigest(),
    }, {
        **base, "Timestamp": opened + _dt.timedelta(seconds=31), "ActionType": "ProcessCreated",
        "FileName": "powershell.exe", "FolderPath": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "AccountUpn": victim["AccountUpn"],
        "ProcessCommandLine": f"powershell.exe -nop -w hidden -enc {encoded}",
        "AccountName": victim["AccountName"], "AccountDomain": AD_DOMAIN.lower(),
        "InitiatingProcessFileName": "winword.exe", "InitiatingProcessCommandLine": f'"WINWORD.EXE" /n "{file_name}"',
        "InitiatingProcessAccountName": victim["AccountName"], "SHA256": hashlib.sha256(b"powershell").hexdigest(),
    }])
    add("DeviceNetworkEvents", [{
        **base, "Timestamp": opened + _dt.timedelta(seconds=36), "ActionType": "ConnectionSuccess",
        "RemoteIP": c2_ip, "RemotePort": 443, "RemoteUrl": "cdn-update-check.net", "Protocol": "Tcp",
        "LocalIP": "10.1.20.44", "RemoteIPType": "Public", "InitiatingProcessFileName": "powershell.exe",
        "InitiatingProcessCommandLine": f"powershell.exe -nop -w hidden -enc {encoded}",
        "InitiatingProcessAccountName": victim["AccountName"], "InitiatingProcessAccountUpn": victim["AccountUpn"],
    }])
    return Scenario(
        "phishing_attachment",
        f"{file_name} from {sender} to {len(recipients)} users; opened on {dev['DeviceName']}.",
        iocs={"sha256": sha256, "payload_sha256": payload_sha256, "sender": sender, "c2_ip": c2_ip,
              "file_name": file_name, "network_message_ids": list(message_ids.values())},
        victims={"device": dev["DeviceName"], "user": victim["AccountName"], "upn": victim["AccountUpn"],
                 "recipients": recipients},
        rows=planted,
    )


def plant_bruteforce(store: Any, *, seed: int = 5, attempts: int = 25, source_ip: str = "203.0.113.77",
                     succeed: bool = True, at: _dt.datetime | None = None) -> Scenario:
    """Repeated failed network logons against one server account from one IP, then a success."""
    rng = random.Random(seed)
    start = at or (store.now - _dt.timedelta(hours=6))
    servers = [r for r in store.rows("DeviceInfo") if str(r.get("DeviceName", "")).startswith("srv")] \
        or store.rows("DeviceInfo")
    dev = rng.choice(servers)
    account = "administrator"
    rows = []
    for i in range(attempts):
        rows.append({"Timestamp": start + _dt.timedelta(seconds=i * 9), "DeviceId": dev["DeviceId"],
                     "DeviceName": dev["DeviceName"], "ActionType": "LogonFailed", "LogonType": "Network",
                     "AccountName": account, "AccountDomain": AD_DOMAIN.lower(), "Protocol": "NTLM",
                     "FailureReason": "InvalidUserNameOrPassword", "RemoteIP": source_ip, "RemoteIPType": "Public",
                     "RemotePort": rng.randint(40000, 60000), "InitiatingProcessFileName": "lsass.exe"})
    if succeed:
        rows.append({**rows[-1], "Timestamp": rows[-1]["Timestamp"] + _dt.timedelta(seconds=30),
                     "ActionType": "LogonSuccess", "FailureReason": "", "IsLocalAdmin": True})
    if "DeviceLogonEvents" not in store:
        store.add_table("DeviceLogonEvents")
    store.insert("DeviceLogonEvents", rows)
    return Scenario("bruteforce", f"{attempts} failed logons for {account} on {dev['DeviceName']} from {source_ip}"
                    + (", then a success." if succeed else "."),
                    iocs={"source_ip": source_ip, "account": account},
                    victims={"device": dev["DeviceName"]}, rows={"DeviceLogonEvents": len(rows)})


def plant_inbox_rule(store: Any, *, seed: int = 42, at: _dt.datetime | None = None,
                     rule_name: str = ".", source_ip: str = "198.51.100.23") -> Scenario:
    """Someone signs in to a mailbox from an unfamiliar IP, reads mail, and adds an inbox rule with a very
    short name that hides replies. A second, Outlook-style rule follows from the same IP."""
    rng = random.Random(seed)
    start = at or (store.now - _dt.timedelta(hours=20))
    _, victim = _victim(store, rng)
    upn = victim["AccountUpn"]
    second_name = rule_name * 2
    sign_in = {"Timestamp": start, "AccountUpn": upn, "AccountObjectId": victim["AccountObjectId"],
               "Application": "Office 365 Exchange Online", "IPAddress": source_ip, "Country": "NL",
               "City": "Amsterdam", "ErrorCode": 0, "LogonType": '["interactiveUser"]'}

    def event(minutes: int, action: str, **raw: Any) -> dict[str, Any]:
        return {"Timestamp": start + _dt.timedelta(minutes=minutes), "ActionType": action,
                "Application": "Microsoft Exchange Online", "AccountObjectId": victim["AccountObjectId"],
                "AccountId": victim["AccountObjectId"], "IPAddress": source_ip, "CountryCode": "NL",
                "RawEventData": {"Operation": action, "UserId": upn, "Workload": "Exchange", **raw}}

    events = [
        event(3, "MailItemsAccessed"),
        event(9, "New-InboxRule", Parameters=[
            {"Name": "Name", "Value": rule_name},
            {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;wire"},
            {"Name": "MoveToFolder", "Value": "RSS Subscriptions"}, {"Name": "MarkAsRead", "Value": "True"}]),
        # Outlook on the desktop records rules in another shape
        event(26, "UpdateInboxRules", MailboxOwnerUPN=upn, OperationProperties=[
            {"Name": "RuleOperation", "Value": "AddMailboxRule"}, {"Name": "RuleName", "Value": second_name},
            {"Name": "RuleState", "Value": "Enabled"}, {"Name": "RuleActions", "Value": '[{"ActionType":"Delete"}]'}]),
        event(31, "Send"),
    ]
    planted = {}
    for table, rows in (("EntraIdSignInEvents", [sign_in]), ("CloudAppEvents", events)):
        if table not in store:
            store.add_table(table)
        planted[table] = store.insert(table, rows)
    return Scenario("inbox_rule", f"Inbox rules {rule_name!r} and {second_name!r} added to {upn} from {source_ip}.",
                    iocs={"source_ip": source_ip, "rule_names": [rule_name, second_name]},
                    victims={"upn": upn, "user": victim["AccountName"]}, rows=planted)


def plant_password_spray(store: Any, *, seed: int = 77, at: _dt.datetime | None = None, accounts: int = 12,
                         source_ip: str = "192.0.2.66", forward_to: str = "archive@mail-fabrikarn.com") -> Scenario:
    """One IP address tries a common password against many Entra accounts. One password is right but
    MFA stops it; another account lets it in, and its mailbox is then set to forward everything to an outside
    address."""
    rng = random.Random(seed)
    start = at or (store.now - _dt.timedelta(hours=9))
    people = list({r["AccountUpn"]: r for r in store.rows("IdentityInfo")
                   if not str(r.get("AccountName", "")).startswith("svc")}.values())
    if len(people) < accounts:
        raise ValueError(f"The lab has {len(people)} users, fewer than the {accounts} accounts to try")
    targets = rng.sample(people, accounts)
    victim = targets[-1]
    upn = victim["AccountUpn"]

    def sign_in(seconds: int, who: dict[str, Any], error: int) -> dict[str, Any]:
        return {"Timestamp": start + _dt.timedelta(seconds=seconds), "AccountUpn": who["AccountUpn"],
                "AccountObjectId": who.get("AccountObjectId"), "Application": "Office 365 Exchange Online",
                "IPAddress": source_ip, "Country": "RO", "City": "Bucharest", "ErrorCode": error}

    rows = {"EntraIdSignInEvents": [*(sign_in(i * 40, who, 50126) for i, who in enumerate(targets)),
                                    sign_in(accounts * 40, targets[0], 50076),
                                    sign_in(accounts * 40 + 1800, victim, 0)],
            "CloudAppEvents": [{
                "Timestamp": start + _dt.timedelta(seconds=accounts * 40 + 2100), "ActionType": "Set-Mailbox",
                "Application": "Microsoft Exchange Online", "AccountObjectId": victim.get("AccountObjectId"),
                "AccountId": victim.get("AccountObjectId"), "IPAddress": source_ip, "CountryCode": "RO",
                "RawEventData": {"Operation": "Set-Mailbox", "UserId": upn, "Workload": "Exchange", "Parameters": [
                    {"Name": "Identity", "Value": upn}, {"Name": "ForwardingSmtpAddress", "Value": f"smtp:{forward_to}"},
                    {"Name": "DeliverToMailboxAndForward", "Value": "True"}]}}]}
    planted = {}
    for table, new in rows.items():
        if table not in store:
            store.add_table(table)
        planted[table] = store.insert(table, new)
    return Scenario("password_spray", f"{source_ip} tried {accounts} accounts; {upn} let it in and now forwards mail out.",
                    iocs={"source_ip": source_ip, "forward_to": forward_to},
                    victims={"upn": upn, "password_known": targets[0]["AccountUpn"], "user": victim["AccountName"]}, rows=planted)
