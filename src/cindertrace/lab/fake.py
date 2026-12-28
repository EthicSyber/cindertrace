"""Synthetic Defender-style telemetry for the lab.

Every table draws from one shared "universe" of users, devices, files, IPs and emails,
so joins line up the way they do in a real tenant: the SHA256 on an email attachment
can show up in DeviceFileEvents, and the DeviceId in DeviceLogonEvents exists in DeviceInfo.
Everything is seeded, so the same seed gives the same data.

Columns are filled by name (DeviceName, SHA256, RemoteIP, ...); unknown columns fall
back to a value of the right type, so custom tables work too.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import random
import string
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..kqltypes import KqlType

DOMAIN = "contoso.com"
AD_DOMAIN = "CONTOSO"

FIRST = ["alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "jamie", "drew", "avery",
         "quinn", "reese", "parker", "rowan", "skyler", "dakota", "emerson", "finley", "harper", "kai"]
LAST = ["nguyen", "garcia", "smith", "patel", "kim", "brown", "lopez", "khan", "wilson", "silva"]

BENIGN_FILES = [
    ("chrome.exe", r"C:\Program Files\Google\Chrome\Application"),
    ("msedge.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application"),
    ("outlook.exe", r"C:\Program Files\Microsoft Office\root\Office16"),
    ("winword.exe", r"C:\Program Files\Microsoft Office\root\Office16"),
    ("excel.exe", r"C:\Program Files\Microsoft Office\root\Office16"),
    ("teams.exe", r"C:\Users\Public\AppData\Local\Microsoft\Teams"),
    ("svchost.exe", r"C:\Windows\System32"),
    ("explorer.exe", r"C:\Windows"),
    ("cmd.exe", r"C:\Windows\System32"),
    ("powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0"),
    ("conhost.exe", r"C:\Windows\System32"),
    ("msiexec.exe", r"C:\Windows\System32"),
    ("onedrive.exe", r"C:\Program Files\Microsoft OneDrive"),
    ("notepad.exe", r"C:\Windows\System32"),
    ("taskhostw.exe", r"C:\Windows\System32"),
    ("MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0"),
]
DOCS = ["Q3_report.xlsx", "budget_2026.xlsx", "meeting_notes.docx", "invoice_4471.pdf", "roadmap.pptx",
        "timesheet.xlsx", "policy_update.pdf", "onboarding.docx", "vendor_list.csv", "design_v2.pdf"]
PARENTS = {"chrome.exe": "explorer.exe", "msedge.exe": "explorer.exe", "outlook.exe": "explorer.exe",
           "winword.exe": "outlook.exe", "excel.exe": "explorer.exe", "teams.exe": "explorer.exe",
           "cmd.exe": "explorer.exe", "powershell.exe": "explorer.exe", "conhost.exe": "cmd.exe",
           "notepad.exe": "explorer.exe", "svchost.exe": "services.exe", "explorer.exe": "userinit.exe",
           "msiexec.exe": "services.exe", "onedrive.exe": "explorer.exe", "taskhostw.exe": "svchost.exe",
           "MsMpEng.exe": "services.exe"}
SITES = ["login.microsoftonline.com", "outlook.office365.com", "teams.microsoft.com", "github.com",
         "www.google.com", "contoso.sharepoint.com", "cdn.office.net", "update.googleapis.com",
         "slack.com", "docs.python.org", "news.ycombinator.com", "zoom.us"]
SENDER_DOMAINS = ["fabrikam.com", "northwindtraders.com", "adatum.com", "tailspintoys.com",
                  "wingtiptoys.com", "litware.com", "proseware.com"]
SUBJECTS = ["Weekly sync notes", "Updated invoice", "Re: project timeline", "Your PTO request",
            "Quarterly results", "Action required: review document", "Lunch on Friday?",
            "Contract draft v3", "Shipping confirmation", "Security awareness training"]
APPS = ["Microsoft Teams", "Office 365 Exchange Online", "Microsoft Office", "Azure Portal",
        "Office 365 SharePoint Online", "Microsoft Authentication Broker", "OneDrive SyncEngine"]
RULE_NAMES = ["Newsletters", "Project updates", "Move team reports", "Travel receipts", "Build alerts"]
COUNTRIES = [("US", "WA", "Redmond"), ("US", "NY", "New York"), ("GB", "", "London"), ("DE", "", "Berlin"),
             ("CA", "ON", "Toronto")]

ACTION_TYPES = {
    "DeviceProcessEvents": ["ProcessCreated"],
    "DeviceFileEvents": ["FileCreated", "FileModified", "FileRenamed", "FileDeleted"],
    "DeviceNetworkEvents": ["ConnectionSuccess", "ConnectionSuccess", "ConnectionSuccess", "ConnectionFailed",
                            "InboundConnectionAccepted", "DnsConnectionInspected"],
    "DeviceLogonEvents": ["LogonSuccess", "LogonSuccess", "LogonSuccess", "LogonFailed", "LogonAttempted"],
    "DeviceRegistryEvents": ["RegistryValueSet", "RegistryKeyCreated", "RegistryValueDeleted"],
    "DeviceImageLoadEvents": ["ImageLoaded"],
    "DeviceEvents": ["AntivirusDetection", "ScreenshotTaken", "PowerShellCommand", "UsbDriveMounted",
                     "DnsQueryResponse", "SmartScreenUrlWarning", "AsrOfficeChildProcessAudited",
                     "ProcessCreatedUsingWmiQuery"],
    "UrlClickEvents": ["ClickAllowed", "ClickAllowed", "ClickAllowed", "ClickBlocked", "UrlScanInProgress"],
    "IdentityLogonEvents": ["LogonSuccess", "LogonSuccess", "LogonFailed"],
    "CloudAppEvents": ["FileAccessed", "FileDownloaded", "MailItemsAccessed", "Add member to role.",
                       "New-InboxRule", "UserLoggedIn"],
    "EmailPostDeliveryEvents": ["Phish ZAP", "Malware ZAP", "Manual Remediation"],
}
LOGON_TYPES = ["Interactive", "Network", "RemoteInteractive", "Unlock", "CachedInteractive", "Service"]
PORTS = [443, 443, 443, 80, 53, 445, 3389, 135, 22, 8080]


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


@dataclass
class User:
    name: str
    upn: str
    display: str
    sid: str
    object_id: str
    department: str


@dataclass
class Device:
    device_id: str
    name: str
    ip: str
    os: str
    users: list[User] = field(default_factory=list)


@dataclass
class FileItem:
    name: str
    folder: str
    sha256: str
    sha1: str
    md5: str
    size: int

    @property
    def path(self) -> str:
        """Full Windows path: folder plus name."""
        return f"{self.folder}\\{self.name}"


@dataclass
class Email:
    network_message_id: str
    internet_message_id: str
    sender: str
    sender_display: str
    sender_ip: str
    recipient: User
    subject: str
    timestamp: _dt.datetime
    attachments: list[FileItem] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    delivery_action: str = "Delivered"
    threat_types: str = ""


class Universe:
    """The shared entities every generated table draws from."""

    def __init__(self, rng: random.Random, n_users: int = 24, n_devices: int = 18):
        self.rng = rng
        self.users = []
        seen = set()
        while len(self.users) < n_users:
            first, last = rng.choice(FIRST), rng.choice(LAST)
            name = f"{first[0]}{last}" if (first, last) not in seen else f"{first}.{last}{len(seen)}"
            seen.add((first, last))
            if any(u.name == name for u in self.users):
                continue
            self.users.append(User(name, f"{first}.{last}@{DOMAIN}", f"{first.title()} {last.title()}",
                                   f"S-1-5-21-{rng.randint(10**9, 4 * 10**9)}-{rng.randint(10**9, 4 * 10**9)}-{rng.randint(1000, 9999)}",
                                   str(uuid.UUID(int=rng.getrandbits(128))),
                                   rng.choice(["Finance", "Engineering", "Sales", "HR", "IT", "Legal"])))
        self.service = User("svc-backup", f"svc-backup@{DOMAIN}", "Backup Service",
                            "S-1-5-21-1000-2000-3000-5001", str(uuid.UUID(int=rng.getrandbits(128))), "IT")
        self.devices = []
        for i in range(n_devices):
            kind = "srv" if i % 6 == 0 else ("lt" if i % 2 else "ws")
            os_name = "WindowsServer2022" if kind == "srv" else "Windows11"
            dev = Device(_hex(rng, 40), f"{kind}-{1000 + i * 37}.{DOMAIN.split('.')[0]}.local",
                         f"10.{rng.randint(1, 3)}.{rng.randint(0, 40)}.{rng.randint(2, 250)}", os_name)
            dev.users = [self.users[i % n_users]] if kind != "srv" else rng.sample(self.users, 3)
            self.devices.append(dev)
        self.files = [self._file(n, f) for n, f in BENIGN_FILES]
        self.docs = [self._file(d, r"C:\Users\{user}\Documents") for d in DOCS]
        self.external_ips = [f"{rng.choice([20, 40, 52, 104, 13, 151, 172])}.{rng.randint(0, 255)}."
                             f"{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(30)]
        self.emails: list[Email] = []
        self._report = 1000

    def _file(self, name: str, folder: str) -> FileItem:
        seed = f"{name}|{folder}|{self.rng.random()}".encode()
        return FileItem(name, folder, hashlib.sha256(seed).hexdigest(), hashlib.sha1(seed).hexdigest(),
                        hashlib.md5(seed).hexdigest(), self.rng.randint(20_000, 90_000_000))  # noqa: S324

    def file_named(self, name: str) -> FileItem:
        """The FileItem with this name (case-insensitive)."""
        for f in self.files:
            if f.name.lower() == name.lower():
                return f
        f = self._file(name, r"C:\Windows\System32")
        self.files.append(f)
        return f

    def report_id(self) -> int:
        """The next ReportId (increasing, so rows are unique)."""
        self._report += 1
        return self._report


class FakeGenerator:
    """Fills a LabStore with believable rows for every table in its schema.

    Rows share one Universe of users, devices, files and emails, so joins across tables match.
    Usually reached through ``LabStore.fake(rows=..., seed=..., days=..., now=...)``.
    """

    ORDER = ["DeviceInfo", "DeviceNetworkInfo", "IdentityInfo", "EmailEvents", "EmailAttachmentInfo",
             "EmailUrlInfo", "UrlClickEvents", "EmailPostDeliveryEvents"]

    def __init__(self, store: Any, seed: int = 7, days: int = 7):
        self.store = store
        self.rng = random.Random(seed)
        self.days = days
        self.now = store.now or _dt.datetime.now(_dt.timezone.utc)
        self.u = Universe(self.rng)

    # -- driver --------------------------------------------------------------
    def fill(self, rows: int = 200, tables: Iterable[str] | None = None) -> None:
        """Generate rows for the given tables (or all), in an order where lookup tables come first."""
        names = list(tables) if tables else self.store.registry.names()
        ordered = [n for n in self.ORDER if n in names] + [n for n in names if n not in self.ORDER]
        for name in ordered:
            table = self.store.registry[name]
            count = rows
            if name in ("DeviceInfo", "DeviceNetworkInfo"):
                count = len(self.u.devices)
            elif name == "IdentityInfo":
                count = len(self.u.users)
            elif name in ("EmailAttachmentInfo", "EmailUrlInfo", "UrlClickEvents", "EmailPostDeliveryEvents"):
                count = -1  # derived from emails
            elif name in ("AlertInfo", "AlertEvidence", "AgentsInfo", "EntraIdSpnSignInEvents"):
                count = max(5, rows // 10)
            self.store.add_table(name, table.schema(), self.rows_for(name, table.schema(), count))

    def rows_for(self, name: str, schema: dict[str, KqlType | None], count: int) -> list[dict[str, Any]]:
        """Rows for one table (some tables have their own generator)."""
        special = getattr(self, f"_rows_{name}", None)
        if special is not None:
            return special(schema, count)
        return [self.row(name, schema, self.context(name, i)) for i in range(max(count, 0))]

    def ts(self) -> _dt.datetime:
        """A random timestamp within the last ``days``, weighted toward recent times."""
        offset = self.rng.random() ** 1.3 * self.days * 86400  # skewed toward recent
        t = self.now - _dt.timedelta(seconds=offset)
        return t.replace(microsecond=self.rng.randint(0, 999) * 1000)

    def context(self, table: str, i: int) -> dict[str, Any]:
        """The device, user and file one generated row is about."""
        dev = self.rng.choice(self.u.devices)
        user = self.rng.choice(dev.users) if dev.users else self.rng.choice(self.u.users)
        if dev.name.startswith("srv") and self.rng.random() < 0.3:
            user = self.u.service
        proc = self.rng.choice(self.u.files)
        parent = self.u.file_named(PARENTS.get(proc.name, "explorer.exe"))
        doc = self.rng.choice(self.u.docs)
        return {"table": table, "device": dev, "user": user, "proc": proc, "parent": parent, "doc": doc,
                "ts": self.ts(), "remote_ip": self.rng.choice(self.u.external_ips),
                "site": self.rng.choice(SITES), "i": i}

    # -- one row -------------------------------------------------------------
    def row(self, table: str, schema: dict[str, KqlType | None], ctx: dict[str, Any]) -> dict[str, Any]:
        """One row: a value for every column."""
        return {col: self.value(col, t, ctx) for col, t in schema.items()}

    def value(self, col: str, t: KqlType | None, ctx: dict[str, Any]) -> Any:  # noqa: C901 - one big lookup
        """A believable value for one column, given the row's context."""
        rng, u = self.rng, self.u
        dev: Device = ctx["device"]
        user: User = ctx["user"]
        table = ctx["table"]
        file_table = table in ("DeviceFileEvents", "DeviceImageLoadEvents")
        target: FileItem = ctx["doc"] if table == "DeviceFileEvents" else ctx["proc"]
        if table == "DeviceImageLoadEvents":
            target = u.file_named(rng.choice(["ntdll.dll", "kernel32.dll", "amsi.dll", "user32.dll", "wininet.dll"]))
        if col in ("Timestamp", "TimeGenerated"):
            return ctx["ts"]
        if col == "DeviceId":
            return dev.device_id
        if col == "DeviceName":
            return dev.name
        if col == "ReportId":
            return u.report_id() if t in (KqlType.long, KqlType.int) else str(u.report_id())
        if col == "ActionType":
            return rng.choice(ACTION_TYPES.get(table, ["Unknown"]))
        # -- the acting process ------------------------------------------------
        if col.startswith("InitiatingProcessParent"):
            parent_of_parent = u.file_named(PARENTS.get(ctx["parent"].name, "userinit.exe"))
            return {"InitiatingProcessParentFileName": parent_of_parent.name,
                    "InitiatingProcessParentId": rng.randint(400, 9000),
                    "InitiatingProcessParentCreationTime": ctx["ts"] - _dt.timedelta(hours=rng.randint(1, 48))}.get(col)
        if col.startswith("InitiatingProcess"):
            p: FileItem = ctx["parent"] if table == "DeviceProcessEvents" else ctx["proc"]
            acct = user
            sub = col[len("InitiatingProcess"):]
            return self._process_field(sub, p, acct, ctx, t)
        if col.startswith("Process") or col == "ProcessId":
            sub = col[len("Process"):]
            return self._process_field(sub or "Id", ctx["proc"], user, ctx, t)
        # -- files ---------------------------------------------------------------
        if col == "FileName":
            return target.name
        if col == "FolderPath":
            return target.folder.replace("{user}", user.name) + ("\\" + target.name if file_table else "")
        if col in ("SHA256", "SHA1", "MD5"):
            return getattr(target, col.lower())
        if col == "FileSize":
            return target.size
        if col == "FileOriginUrl":
            return f"https://{ctx['site']}/download/{target.name}" if rng.random() < 0.3 else ""
        if col == "FileOriginReferrerUrl":
            return f"https://{ctx['site']}/" if rng.random() < 0.3 else ""
        if col == "FileOriginIP":
            return ctx["remote_ip"] if rng.random() < 0.3 else ""
        # -- accounts ------------------------------------------------------------
        if col in ("AccountName", "RequestAccountName"):
            return user.name
        if col in ("AccountDomain", "RequestAccountDomain"):
            return AD_DOMAIN.lower() if table.startswith("Device") else DOMAIN
        if col in ("AccountSid", "RequestAccountSid", "OnPremSid"):
            return user.sid
        if col in ("AccountUpn", "AlternateSignInName", "EmailAddress"):
            return user.upn
        if col in ("AccountObjectId", "RecipientObjectId"):
            return user.object_id
        if col == "AccountDisplayName":
            return user.display
        if col == "IsLocalAdmin":
            return rng.random() < 0.15
        if col == "LogonType":
            return rng.choice(LOGON_TYPES)
        if col == "LogonId":
            return rng.randint(100_000, 9_999_999)
        if col == "FailureReason":
            return rng.choice(["", "", "InvalidUserNameOrPassword", "AccountLocked"])
        # -- network -------------------------------------------------------------
        if col in ("RemoteIP", "DestinationIPAddress"):
            return ctx["remote_ip"]
        if col in ("LocalIP", "RequestSourceIP"):
            return dev.ip
        if col in ("IPAddress", "PublicIP", "SenderIPv4"):
            return ctx["remote_ip"]
        if col in ("RemotePort", "Port", "DestinationPort"):
            return rng.choice(PORTS)
        if col in ("LocalPort", "RequestSourcePort"):
            return rng.randint(49152, 65535)
        if col in ("RemoteUrl", "Url"):
            return f"https://{ctx['site']}/" if col == "Url" else ctx["site"]
        if col == "UrlDomain":
            return ctx["site"]
        if col == "Protocol":
            return rng.choice(["Tcp", "Tcp", "Udp"]) if table.startswith("Device") else rng.choice(["Kerberos", "Ntlm"])
        if col in ("RemoteIPType", "LocalIPType"):
            return "Public" if col == "RemoteIPType" else "Private"
        if col in ("RemoteDeviceName", "DestinationDeviceName", "TargetDeviceName"):
            return rng.choice(u.devices).name
        # -- geo / identity --------------------------------------------------------
        if col in ("Country", "CountryCode"):
            return rng.choice(COUNTRIES)[0]
        if col == "State":
            return rng.choice(COUNTRIES)[1]
        if col == "City":
            return rng.choice(COUNTRIES)[2]
        if col == "Application":
            return rng.choice(APPS)
        if col == "ApplicationId":
            return rng.randint(10000, 99999) if t in (KqlType.int, KqlType.long) else str(uuid.UUID(int=rng.getrandbits(128)))
        if col == "ErrorCode":
            return rng.choice([0] * 12 + [50126, 50074, 53003, 50053])
        if col in ("OSPlatform", "OsPlatform"):
            return dev.os
        if col == "OSVersion":
            return "10.0"
        if col == "UserAgent":
            return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
        if col == "ConditionalAccessPolicies":
            return '[{"displayName":"Require MFA","result":"success"}]'
        if col in ("Department",):
            return user.department
        if col in ("GivenName", "Surname"):
            parts = user.display.split()
            return parts[0] if col == "GivenName" else parts[-1]
        if col == "IsAccountEnabled":
            return True
        if col in ("Severity",):
            return rng.choice(["Low", "Medium", "High", "Informational"])
        if col in ("Title",):
            return rng.choice(["Suspicious PowerShell command line", "Malicious URL click",
                               "Anomalous token", "Possible credential dumping"])
        if col in ("Category", "Categories"):
            return rng.choice(["Execution", "InitialAccess", "CredentialAccess", "Persistence"])
        if col == "AlertId":
            return f"da{_hex(rng, 18)}"
        if col in ("ServiceSource",):
            return rng.choice(["Microsoft Defender for Endpoint", "Microsoft Defender for Office 365"])
        if col == "MachineGroup":
            return "Workstations" if not dev.name.startswith("srv") else "Servers"
        if col == "OnboardingStatus":
            return "Onboarded"
        if col == "SensorHealthState":
            return "Active"
        if col == "DeviceType":
            return "Server" if dev.name.startswith("srv") else "Workstation"
        if col == "LoggedOnUsers":
            return [{"UserName": x.name, "DomainName": AD_DOMAIN} for x in dev.users]
        if col == "IPAddresses":
            return [{"IPAddress": dev.ip, "SubnetPrefix": 24, "AddressType": "Private"}]
        if col == "MacAddress":
            return ":".join(_hex(rng, 2) for _ in range(6)).upper()
        if col == "RegistryKey":
            return rng.choice([r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                               r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\bam\State",
                               r"HKEY_CURRENT_USER\Software\Microsoft\Office\16.0\Common"])
        if col == "RegistryValueName":
            return rng.choice(["OneDrive", "Teams", "LastVersion", "Path"])
        if col == "RegistryValueData":
            return ctx["proc"].path
        # -- generic fallback by type ---------------------------------------------
        return self._by_type(t, col)

    def _process_field(self, sub: str, p: FileItem, acct: User, ctx: dict[str, Any], t: KqlType | None) -> Any:
        rng = self.rng
        if sub == "FileName":
            return p.name
        if sub == "FolderPath":
            return p.path
        if sub in ("SHA256", "SHA1", "MD5"):
            return getattr(p, sub.lower())
        if sub == "FileSize":
            return p.size
        if sub == "Id":
            return rng.randint(400, 30000)
        if sub == "CommandLine":
            return _command_line(p, ctx, rng)
        if sub == "CreationTime":
            return ctx["ts"] - _dt.timedelta(seconds=rng.randint(0, 3600))
        if sub == "AccountName":
            return acct.name
        if sub == "AccountDomain":
            return AD_DOMAIN.lower()
        if sub == "AccountSid":
            return acct.sid
        if sub == "AccountUpn":
            return acct.upn
        if sub == "AccountObjectId":
            return acct.object_id
        if sub == "IntegrityLevel":
            return rng.choice(["Medium", "Medium", "High", "System"])
        if sub == "TokenElevation":
            return rng.choice(["TokenElevationTypeDefault", "TokenElevationTypeLimited", "TokenElevationTypeFull"])
        if sub.startswith("VersionInfoCompanyName"):
            return "Microsoft Corporation" if p.name not in ("chrome.exe",) else "Google LLC"
        if sub.startswith("VersionInfo"):
            return p.name.rsplit(".", 1)[0]
        if sub in ("SignerType",):
            return "OsVendor"
        if sub in ("SignatureStatus",):
            return "Valid"
        if sub in ("LogonId", "SessionId"):
            return rng.randint(1, 9_999_999)
        if sub in ("UniqueId",):
            return rng.getrandbits(48)
        return self._by_type(t, sub)

    def _by_type(self, t: KqlType | None, col: str) -> Any:
        rng = self.rng
        if t is KqlType.bool:
            return rng.random() < 0.1
        if t in (KqlType.int, KqlType.long):
            return rng.randint(0, 5)
        if t is KqlType.real:
            return round(rng.random() * 100, 2)
        if t is KqlType.datetime:
            return self.ts()
        if t is KqlType.timespan:
            return _dt.timedelta(seconds=rng.randint(1, 3600))
        if t is KqlType.guid:
            return str(uuid.UUID(int=rng.getrandbits(128)))
        if t is KqlType.dynamic:
            return {}
        if col.endswith("Id"):
            return str(uuid.UUID(int=rng.getrandbits(128)))
        return ""

    # -- tables with structure ----------------------------------------------
    def _rows_DeviceInfo(self, schema, count):
        rows = []
        for dev in self.u.devices:
            ctx = self.context("DeviceInfo", 0)
            ctx["device"] = dev
            ctx["user"] = dev.users[0]
            row = self.row("DeviceInfo", schema, ctx)
            row.update({k: v for k, v in {"PublicIP": "52.170.12.8", "OSPlatform": dev.os,
                                          "OSBuild": 26100 if dev.os == "Windows11" else 20348,
                                          "IsAzureADJoined": True, "ExposureLevel": self.rng.choice(["Low", "Medium"]),
                                          "AssetValue": "High" if dev.name.startswith("srv") else "Normal",
                                          "IsInternetFacing": False}.items() if k in schema})
            rows.append(row)
        return rows

    def _rows_DeviceNetworkInfo(self, schema, count):
        rows = []
        for dev in self.u.devices:
            ctx = self.context("DeviceNetworkInfo", 0)
            ctx["device"] = dev
            rows.append(self.row("DeviceNetworkInfo", schema, ctx))
        return rows

    def _rows_IdentityInfo(self, schema, count):
        rows = []
        for user in self.u.users + [self.u.service]:
            ctx = self.context("IdentityInfo", 0)
            ctx["user"] = user
            row = self.row("IdentityInfo", schema, ctx)
            row.update({k: v for k, v in {"AccountName": user.name, "AccountDomain": DOMAIN,
                                          "AccountDisplayName": user.display, "Type": "User",
                                          "JobTitle": "Analyst"}.items() if k in schema})
            rows.append(row)
        return rows

    def _rows_EmailEvents(self, schema, count):
        rows = []
        for i in range(count):
            user = self.rng.choice(self.u.users)
            sender_domain = self.rng.choice(SENDER_DOMAINS)
            first = self.rng.choice(FIRST)
            email = Email(
                network_message_id=str(uuid.UUID(int=self.rng.getrandbits(128))),
                internet_message_id=f"<{_hex(self.rng, 24)}@{sender_domain}>",
                sender=f"{first}@{sender_domain}", sender_display=first.title(),
                sender_ip=self.rng.choice(self.u.external_ips), recipient=user,
                subject=self.rng.choice(SUBJECTS), timestamp=self.ts(),
            )
            if self.rng.random() < 0.25:
                email.attachments.append(self.rng.choice(self.u.docs))
            if self.rng.random() < 0.4:
                email.urls.append(f"https://{self.rng.choice(SITES)}/{_hex(self.rng, 8)}")
            if self.rng.random() < 0.05:
                email.delivery_action, email.threat_types = "Blocked", "Spam"
            self.u.emails.append(email)
            rows.append(self.email_row(schema, email))
        if "IsFirstContact" in schema:  # 1 on the earliest email from a sender to a recipient, 0 after that
            seen = set()
            for row, e in sorted(zip(rows, self.u.emails[-count:]), key=lambda item: item[1].timestamp):
                pair = (e.sender, e.recipient.upn)
                row["IsFirstContact"] = int(pair not in seen)
                seen.add(pair)
        return rows

    def email_row(self, schema: dict[str, Any], e: Email) -> dict[str, Any]:
        """An EmailEvents-style row for one Email."""
        values = {
            "Timestamp": e.timestamp, "NetworkMessageId": e.network_message_id,
            "InternetMessageId": e.internet_message_id, "SenderMailFromAddress": e.sender,
            "SenderFromAddress": e.sender, "SenderDisplayName": e.sender_display,
            "SenderMailFromDomain": e.sender.split("@")[1], "SenderFromDomain": e.sender.split("@")[1],
            "SenderIPv4": e.sender_ip, "RecipientEmailAddress": e.recipient.upn,
            "RecipientObjectId": e.recipient.object_id, "Subject": e.subject, "EmailDirection": "Inbound",
            "DeliveryAction": e.delivery_action,
            "DeliveryLocation": "Inbox/folder" if e.delivery_action == "Delivered" else "Quarantine",
            "ThreatTypes": e.threat_types, "AttachmentCount": len(e.attachments), "UrlCount": len(e.urls),
            "EmailLanguage": "en", "ReportId": str(self.u.report_id()), "EmailSize": self.rng.randint(4_000, 900_000),
            "AuthenticationDetails": '{"SPF":"pass","DKIM":"pass","DMARC":"pass"}',
            "LatestDeliveryLocation": "Inbox/folder" if e.delivery_action == "Delivered" else "Quarantine",
            "LatestDeliveryAction": e.delivery_action, "EmailClusterId": self.rng.getrandbits(40),
            "BulkComplaintLevel": self.rng.randint(0, 5),
        }
        # Filled without the random stream, so a seed keeps giving the same data in every other column.
        fixed = {"OriginalThreatTypes": e.threat_types, "To": e.recipient.upn,
                 "RecipientDomain": e.recipient.upn.split("@")[1], "IsFirstContact": 1}
        return {c: fixed[c] if c in fixed else
                values.get(c, self._by_type(t, c) if c not in ("SenderObjectId", "ThreatNames",
                                                               "DetectionMethods") else "")
                for c, t in schema.items()}

    def _rows_EmailAttachmentInfo(self, schema, count):
        rows = []
        for e in self.u.emails:
            for f in e.attachments:
                rows.append({c: v for c, v in {
                    "Timestamp": e.timestamp, "NetworkMessageId": e.network_message_id,
                    "SenderFromAddress": e.sender, "SenderDisplayName": e.sender_display,
                    "RecipientEmailAddress": e.recipient.upn, "RecipientObjectId": e.recipient.object_id,
                    "FileName": f.name, "FileType": f.name.rsplit(".", 1)[-1], "FileExtension": f.name.rsplit(".", 1)[-1],
                    "SHA256": f.sha256, "FileSize": f.size, "ThreatTypes": e.threat_types,
                    "ReportId": str(self.u.report_id()),
                }.items() if c in schema})
        return rows

    def _rows_EmailUrlInfo(self, schema, count):
        rows = []
        for e in self.u.emails:
            for url in e.urls:
                rows.append({c: v for c, v in {
                    "Timestamp": e.timestamp, "NetworkMessageId": e.network_message_id, "Url": url,
                    "UrlDomain": url.split("/")[2], "UrlLocation": "Body", "ReportId": str(self.u.report_id()),
                    "UrlChainId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{e.network_message_id} {url}")),
                    "UrlChainPosition": 0,
                }.items() if c in schema})
        return rows

    def _rows_UrlClickEvents(self, schema, count):
        rows = []
        for e in self.u.emails:
            for url in e.urls:
                if self.rng.random() < 0.5:
                    rows.append({c: v for c, v in {
                        "Timestamp": e.timestamp + _dt.timedelta(minutes=self.rng.randint(1, 240)),
                        "Url": url, "ActionType": "ClickAllowed", "AccountUpn": e.recipient.upn,
                        "Workload": "Email", "NetworkMessageId": e.network_message_id,
                        "IPAddress": self.rng.choice(self.u.devices).ip, "IsClickedThrough": False,
                        "UrlChain": f'["{url}"]', "ReportId": str(self.u.report_id()), "ThreatTypes": "",
                        "AppName": "Outlook", "AppVersion": "16.0.18227.20162",
                    }.items() if c in schema})
        return rows

    def _rows_EmailPostDeliveryEvents(self, schema, count):
        return []

    def _rows_CloudAppEvents(self, schema, count):
        """Ordinary rows, plus the raw audit record (its own random stream, so other tables don't change)."""
        rng = random.Random(f"cloud-app-{count}-{self.days}")
        rows = []
        for i in range(count):
            ctx = self.context("CloudAppEvents", i)
            row = self.row("CloudAppEvents", schema, ctx)
            action = row.get("ActionType")
            raw = {"Operation": action, "UserId": ctx["user"].upn}
            if action == "New-InboxRule":
                raw["Parameters"] = [{"Name": "Name", "Value": rng.choice(RULE_NAMES)},
                                     {"Name": "MoveToFolder", "Value": rng.choice(["Archive", "Newsletters", "Projects"])}]
            if "RawEventData" in schema:
                row["RawEventData"] = raw
            rows.append(row)
        return rows


def _command_line(p: FileItem, ctx: dict[str, Any], rng: random.Random) -> str:
    name = p.name.lower()
    user = ctx["user"].name
    if name == "powershell.exe":
        return rng.choice(['powershell.exe -NoProfile -Command "Get-Process | Sort CPU"',
                           r'powershell.exe -File C:\Scripts\inventory.ps1',
                           'powershell.exe -ExecutionPolicy Bypass -Command "Update-Help"'])
    if name == "cmd.exe":
        return rng.choice(['cmd.exe /c "ipconfig /all"', "cmd.exe /c dir", 'cmd.exe /c "whoami"'])
    if name in ("winword.exe", "excel.exe"):
        doc = ctx["doc"]
        return f'"{p.name}" /n "C:\\Users\\{user}\\Documents\\{doc.name}"'
    if name in ("chrome.exe", "msedge.exe"):
        return f'"{p.name}" --type=renderer --lang=en-US'
    if name == "svchost.exe":
        return "svchost.exe -k netsvcs -p"
    return p.name


def random_string(rng: random.Random, n: int = 8) -> str:
    """n random lowercase letters (for IDs)."""
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(n))
