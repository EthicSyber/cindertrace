"""Fake Windows events for the collector tests, in the XML shape Get-WinEvent's ToXml() gives.

Names, hosts and addresses are made up (contoso, documentation IP ranges)."""
from __future__ import annotations

NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(*, provider: str, guid: str = "", event_id: int, channel: str, record: int, time: str,
              level: int = 0, task: int = 0, opcode: int = 0, keywords: str = "0x8020000000000000",
              computer: str = "ws-1037.contoso.local", pid: int = 812, tid: int = 4410, user_sid: str = "",
              activity: str = "", body: str = "") -> str:
    guid_attr = f" Guid='{guid}'" if guid else ""
    security = f"<Security UserID='{user_sid}'/>" if user_sid else "<Security/>"
    correlation = f"<Correlation ActivityID='{activity}'/>" if activity else "<Correlation/>"
    return (f"<Event xmlns='{NS}'><System><Provider Name='{provider}'{guid_attr}/>"
            f"<EventID>{event_id}</EventID><Version>0</Version><Level>{level}</Level><Task>{task}</Task>"
            f"<Opcode>{opcode}</Opcode><Keywords>{keywords}</Keywords><TimeCreated SystemTime='{time}'/>"
            f"<EventRecordID>{record}</EventRecordID>{correlation}"
            f"<Execution ProcessID='{pid}' ThreadID='{tid}'/><Channel>{channel}</Channel>"
            f"<Computer>{computer}</Computer>{security}</System>{body}</Event>")


def data(**fields: str) -> str:
    return "<EventData>" + "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in fields.items()) + "</EventData>"


SECURITY_AUDIT = "Microsoft-Windows-Security-Auditing"
AUDIT_GUID = "{54849625-5478-4994-a5ba-3e3b0328c30d}"


def failed_logon(record: int, time: str, user: str = "j.doe", ip: str = "203.0.113.50") -> dict:
    xml = event_xml(provider=SECURITY_AUDIT, guid=AUDIT_GUID, event_id=4625, channel="Security", record=record,
                    time=time, task=12544, keywords="0x8010000000000000", activity="{0d1e7c2a-1111-4c3b-9e1f-000000000001}",
                    body=data(SubjectUserSid="S-1-0-0", TargetUserName=user, TargetDomainName="CONTOSO",
                              Status="0xc000006d", SubStatus="0xc000006a", LogonType="3", IpAddress=ip,
                              IpPort="0", WorkstationName="-"))
    return {"id": 4625, "time": time, "level": "Information", "xml": xml}


def logon(record: int, time: str, user: str = "j.doe", ip: str = "10.1.4.20") -> dict:
    xml = event_xml(provider=SECURITY_AUDIT, guid=AUDIT_GUID, event_id=4624, channel="Security", record=record,
                    time=time, task=12544, body=data(TargetUserName=user, TargetDomainName="CONTOSO",
                                                     LogonType="10", IpAddress=ip, ElevatedToken="%%1842"))
    return {"id": 4624, "time": time, "level": "Information", "xml": xml}


def log_cleared(record: int, time: str) -> dict:
    body = ("<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
            "<SubjectUserSid>S-1-5-21-1000-2000-3000-1105</SubjectUserSid><SubjectUserName>j.doe</SubjectUserName>"
            "<SubjectDomainName>CONTOSO</SubjectDomainName><SubjectLogonId>0x3e7a1</SubjectLogonId>"
            "</LogFileCleared></UserData>")
    xml = event_xml(provider="Microsoft-Windows-Eventlog", event_id=1102, channel="Security", record=record,
                    time=time, level=4, task=104, keywords="0x4020000000000000", body=body)
    return {"id": 1102, "time": time, "level": "Information", "xml": xml}


def service_installed(record: int, time: str, name: str = "updsvc", path: str = r"C:\Users\Public\upd.exe") -> dict:
    xml = event_xml(provider="Service Control Manager", guid="{555908d1-a6d7-4695-8e1e-26931d2012f4}",
                    event_id=7045, channel="System", record=record, time=time, level=4,
                    keywords="0x8080000000000000", user_sid="S-1-5-21-1000-2000-3000-1105",
                    body=data(ServiceName=name, ImagePath=path, ServiceType="user mode service",
                              StartType="auto start", AccountName="LocalSystem"))
    return {"id": 7045, "time": time, "level": "Information", "xml": xml}


def app_error(record: int, time: str, text: str = "Faulting application upd.exe") -> dict:
    xml = event_xml(provider="Application Error", event_id=1000, channel="Application", record=record, time=time,
                    level=2, task=100, keywords="0x80000000000000",
                    body=f"<EventData><Data>{text}</Data><Data>1.0.0.0</Data><Binary>00AF</Binary></EventData>")
    return {"id": 1000, "time": time, "level": "!throw", "xml": xml}


def channels(**spec: dict) -> dict:
    return {"channels": spec}
