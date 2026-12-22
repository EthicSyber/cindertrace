"""Endpoint hunts (Defender for Endpoint tables)."""
from __future__ import annotations

from typing import Any, Iterable

from .. import F, col, extend, project, sort, summarize, take, union, where
from ..query import Query
from ..schema.defender import (
    DeviceFileEvents, DeviceLogonEvents, DeviceNetworkEvents, DeviceProcessEvents,
)
from ._match import any_of, filled_set, first_filled, split_hashes, texts
from ._registry import hunt

OFFICE = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe", "visio.exe"]
SHELLS = ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"]


@hunt(tables=["DeviceFileEvents"], mitre=["T1105"], tags=["endpoint", "file"],
      takes=("file_name", "file_name"))
def file_on_disk(file_name: str, lookback: str = "1d") -> Query:
    """Did the file land on a machine, get renamed or deleted? The evidence on disk."""
    FE = DeviceFileEvents
    return (FE | where(FE.Timestamp > F.ago(lookback), FE.FileName.ieq(file_name))
               | project(FE.Timestamp, FE.DeviceName, FE.ActionType, FE.FolderPath, FE.SHA256,
                         FE.InitiatingProcessAccountName, FE.InitiatingProcessFileName)
               | sort(FE.Timestamp))


@hunt(tables=["DeviceFileEvents"], mitre=["T1105"], tags=["endpoint", "file"],
      takes=("file_name", "file_name"))
def file_origin(file_name: str, lookback: str = "7d") -> Query:
    """Where a file was downloaded from and which app wrote it."""
    FE = DeviceFileEvents
    return (FE | where(FE.Timestamp > F.ago(lookback), FE.FileName.ieq(file_name))
               | project(FE.Timestamp, FE.DeviceName, FE.InitiatingProcessAccountName, FE.FolderPath,
                         FE.FileOriginUrl, FE.FileOriginReferrerUrl, FE.InitiatingProcessFileName, FE.SHA256))


@hunt(tables=["DeviceFileEvents", "DeviceProcessEvents"], mitre=["T1204.002"], tags=["endpoint", "file"],
      takes=("file_name", "file_name"))
def file_execution(file_name: str, lookback: str = "7d") -> Query:
    """Was the file opened or run? Matches by hash (executables) or command line (documents).

    Pivots from DeviceFileEvents (evidence) to DeviceProcessEvents (activity) in one query,
    instead of copying the SHA256 by hand.
    """
    FE, PE = DeviceFileEvents, DeviceProcessEvents
    hashes = (FE | where(FE.Timestamp > F.ago(lookback), FE.FileName.ieq(file_name))
                 | project(FE.SHA256))
    return (PE | where(PE.Timestamp > F.ago(lookback),
                       PE.SHA256.in_(hashes) | PE.ProcessCommandLine.has(file_name))
               | project(PE.Timestamp, PE.DeviceName, PE.AccountName, PE.FileName, PE.ProcessCommandLine,
                         PE.InitiatingProcessFileName, PE.SHA256)
               | sort(PE.Timestamp))


@hunt(tables=["DeviceProcessEvents"], mitre=["T1204.002", "T1059"], tags=["endpoint", "process"])
def office_spawning_shell(lookback: str = "7d") -> Query:
    """Office apps launching shells or LOLBins: the classic macro-document follow-through."""
    PE = DeviceProcessEvents
    return (PE | where(PE.Timestamp > F.ago(lookback),
                       PE.InitiatingProcessFileName.in_ci(OFFICE), PE.FileName.in_ci(SHELLS))
               | project(PE.Timestamp, PE.DeviceName, PE.AccountName, PE.InitiatingProcessFileName.alias("Parent"),
                         PE.FileName.alias("Child"), PE.ProcessCommandLine, PE.InitiatingProcessCommandLine)
               | sort(PE.Timestamp))


@hunt(tables=["DeviceProcessEvents"], mitre=["T1059.001", "T1027"], tags=["endpoint", "process"])
def encoded_powershell(lookback: str = "7d") -> Query:
    """PowerShell started with an encoded command (-enc / -EncodedCommand), with the payload pulled out."""
    PE = DeviceProcessEvents
    return (PE | where(PE.Timestamp > F.ago(lookback), PE.FileName.in_ci("powershell.exe", "pwsh.exe"),
                       PE.ProcessCommandLine.matches_regex(r"(?i)\s-(e|en|enc|enco|encodedcommand)\s"))
               | project(PE.Timestamp, PE.DeviceName, PE.AccountName, PE.InitiatingProcessFileName, PE.ProcessCommandLine,
                         payload=PE.ProcessCommandLine.extract(r"(?i)\s-e\w*\s+([A-Za-z0-9+/=]{16,})", 1))
               | summarize(executions=F.count(), first_seen=F.min(PE.Timestamp),
                           devices=F.make_set(PE.DeviceName),
                           by=[col("Payload"), PE.InitiatingProcessFileName])
               | sort(col("Executions")))


@hunt(tables=["DeviceProcessEvents"], mitre=["T1204.002"], tags=["endpoint", "process", "ioc"],
      takes=("program", "sha256"))
def who_ran(program: Iterable[str] | str, command: str = "", lookback: str = "30d") -> Query:
    """Everyone who ran a program, one row per person and device.

    ``program`` is a file name or a SHA256 (or a list). A renamed copy is found too when its version
    details still hold the original name. ``command`` keeps only runs whose command line contains that text.
    """
    hashes, names = split_hashes(texts(program, "a program's file name or a SHA256"))
    PE = DeviceProcessEvents
    tests = [PE.SHA256.in_ci(hashes)] if hashes else []
    if names:
        tests += [PE.FileName.in_ci(names), PE.ProcessVersionInfoOriginalFileName.in_ci(names)]
    conditions = [any_of(tests)] + ([PE.ProcessCommandLine.contains(command)] if command else [])
    return (PE | where(PE.Timestamp > F.ago(lookback), *conditions)
               | summarize(runs=F.count(), first_seen=F.min(PE.Timestamp), last_seen=F.max(PE.Timestamp),
                           file_names=filled_set(PE.FileName), commands=filled_set(PE.ProcessCommandLine, 10),
                           parents=filled_set(PE.InitiatingProcessFileName), hashes=filled_set(PE.SHA256),
                           by=[F.tolower(first_filled(PE.AccountUpn, PE.AccountName)).alias("Person"), PE.DeviceName])
               | sort(col("FirstSeen").asc()))


@hunt(tables=["DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceLogonEvents"],
      tags=["endpoint", "lookup"], takes=("devices", "device"))
def device_timeline(devices: Iterable[str] | str, around: str = "", window: str = "1h", lookback: str = "1d",
                    limit: int = 1000) -> Query:
    """What happened on a device: programs, files, connections and logons in one list, newest first.

    ``devices`` is a full device name or just its first part (``ws-1296``). ``around`` is a UTC time, such as
    ``2026-05-31T09:14Z``, to see only ``window`` either side of it; without it, the last ``lookback``.
    Only the newest ``limit`` events are returned.
    """
    wanted = texts(devices, "a device name")
    PE, FE, N, L = DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceLogonEvents

    def chosen(table: Any) -> list[Any]:
        if around:
            middle = F.datetime(around)
            when = table.Timestamp.between(middle - F.timespan(window), middle + F.timespan(window))
        else:
            when = table.Timestamp > F.ago(lookback)
        return [when, any_of([table.DeviceName.in_ci(wanted)]
                             + [table.DeviceName.startswith(w + ".") for w in wanted if "." not in w])]

    def leg(table: Any, kind: str, account: Any, what: Any, detail: Any) -> Query:
        return (table | where(*chosen(table))
                      | project(table.Timestamp, table.DeviceName, table.ActionType, account.alias("AccountName"),
                                what.alias("What"), detail.alias("Detail"))
                      | extend(kind=kind))

    return (union(leg(PE, "process", PE.AccountName, PE.FileName, PE.ProcessCommandLine),
                  leg(FE, "file", FE.InitiatingProcessAccountName, FE.FileName, FE.FolderPath),
                  leg(N, "network", N.InitiatingProcessAccountName, first_filled(N.RemoteUrl, N.RemoteIP),
                      F.strcat(N.RemoteIP, ":", F.tostring(N.RemotePort), " by ", N.InitiatingProcessFileName)),
                  leg(L, "logon", L.AccountName, L.LogonType, first_filled(L.RemoteIP, L.RemoteDeviceName)))
            | project(col("Timestamp"), col("DeviceName"), col("Kind"), col("ActionType"), col("AccountName"),
                      col("What"), col("Detail"))
            | sort(col("Timestamp")) | take(int(limit)))
