"""Endpoint hunts (Defender for Endpoint tables)."""
from __future__ import annotations

from .. import F, col, project, sort, summarize, where
from ..query import Query
from ..schema.defender import DeviceFileEvents, DeviceProcessEvents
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
