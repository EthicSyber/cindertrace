"""Hunts over Linux and macOS logs and processes collected with `cindertrace collect linux|macos`.

    cindertrace collect linux --since 1d
    cindertrace lab examples/unix_hunts.py:ssh_failed_logons --sqlite collected.db
    cindertrace lab examples/unix_hunts.py:running_from_temp --sqlite collected.db

Log entries are in Syslog, in the shape of the table in a Sentinel workspace, so those hunts run there too
(`cindertrace run ... --engine sentinel`). Running processes are in DeviceProcessEvents, one row per process
running at collection time: Timestamp is when it was collected, ProcessCreationTime when it started.
"""
from cindertrace import F, col, extend, project, sort, summarize, where
from cindertrace.schema.defender import DeviceProcessEvents as P
from cindertrace.schema.syslog import Syslog as S

TEMP_FOLDERS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/")
WEB_SERVERS = ("nginx", "apache2", "httpd", "php-fpm", "lighttpd", "caddy", "node", "java")
SHELLS = ("sh", "bash", "dash", "zsh", "ksh", "busybox")


def ssh_failed_logons(lookback: str = "1d", threshold: int = 5):
    """Failed SSH passwords per account and source address."""
    return (S
            | where(S.TimeGenerated > F.ago(lookback), S.ProcessName == "sshd",
                    S.SyslogMessage.has_any("Failed password", "Invalid user"))
            | extend(user=F.extract(r"(?:for invalid user|for) (\S+) from", 1, S.SyslogMessage),
                     source=F.extract(r"from (\S+) port", 1, S.SyslogMessage))
            | summarize(failures=F.count(), first_seen=F.min(S.TimeGenerated), last_seen=F.max(S.TimeGenerated),
                        by=[S.Computer, col("User"), col("Source")])
            | where(col("Failures") >= threshold)
            | sort(col("Failures")))


def sudo_use(lookback: str = "1d"):
    """Commands run through sudo, with who ran them."""
    return (S
            | where(S.TimeGenerated > F.ago(lookback), S.ProcessName == "sudo", S.SyslogMessage.contains("COMMAND="))
            | extend(user=F.extract(r"^\s*(\S+) :", 1, S.SyslogMessage),
                     command=F.extract(r"COMMAND=(.*)$", 1, S.SyslogMessage))
            | project(S.TimeGenerated, S.Computer, col("User"), col("Command"))
            | sort(S.TimeGenerated))


def running_from_temp():
    """Processes running from a temporary folder, or from a file that has since been deleted."""
    deleted = F.tostring(P.AdditionalFields["ImageDeleted"]) == "true"
    return (P
            | where(P.FolderPath.startswith(TEMP_FOLDERS[0]) | P.FolderPath.startswith(TEMP_FOLDERS[1])
                    | P.FolderPath.startswith(TEMP_FOLDERS[2]) | P.FolderPath.startswith(TEMP_FOLDERS[3])
                    | P.FolderPath.startswith(TEMP_FOLDERS[4]) | deleted)
            | project(P.DeviceName, P.ProcessId, P.FolderPath, P.ProcessCommandLine, P.AccountName,
                      P.ProcessCreationTime, P.InitiatingProcessFileName))


def shell_under_web_server():
    """A shell whose parent is a web server or application runtime: a common sign of a web shell."""
    return (P
            | where(P.FileName.in_(*SHELLS), P.InitiatingProcessFileName.in_(*WEB_SERVERS))
            | project(P.DeviceName, P.ProcessId, P.ProcessCommandLine, P.AccountName, P.InitiatingProcessFileName,
                      P.InitiatingProcessCommandLine, P.ProcessCreationTime))
