"""Hunts over Windows events collected with `cindertrace collect windows`.

    cindertrace collect windows --channel Security --channel System --since 1d
    cindertrace lab examples/windows_hunts.py:failed_logons --sqlite collected.db
    cindertrace lab examples/windows_hunts.py:new_services --sqlite collected.db -p lookback='"7d"'

The table has the shape of WindowsEvent in a Sentinel workspace, so the same query runs there with
`cindertrace run ... --engine sentinel`. Event fields are in EventData, as text: compare with strings or
convert (F.toint) first.
"""
from cindertrace import F, col, extend, project, sort, summarize, where
from cindertrace.schema.windows import WindowsEvent as W


def failed_logons(lookback: str = "1d", threshold: int = 5):
    """Accounts with many failed logons (4625), with how many source addresses they came from."""
    return (W
            | where(W.TimeGenerated > F.ago(lookback), W.Channel == "Security", W.EventID == 4625)
            | extend(user=F.tostring(W.EventData["TargetUserName"]), source=F.tostring(W.EventData["IpAddress"]))
            | summarize(failures=F.count(), sources=F.dcount(col("Source")), first_seen=F.min(W.TimeGenerated),
                        last_seen=F.max(W.TimeGenerated), by=[W.Computer, col("User")])
            | where(col("Failures") >= threshold)
            | sort(col("Failures")))


def new_services(lookback: str = "1d"):
    """Services installed (7045), with the program each one runs."""
    return (W
            | where(W.TimeGenerated > F.ago(lookback), W.Channel == "System", W.EventID == 7045)
            | extend(service_name=F.tostring(W.EventData["ServiceName"]),
                     image_path=F.tostring(W.EventData["ImagePath"]),
                     account=F.tostring(W.EventData["AccountName"]))
            | project(W.TimeGenerated, W.Computer, col("ServiceName"), col("ImagePath"), col("Account"))
            | sort(W.TimeGenerated))


def log_cleared(lookback: str = "7d"):
    """The Security log was cleared (1102), and by whom."""
    return (W
            | where(W.TimeGenerated > F.ago(lookback), W.EventID == 1102)
            | project(W.TimeGenerated, W.Computer, cleared_by=F.tostring(W.EventData["SubjectUserName"])))
