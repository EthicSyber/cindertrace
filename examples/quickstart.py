"""The old main.py samples, rebuilt, plus a run in the lab. Run: python examples/quickstart.py"""
from cindertrace import (
    F, col, datatable, join, let, project, sort, summarize, take, where,
)
from cindertrace.console import Terminal
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_phishing_attachment
from cindertrace.schema.defender import DeviceEvents, DeviceProcessEvents as P

D = DeviceEvents

# sample_extend_query
extend_query = (
    D
    | where(D.Timestamp > F.ago("1d"), D.ActionType == "AntivirusDetection")
    | project(D.Timestamp, D.ActionType, D.ProcessId, D.DeviceName)
    | summarize(start_time=F.min(D.Timestamp), count_types=F.count(), by=D.DeviceName)
)

# sample_let_query: lets are hoisted automatically when referenced
target_devices = let("TargetDevice", D | where(D.DeviceName.contains("lt")) | project(D.DeviceName))
let_query = D | where(D.Timestamp > F.ago("1d"), D.DeviceName.in_(target_devices)) | take(10)

# sample_datatable_query
watchlist = datatable({"DeviceName": "string", "Owner": "string"},
                      [["lt-1037.contoso.local", "it"], ["ws-1000.contoso.local", "sec"]])
datatable_query = (D | where(D.Timestamp > F.ago("1d"))
                     | join(watchlist, on=D.DeviceName, kind="inner")
                     | project(D.Timestamp, D.DeviceName, col("Owner"), D.ActionType))

# sample_join_query
join_query = (
    P
    | where(P.Timestamp > F.ago("7d"), P.FileName.in_ci("powershell.exe", "cmd.exe"))
    | join(D | where(D.Timestamp > F.ago("7d")) | project(D.DeviceId, D.ActionType.alias("DeviceAction")),
           on=P.DeviceId, kind="leftouter")
    | summarize(F.count(), actions=F.make_set(col("DeviceAction")), by=[P.DeviceName, P.FileName])
    | sort(col("count_"))
)

for name, q in [("extend", extend_query), ("let", let_query), ("datatable", datatable_query), ("join", join_query)]:
    Terminal.write(f"\n# {name}", color="Yellow", bold=True)
    Terminal.kql(q)
    report = q.validate()
    if report.issues:
        print(report)

# Run one in the lab.
store = LabStore.fake(rows=400)
plant_phishing_attachment(store)
Terminal.write("\n# join_query in the lab", color="Yellow", bold=True)
join_query.run(LabEngine(store)).show(max_rows=10)
