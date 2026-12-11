"""Against your tenant: run hunts, check IOCs, keep a baseline, and snapshot data into the lab.

Needs an app registration with ThreatHunting.Read.All (see docs/TESTING.md).
Set CINDERTRACE_TENANT_ID and CINDERTRACE_CLIENT_ID, then: python examples/tenant.py
"""
import pathlib

from cindertrace import F, hunts, take, where
from cindertrace.engine import DefenderEngine, LabEngine
from cindertrace.lab import LabStore
from cindertrace.results import ResultSet
from cindertrace.schema.defender import DeviceLogonEvents as L

from cindertrace.auth import credential_from_env

engine = DefenderEngine(credential_from_env())

# 1. Hash IOCs from an incident ticket: where did they land?
iocs = pathlib.Path("iocs.txt").read_text().split() if pathlib.Path("iocs.txt").exists() else []
if iocs:
    rs = hunts.malicious_hash_spread(iocs, lookback="14d").run(engine)
    rs.show()
    rs.check("SHA256", iocs).show()
    rs.to_csv("hash_spread.csv")

# 2. Compare today's brute-force picture with the last saved one.
today = hunts.bruteforce(threshold=10, lookback="1d").run(engine)
baseline_file = pathlib.Path("baseline_bruteforce.json")
if baseline_file.exists():
    today.compare(ResultSet.from_json(baseline_file), key=["DeviceName", "AccountName"]).show()
today.to_json(baseline_file)

# 3. Copy a slice of real data into a local lab to iterate on hunts offline.
store = LabStore()
store.snapshot(engine, L | where(L.Timestamp > F.ago("1d")) | take(50000))
store.save("lab_snapshot/")
hunts.logon_burst(threshold=5).run(LabEngine(store)).show()
