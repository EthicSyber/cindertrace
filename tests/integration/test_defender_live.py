"""Live tenant: read-only checks against Defender XDR advanced hunting.

Runs only with CINDERTRACE_DEFENDER=1. Every query is small (take / 1-day lookback).
"""
import re

import pytest

from cindertrace import F, hunts, take, where
from cindertrace.engine import LabEngine
from cindertrace.errors import EngineError
from cindertrace.lab import LabStore
from cindertrace.schema import defender_registry
from cindertrace.schema.defender import DeviceInfo
from cindertrace.schema.pull import pull_schemas
from cindertrace.schema.registry import SchemaRegistry

from .compare import assert_same
from .parity_cases import CASES

pytestmark = pytest.mark.tenant

# Tables still rolling out: their columns differ between tenants, so drift there is reported, not failed.
PREVIEW_TABLES = {"AgentsInfo"}

HUNT_ARGS = {"hashes": ["0" * 64], "senders": ["nobody@example.invalid"], "network_message_id": "x",
             "sender": "nobody@example.invalid", "internet_message_id": "<x@example.invalid>",
             "file_name": "cindertrace-test.txt", "account_name": "cindertrace-test", "upn": "nobody@example.invalid",
             "attachment": "cindertrace-test.txt", "users": ["nobody@example.invalid"], "ips": ["203.0.113.254"],
             "sites": ["cindertrace-test.invalid"], "program": "cindertrace-test.exe", "devices": ["cindertrace-test"]}


def test_sign_in_and_small_query(defender_engine):
    rs = defender_engine.execute(DeviceInfo | where(DeviceInfo.Timestamp > F.ago("1d")) | take(3), timespan="P1D")
    new = sorted(set(rs.columns) - set(DeviceInfo.columns()))
    print(f"\n{len(rs)} row(s): sign-in, request and parsing work"
          + (f"\nDeviceInfo columns new in tenant: {new}" if new else ""))
    assert "DeviceName" in rs.columns


def test_bundled_schema_against_tenant(defender_engine):
    """Report drift between the bundled schema and the tenant. Fails only if a bundled column is gone."""
    bundled = defender_registry()
    live = pull_schemas(defender_engine, bundled.names(), SchemaRegistry(), on_error="skip")
    report, missing = [], []
    for table in live:
        mine = set(bundled[table.__tablename__].schema())
        theirs = set(table.schema())
        if theirs - mine:
            report.append(f"{table.__tablename__}: new in tenant: {sorted(theirs - mine)}")
        if mine - theirs:
            line = f"{table.__tablename__}: not in tenant: {sorted(mine - theirs)}"
            (report if table.__tablename__ in PREVIEW_TABLES else missing).append(
                line + (" (preview table, reported only)" if table.__tablename__ in PREVIEW_TABLES else ""))
    unavailable = sorted(set(bundled.names()) - set(live.names()))
    print("\n" + "\n".join(report + missing + [f"tables not available to you: {unavailable}"]))
    assert not missing, "Bundled columns missing from the tenant; run `cindertrace schema pull` and regenerate"


@pytest.mark.parametrize("hunt", hunts.catalog(), ids=lambda h: h.name)
def test_every_hunt_runs(defender_engine, hunt):
    args = {k: v for k, v in HUNT_ARGS.items() if k in hunt.params}
    if "lookback" in hunt.params:
        args["lookback"] = "1d"
    query = hunt(**args)
    try:
        rs = defender_engine.execute(query, timespan="P1D")
    except EngineError as e:
        # A table the tenant doesn't have (no licence for it) or the role can't see: not a hunt bug.
        gone = re.search(r"Failed to resolve table or column expression named '(\w+)'", str(e))
        if gone and gone.group(1) in hunt.tables:
            pytest.skip(f"{gone.group(1)} isn't available here (licence, or the role lacks its permission)")
        raise
    print(f"\n{hunt.name}: {len(rs)} row(s)")


@pytest.mark.parametrize("name,query,unordered", CASES, ids=[c[0] for c in CASES])
def test_lab_matches_advanced_hunting(defender_engine, name, query, unordered):
    lab = LabEngine(LabStore(registry=SchemaRegistry()))
    assert_same(name, defender_engine.execute(query), lab.execute(query), unordered_lists=unordered)
