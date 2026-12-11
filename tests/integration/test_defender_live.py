"""Live tenant: read-only checks against Defender XDR advanced hunting.

Runs only with CINDERTRACE_DEFENDER=1. Every query is small (take / 1-day lookback).
"""
import pytest

from cindertrace import F, hunts, take, where
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore
from cindertrace.schema import defender_registry
from cindertrace.schema.defender import DeviceInfo
from cindertrace.schema.pull import pull_schemas
from cindertrace.schema.registry import SchemaRegistry

from .compare import assert_same
from .parity_cases import CASES

pytestmark = pytest.mark.tenant

HUNT_ARGS = {"hashes": ["0" * 64], "senders": ["nobody@example.invalid"], "network_message_id": "x",
             "sender": "nobody@example.invalid", "internet_message_id": "<x@example.invalid>",
             "file_name": "cindertrace-test.txt", "account_name": "cindertrace-test", "upn": "nobody@example.invalid"}


def test_sign_in_and_small_query(defender_engine):
    rs = defender_engine.execute(DeviceInfo | where(DeviceInfo.Timestamp > F.ago("1d")) | take(3), timespan="P1D")
    assert set(rs.columns) <= set(DeviceInfo.columns())
    print(f"\n{len(rs)} row(s): sign-in, request and parsing work")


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
            missing.append(f"{table.__tablename__}: not in tenant: {sorted(mine - theirs)}")
    unavailable = sorted(set(bundled.names()) - set(live.names()))
    print("\n" + "\n".join(report + missing + [f"tables not available to you: {unavailable}"]))
    assert not missing, "Bundled columns missing from the tenant; run `cindertrace schema pull` and regenerate"


@pytest.mark.parametrize("hunt", hunts.catalog(), ids=lambda h: h.name)
def test_every_hunt_runs(defender_engine, hunt):
    args = {k: v for k, v in HUNT_ARGS.items() if k in hunt.params}
    if "lookback" in hunt.params:
        args["lookback"] = "1d"
    query = hunt(**args)
    rs = defender_engine.execute(query, timespan="P1D")
    print(f"\n{hunt.name}: {len(rs)} row(s)")


@pytest.mark.parametrize("name,query,unordered", CASES, ids=[c[0] for c in CASES])
def test_lab_matches_advanced_hunting(defender_engine, name, query, unordered):
    lab = LabEngine(LabStore(registry=SchemaRegistry()))
    assert_same(name, defender_engine.execute(query), lab.execute(query), unordered_lists=unordered)
