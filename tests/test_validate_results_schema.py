import json

import pytest

from cindertrace import F, QueryValidationError, col, join, project, render, summarize, take, where
from cindertrace.lab import LabStore
from cindertrace.results import ResultSet
from cindertrace.schema.defender import DeviceLogonEvents as L, EmailAttachmentInfo as A, EmailEvents as E
from cindertrace.schema.registry import SchemaRegistry
from cindertrace.validate import validate


def messages(q, level=None):
    return [i.message for i in validate(q).issues if level is None or i.level == level]


# -- validator ------------------------------------------------------------------
def test_dropped_column_is_reported():
    q = L | where(L.Timestamp > F.ago("1d")) | project(L.DeviceName) | where(L.AccountName == "x")
    errs = messages(q, "error")
    assert len(errs) == 1 and "AccountName" in errs[0]


def test_summarize_output_names():
    q = (L | where(L.Timestamp > F.ago("1d")) | summarize(F.count(), by=L.DeviceName)
           | where(col("count_") > 1, col("Count_") > 1))
    errs = messages(q, "error")
    assert len(errs) == 1 and "Count_" in errs[0] and "count_" in errs[0]


def test_summarize_requires_aggregations():
    q = L | where(L.Timestamp > F.ago("1d")) | summarize(L.DeviceName, by=L.AccountName)
    assert any("not an aggregation" in m for m in messages(q, "error"))


def test_join_columns_get_suffixes():
    q = (A | where(A.Timestamp > F.ago("1d"))
           | join(E | project(E.NetworkMessageId, E.Timestamp), on=A.NetworkMessageId)
           | project(col("Timestamp1"), col("NetworkMessageId1")))
    assert validate(q).ok


def test_join_key_must_exist_on_both_sides():
    q = A | where(A.Timestamp > F.ago("1d")) | join(E | project(E.Subject), on=A.NetworkMessageId)
    assert any("right side" in m for m in messages(q, "error"))


def test_render_must_be_last_and_time_filter_warning():
    q = L | render("table") | take(1)
    assert any("render must be the last" in m for m in messages(q, "error"))
    assert any("No time filter" in m for m in messages(q, "warning"))


def test_type_mismatch_warnings():
    q = L | where(L.Timestamp > "2026-01-01", L.LogonId == "abc", L.DeviceName == 5)
    warns = messages(q, "warning")
    assert len(warns) == 3


def test_raise_for_errors():
    with pytest.raises(QueryValidationError):
        validate(L | project(col("Nope"))).raise_for_errors()


def test_hunts_all_validate_cleanly():
    from cindertrace import hunts

    defaults = {"hashes": ["a"], "senders": ["a@b.c"], "network_message_id": "x", "sender": "a@b.c",
                "internet_message_id": "<x>", "file_name": "a.docm", "account_name": "u", "upn": "u@x",
                "attachment": "a.docm", "users": ["u@x"], "ips": ["203.0.113.9"],
                "sites": ["x.example", "203.0.113.9"], "program": "a.exe", "devices": "ws-1"}
    for h in hunts.catalog():
        if not h.func.__module__.startswith("cindertrace.hunts"):
            continue  # hunts registered by user code in the same session
        q = h(**{k: v for k, v in defaults.items() if k in h.params})
        report = validate(q)
        assert report.ok, f"{h.name}: {report}"
        assert not report.warnings, f"{h.name}: {report}"


# -- results --------------------------------------------------------------------
@pytest.fixture
def rs():
    return ResultSet({"Host": "string", "Hits": "long", "Tags": "dynamic"}, [
        {"Host": "ws-1", "Hits": 3, "Tags": ["a"]},
        {"Host": "ws-2", "Hits": 1, "Tags": ["b", "c"]},
    ])


def test_check_against_iocs(rs):
    result = rs.check("Host", ["WS-1", "ws-9"])
    assert result.found == ["WS-1"] and result.misses == ["ws-9"]
    assert rs.check("Tags", ["c"]).found == ["c"]  # list cells are searched element-wise


def test_compare_with_key(rs):
    old = ResultSet(rs.types, [{"Host": "ws-1", "Hits": 2, "Tags": ["a"]}, {"Host": "ws-3", "Hits": 1, "Tags": []}])
    diff = rs.compare(old, key="Host")
    assert [r["Host"] for r in diff.added] == ["ws-2"]
    assert [r["Host"] for r in diff.removed] == ["ws-3"]
    assert diff.changed == [({"Host": "ws-1"}, {"Hits": (2, 3)})]
    assert rs.compare(rs).same


def test_roundtrip_json_csv(rs, tmp_path):
    rs.to_json(tmp_path / "r.json")
    back = ResultSet.from_json(tmp_path / "r.json")
    assert back.rows == rs.rows and back.types == rs.types
    assert rs.to_csv().splitlines()[0] == "Host,Hits,Tags"


def test_table_render_and_helpers(rs):
    text = rs.table(total_width=120)
    assert "ws-1" in text and "2 row(s)" in text
    assert rs.sort_by("Hits").column("Host") == ["ws-2", "ws-1"]
    assert rs.select("Host").columns == ["Host"]
    with pytest.raises(ValueError):
        rs.scalar()
    rs.assert_matches([{"Host": "ws-2"}, {"Host": "ws-1"}])
    with pytest.raises(AssertionError):
        rs.assert_matches([{"Host": "ws-1"}])


# -- schema ---------------------------------------------------------------------
def test_registry_codegen_roundtrip():
    reg = SchemaRegistry.from_dict({"tables": {"My_CL": {"description": "custom", "columns": [
        ["TimeGenerated", "datetime"], ["class", "string"], ["Bad Name", "long"]]}}})
    source = reg.to_python()
    ns: dict = {}
    exec(compile(source, "<gen>", "exec"), ns)
    cls = ns["My_CL"]
    assert cls.__tablename__ == "My_CL"
    assert cls.c_class.name == "class" and cls.Bad_Name.name == "Bad Name"
    assert (cls | take(1)).render() == "My_CL | take 1"


def test_add_getschema_rows():
    reg = SchemaRegistry()
    t = reg.add_getschema("X", [{"ColumnName": "B", "ColumnOrdinal": 1, "ColumnType": "long"},
                                {"ColumnName": "A", "ColumnOrdinal": 0, "DataType": "System.DateTime"}])
    assert list(t.schema().items()) == [("A", t.A.kql_type), ("B", t.B.kql_type)]
    assert t.A.kql_type.value == "datetime"


def test_builtin_matches_generated_module():
    from cindertrace.schema import defender, defender_registry

    builtin = SchemaRegistry.builtin("defender")
    assert builtin.names() == defender_registry().names()
    for t in builtin:
        assert t.schema() == getattr(defender, t.__tablename__).schema()


def test_store_save_load(tmp_path):
    store = LabStore.fake(rows=20, seed=3, tables=["DeviceInfo", "DeviceLogonEvents"])
    store.save(tmp_path)
    back = LabStore.load(tmp_path)
    assert back.names() == store.names()
    assert back.rows("DeviceLogonEvents") == store.rows("DeviceLogonEvents")
    assert back.now == store.now
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert set(manifest["tables"]) == {"DeviceInfo", "DeviceLogonEvents"}


def test_fake_data_is_deterministic_and_linked():
    a = LabStore.fake(rows=50, seed=1, tables=["DeviceInfo", "DeviceLogonEvents", "EmailEvents",
                                              "EmailAttachmentInfo"])
    b = LabStore.fake(rows=50, seed=1, tables=["DeviceInfo", "DeviceLogonEvents", "EmailEvents",
                                              "EmailAttachmentInfo"])
    assert a.rows("DeviceLogonEvents") == b.rows("DeviceLogonEvents")
    device_ids = {r["DeviceId"] for r in a.rows("DeviceInfo")}
    assert {r["DeviceId"] for r in a.rows("DeviceLogonEvents")} <= device_ids
    message_ids = {r["NetworkMessageId"] for r in a.rows("EmailEvents")}
    assert {r["NetworkMessageId"] for r in a.rows("EmailAttachmentInfo")} <= message_ids


def test_builtin_tables_use_a_relative_import_and_regenerate_identically():
    import pathlib

    import cindertrace.schema.defender as mod

    source = pathlib.Path(mod.__file__).read_text()
    assert "from ..table import Column, Table" in source
    regenerated = SchemaRegistry.builtin("defender").to_python(table_import="..table")
    body = lambda text: text.split("from ..table import Column, Table", 1)[1]  # noqa: E731
    assert body(regenerated) == body(source)


def test_second_copy_of_the_package_gets_a_clear_error():
    from cindertrace.table import TableMeta as Real

    FakeMeta = type("TableMeta", (type,), {})
    stranger = FakeMeta("Stranger", (), {"__tablename__": "Stranger"})
    assert not isinstance(stranger, Real)
    with pytest.raises(QueryValidationError, match="second copy of cindertrace"):
        SchemaRegistry([stranger])
