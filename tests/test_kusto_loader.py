"""The uploader, against a fake cluster: commands sent, CSV encoding, and the folder guard."""
import datetime as dt
import json

import pytest

from cindertrace.auth import StaticTokenCredential
from cindertrace.engine.kusto_loader import KustoLoader, to_csv_lines
from cindertrace.errors import EngineError
from cindertrace.kqltypes import KqlType
from cindertrace.lab import LabStore
from cindertrace.schema.registry import SchemaRegistry

UTC = dt.timezone.utc


class FakeCluster:
    def __init__(self, tables=None):
        self.tables = dict(tables or {})   # name -> folder
        self.commands = []

    def __call__(self, url, headers, body, timeout):
        assert url.endswith("/v1/rest/mgmt") and headers["Authorization"] == "Bearer t"
        csl = json.loads(body)["csl"]
        self.commands.append(csl)
        if csl.startswith(".show tables details"):
            rows = [[n, f] for n, f in self.tables.items()]
            return 200, {}, json.dumps({"Tables": [{"Columns": [
                {"ColumnName": "TableName", "ColumnType": "string"}, {"ColumnName": "Folder", "ColumnType": "string"}],
                "Rows": rows}]}).encode()
        if csl.startswith(".create-merge table"):
            name = csl.split()[2]
            self.tables[name] = "cindertrace"
        if csl.startswith(".drop table"):
            self.tables.pop(csl.split()[2], None)
        return 200, {}, json.dumps({"Tables": [{"Columns": [], "Rows": []}]}).encode()


def loader(cluster):
    return KustoLoader("https://c.kusto.windows.net", "db", StaticTokenCredential("t"), transport=cluster)


def test_csv_encoding():
    cols = {"T": KqlType.datetime, "S": KqlType.string, "B": KqlType.bool, "D": KqlType.dynamic,
            "N": KqlType.long, "G": KqlType.timespan}
    text = to_csv_lines(cols, [{"T": dt.datetime(2026, 6, 1, 10, tzinfo=UTC), "S": 'say "hi", ok', "B": True,
                                "D": {"a": [1, 2]}, "N": None, "G": dt.timedelta(days=1, minutes=90, seconds=1.5)}])
    assert text == '2026-06-01T10:00:00.000000Z,"say ""hi"", ok",true,"{""a"":[1,2]}",,1.01:30:01.5000000\n'


def test_upload_store_creates_in_folder_and_chunks():
    store = LabStore(registry=SchemaRegistry())
    store.add_table("Logons", {"Timestamp": "datetime", "User": "string"},
                    [{"Timestamp": dt.datetime(2026, 6, 1, tzinfo=UTC), "User": f"u{i}"} for i in range(2500)])
    store.add_table("Empty", {"X": "long"}, [])
    cluster = FakeCluster()
    counts = loader(cluster).upload_store(store)
    assert counts == {"Logons": 2500}
    create = next(c for c in cluster.commands if c.startswith(".create-merge"))
    assert create == '.create-merge table Logons (Timestamp:datetime, User:string) with (folder="cindertrace", docstring="cindertrace lab data")'
    ingests = [c for c in cluster.commands if c.startswith(".ingest inline into table Logons <|")]
    assert len(ingests) == 3 and ingests[0].count("\n") == 1001   # 1000 rows per chunk + header line


def test_refuses_tables_outside_its_folder():
    cluster = FakeCluster({"DeviceLogonEvents": "", "Mine": "cindertrace"})
    up = loader(cluster)
    store = LabStore(registry=SchemaRegistry())
    store.add_table("DeviceLogonEvents", {"A": "string"}, [{"A": "x"}])
    with pytest.raises(EngineError, match="outside the 'cindertrace' folder"):
        up.upload_store(store)
    with pytest.raises(EngineError, match="only drops its own tables"):
        up.drop_table("DeviceLogonEvents")
    assert up.drop_all() == ["Mine"]
    assert "DeviceLogonEvents" in cluster.tables and "Mine" not in cluster.tables
    assert not any(c.startswith(".drop table DeviceLogonEvents") for c in cluster.commands)


def test_query_engine_still_refuses_commands():
    from cindertrace.engine.azure import KustoEngine

    engine = KustoEngine("https://c", "db", StaticTokenCredential("t"), transport=FakeCluster(), validate=False)
    with pytest.raises(EngineError, match="Control commands"):
        engine.execute(".ingest inline into table X <| 1")
