"""Answers recorded from a real Azure Data Explorer cluster (2026-12-12), for queries where the lab
once disagreed. They keep the lab honest offline; the live versions are in tests/integration."""
import pytest

from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore
from cindertrace.schema.registry import SchemaRegistry

from .integration.compare import rows_of
from .integration.parity_cases import CASES

ALICE_LAST = {"Timestamp": "2026-06-01T10:30:00.000000+00:00", "Host": "WS-1", "User": "alice", "Port": 80,
              "Score": None, "Admin": False, "Cmd": "ping 10.1.2.3", "Extra": [1, 2, 3]}
EMPTY_LAST = {"Timestamp": "2026-06-01T11:00:00.000000+00:00", "Host": "srv-9.corp", "User": "", "Port": None,
              "Score": 9, "Admin": None, "Cmd": "powershell -enc SQBFAFgA", "Extra": None}
BOB_LAST = {"Timestamp": "2026-06-01T13:00:00.000000+00:00", "Host": "ws-2", "User": "bob", "Port": 22,
            "Score": 0, "Admin": True, "Cmd": "ssh admin@192.168.0.9", "Extra": {}}

REAL = {
    "summarize_names": (["Admin", "count_", "dcount_User", "max_Port", "sum_Port", "avg_Score"], [
        {"Admin": False, "count_": 2, "dcount_User": 2, "max_Port": 3389, "sum_Port": 3469, "avg_Score": -2},
        {"Admin": None, "count_": 1, "dcount_User": 1, "max_Port": None, "sum_Port": 0, "avg_Score": 9},
        {"Admin": True, "count_": 2, "dcount_User": 2, "max_Port": 443, "sum_Port": 465, "avg_Score": 0.75}]),
    "make_set": (["Column1", "set_Host"], [
        {"Column1": "", "set_Host": ["srv-9.corp"]}, {"Column1": "alice", "set_Host": ["WS-1", "ws-1"]},
        {"Column1": "bob", "set_Host": ["db-1 prod", "ws-2"]}]),
    "arg_max_star": (["Column1", "Timestamp", "Host", "User", "Port", "Score", "Admin", "Cmd", "Extra"], [
        {"Column1": "alice", **ALICE_LAST}, {"Column1": "", **EMPTY_LAST}, {"Column1": "bob", **BOB_LAST}]),
    "union_withsource": (["Src", "count_"], [{"Src": "union_arg0", "count_": 5}, {"Src": "union_arg1", "count_": 4}]),
    "serialize_windows": (["N", "PrevHost", "Cum"], [
        {"N": 4, "PrevHost": "srv-9.corp", "Cum": 3912}, {"N": 5, "PrevHost": "db-1 prod", "Cum": 3934},
        {"N": 1, "PrevHost": "", "Cum": 443}, {"N": 2, "PrevHost": "ws-1", "Cum": 523},
        {"N": 3, "PrevHost": "WS-1", "Cum": 523}]),
    "make_series": (["N", "Timestamp"], [{"N": [2, 1, 1, 1], "Timestamp": [
        "2026-06-01T10:00:00.0000000Z", "2026-06-01T11:00:00.0000000Z",
        "2026-06-01T12:00:00.0000000Z", "2026-06-01T13:00:00.0000000Z"]}]),
    "partition_top": (["Host"], [{"Host": "db-1 prod"}, {"Host": "ws-2"}]),
}


class _Recorded:
    def __init__(self, columns, rows):
        self.columns, self.rows = columns, rows


@pytest.mark.parametrize("name,query,unordered", [c for c in CASES if c[0] in REAL], ids=lambda v: v if isinstance(v, str) else "")
def test_lab_matches_recorded_kusto_answer(name, query, unordered):
    columns, rows = REAL[name]
    got = LabEngine(LabStore(registry=SchemaRegistry())).execute(query)
    assert list(got.columns) == columns
    assert rows_of(got, unordered) == rows_of(_Recorded(columns, rows), unordered)


def test_make_set_keeps_empty_strings():
    """Seen on a real cluster: after a leftouter join with no match, make_set(col) gives [""]."""
    from cindertrace import F, col, datatable, summarize

    q = datatable({"K": "string", "V": "string"}, [["a", ""], ["a", None], ["b", "x"]]) | summarize(S=F.make_set(col("V")), by=col("K"))
    got = {r["K"]: r["S"] for r in LabEngine(LabStore(registry=SchemaRegistry())).execute(q).rows}
    assert got == {"a": [""], "b": ["x"]}
