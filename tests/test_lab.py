"""The lab engine follows Kusto semantics on hand-built tables."""
import datetime as dt

import pytest

from cindertrace import (
    F, LabUnsupportedError, Table, col, count, datatable, distinct, extend, join, let, lookup,
    make_series, mv_expand, parse, print_, project, project_away, project_rename, range_, serialize,
    sort, summarize, take, top, union, where,
)
from cindertrace.errors import QueryValidationError

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=UTC)


@pytest.fixture
def lab(empty_lab):
    store, engine = empty_lab
    store.add_table("Logons", {"Timestamp": "datetime", "User": "string", "Host": "string",
                               "Ok": "bool", "Port": "long", "Extra": "dynamic"}, [
        {"Timestamp": T0, "User": "alice", "Host": "ws-1", "Ok": True, "Port": 443, "Extra": {"k": 1}},
        {"Timestamp": T0 + dt.timedelta(minutes=5), "User": "Alice", "Host": "ws-1", "Ok": False, "Port": 80,
         "Extra": {"k": 2}},
        {"Timestamp": T0 + dt.timedelta(hours=2), "User": "bob", "Host": "srv-9", "Ok": False, "Port": None,
         "Extra": [1, 2, 3]},
        {"Timestamp": T0 - dt.timedelta(days=3), "User": "carol", "Host": "ws-2", "Ok": True, "Port": 22,
         "Extra": None},
    ])
    store.add_table("Hosts", {"Host": "string", "Owner": "string"}, [
        {"Host": "ws-1", "Owner": "it"}, {"Host": "ws-1", "Owner": "sec"}, {"Host": "db-1", "Owner": "dba"},
    ])
    return engine


L = Table("Logons")
H = Table("Hosts")
User, Host, Ts, Port, Ok, Extra = (col(n) for n in ("User", "Host", "Timestamp", "Port", "Ok", "Extra"))


def run(engine, q):
    return engine.execute(q)


def test_where_equality_is_case_sensitive_but_ieq_is_not(lab):
    assert len(run(lab, L | where(User == "alice"))) == 1
    assert len(run(lab, L | where(User.ieq("ALICE")))) == 2
    assert len(run(lab, L | where(User.in_ci("ALICE", "BOB")))) == 3


def test_has_matches_whole_terms_contains_matches_substrings(lab):
    assert len(run(lab, L | where(Host.has("ws")))) == 3      # "ws-1": ws is a term
    assert len(run(lab, L | where(Host.has("w")))) == 0
    assert len(run(lab, L | where(Host.contains("w")))) == 3
    assert len(run(lab, L | where(Host.has_any("srv", "nope")))) == 1
    assert len(run(lab, L | where(Host.startswith("WS", case_sensitive=True)))) == 0


def test_null_comparisons_are_false(lab):
    assert len(run(lab, L | where(Port > 0))) == 3
    assert len(run(lab, L | where(Port == None))) == 1  # noqa: E711


def test_time_with_pinned_now(lab):
    # now = 2026-06-01 12:00 UTC from the fixture
    assert len(run(lab, L | where(Ts > F.ago("1d")))) == 3
    assert len(run(lab, L | where(Ts.between(T0, F.timespan("10m"))))) == 2


def test_extend_project_rename_away(lab):
    rs = run(lab, L | where(User == "bob")
                    | extend(port_plus=F.coalesce(Port, 0) + 1, upper=User.toupper())
                    | project(User, col("PortPlus"), col("Upper"))
                    | project_rename(Who=User))
    assert rs.rows == [{"Who": "bob", "PortPlus": 1, "Upper": "BOB"}]
    rs2 = run(lab, L | project_away("Ext*", "Ok") | take(1))
    assert rs2.columns == ["Timestamp", "User", "Host", "Port"]


def test_extend_can_use_earlier_columns_in_same_extend(lab):
    rs = run(lab, L | extend(a=Port * 2, b=col("A") + 1) | where(User == "alice") | project(col("B")))
    assert rs.scalar() == 887


def test_integer_division_truncates(lab):
    rs = run(lab, print_(x=7) | extend(y=col("X") / 2))
    assert rs.first()["Y"] == 3


def test_summarize_naming_and_aggregates(lab):
    rs = run(lab, L | summarize(F.count(), F.dcount(User), F.make_set(Host), F.max(Port),
                                fails=F.countif(Ok == False), by=Host)  # noqa: E712
                    | sort(Host.asc()))
    assert rs.columns == ["Host", "count_", "dcount_User", "set_Host", "max_Port", "Fails"]
    first = rs.first()
    assert first["Host"] == "srv-9" and first["count_"] == 1 and first["max_Port"] is None
    ws1 = next(r for r in rs if r["Host"] == "ws-1")
    assert ws1["dcount_User"] == 2 and ws1["Fails"] == 1


def test_summarize_bin_and_expression_of_aggregates(lab):
    rs = run(lab, L | where(Ts > F.ago("1d"))
                    | summarize(ratio=F.countif(Ok == True) * 100.0 / F.count(), by=Ts.bin("1h")))  # noqa: E712
    assert {r["Timestamp"].hour: r["Ratio"] for r in rs} == {10: 50.0, 12: 0.0}


def test_summarize_without_by_on_empty_input(lab):
    rs = run(lab, L | where(User == "nobody") | summarize(F.count()))
    assert rs.rows == [{"count_": 0}]


def test_arg_max_expands_columns(lab):
    rs = run(lab, L | summarize(F.arg_max(Ts), by=Host) | where(Host == "ws-1"))
    row = rs.first()
    assert row["User"] == "Alice" and row["Port"] == 80 and "Host" in rs.columns


def test_sort_nulls_and_top(lab):
    rs = run(lab, L | sort(Port.asc()))
    assert [r["Port"] for r in rs] == [None, 22, 80, 443]
    rs = run(lab, L | sort(Port))
    assert [r["Port"] for r in rs] == [443, 80, 22, None]
    assert run(lab, L | top(1, Port)).first()["Port"] == 443


def test_join_kinds(lab):
    on = Host
    assert len(run(lab, L | join(H, on=on, kind="inner"))) == 4          # 2 logons x 2 owners
    assert len(run(lab, L | join(H, on=on, kind=None))) == 2             # innerunique dedups left
    assert len(run(lab, L | join(H, on=on, kind="leftouter"))) == 6
    assert len(run(lab, L | join(H, on=on, kind="rightouter"))) == 5
    assert len(run(lab, L | join(H, on=on, kind="fullouter"))) == 7
    assert len(run(lab, L | join(H, on=on, kind="leftanti"))) == 2
    assert len(run(lab, L | join(H, on=on, kind="leftsemi"))) == 2
    assert len(run(lab, L | join(H, on=on, kind="rightanti"))) == 1
    rs = run(lab, L | join(H, on=on, kind="inner"))
    assert "Host1" in rs.columns  # right-side duplicate column gets a suffix
    rs = run(lab, L | lookup(H, on=on))
    assert "Host1" not in rs.columns and len(rs) == 6


def test_join_on_different_names(lab):
    owners = H | project(Machine=Host, who=col("Owner"))
    rs = run(lab, L | join(owners, on=[(Host, col("Machine"))], kind="inner"))
    assert len(rs) == 4 and "Machine" in rs.columns


def test_in_subquery_and_let(lab):
    known = let("Known", H | project(Host))
    assert len(run(lab, L | where(Host.in_(known)))) == 2
    assert len(run(lab, L | where(Host.not_in(H | project(Host))))) == 2
    users = let("Users", ["bob", "carol"])
    assert len(run(lab, L | where(User.in_(users)))) == 2


def test_union_with_source(lab):
    rs = run(lab, union(L, H, withsource="Src") | summarize(F.count(), by=col("Src")))
    assert {r["Src"]: r["count_"] for r in rs} == {"Logons": 4, "Hosts": 3}


def test_mv_expand_and_index(lab):
    rs = run(lab, L | where(User == "bob") | mv_expand(Extra) | project(Extra))
    assert rs.column("Extra") == [1, 2, 3]
    rs = run(lab, L | where(User == "alice") | project(k=Extra["k"]))
    assert rs.scalar() == 1


def test_parse(lab):
    rs = run(lab, L | parse(Host, ("Kind", "string"), "-", ("Num", "long")) | project(col("Kind"), col("Num")))
    assert rs.rows[0] == {"Kind": "ws", "Num": 1}


def test_distinct_count_serialize_window(lab):
    assert len(run(lab, L | distinct(Host))) == 3
    assert run(lab, L | count()).scalar() == 4
    rs = run(lab, L | sort(Ts.asc()) | serialize(n=F.row_number(), nxt=F.next_(User)) | project(col("N"), col("Nxt")))
    assert rs.rows[0] == {"N": 1, "Nxt": "alice"} and rs.rows[-1]["Nxt"] == ""  # past the end: "" for strings, as in Kusto


def test_make_series(lab):
    rs = run(lab, L | where(Ts > F.ago("1d"))
                    | make_series(n=F.count(), on=Ts, step="1h", start=T0, end=T0 + dt.timedelta(hours=3)))
    assert rs.first()["N"] == [2, 0, 1]


def test_datatable_range_print(empty_lab):
    _, engine = empty_lab
    dtab = datatable({"A": "string", "B": "long"}, [["x", 1], ["y", 2]])
    assert engine.execute(dtab | where(col("B") > 1)).rows == [{"A": "y", "B": 2}]
    assert engine.execute(range_("x", 1, 5, 2)).column("x") == [1, 3, 5]
    assert engine.execute(print_(v=F.strcat("a", 1))).scalar() == "a1"


def test_iff_case_extract_split(lab):
    rs = run(lab, L | where(User == "alice")
                    | project(kind=F.iff(Host.startswith("ws"), "workstation", "server"),
                              num=Host.extract(r"-(\d+)", 1),
                              first=F.split(Host, "-")[0],
                              tier=F.case(Port > 400, "high", Port > 50, "mid", "low")))
    assert rs.first() == {"Kind": "workstation", "Num": "1", "First": "ws", "Tier": "high"}


def test_errors_are_helpful(lab):
    with pytest.raises(QueryValidationError, match="Lab has no table"):
        run(lab, Table("Nope") | take(1))
    with pytest.raises(QueryValidationError, match="not found"):
        run(lab, L | where(col("Nope") == 1))
    with pytest.raises(LabUnsupportedError):
        run(lab, L | where(F.some_exotic_function(User)))
    with pytest.raises(LabUnsupportedError):
        run(lab, L | "evaluate bag_unpack(Extra)")
