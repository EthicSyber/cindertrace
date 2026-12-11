"""Operators, functions and features added in 0.3."""
import datetime as dt

import pytest

from cindertrace import (
    F, LabUnsupportedError, Table, bag_unpack, col, count, datatable, evaluate, extend, externaldata,
    let_function, make_series, mv_apply, narrow, nested, partition, pivot, project, sample_distinct,
    search, serialize, sort, summarize, take, top, top_nested, where,
)
from cindertrace.validate import validate

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=UTC)

Ev = Table("Ev")
Host, User, Ts, Port, Extra, Scores = (col(n) for n in ("Host", "User", "Timestamp", "Port", "Extra", "Scores"))


@pytest.fixture
def lab(empty_lab):
    store, engine = empty_lab
    store.add_table("Ev", {"Timestamp": "datetime", "Host": "string", "User": "string", "Port": "long",
                           "Extra": "dynamic", "Scores": "dynamic", "Cmd": "string"}, [
        {"Timestamp": T0, "Host": "ws-1", "User": "a", "Port": 443, "Extra": {"Proc": "cmd.exe", "Pid": 1},
         "Scores": [3, 9, 1], "Cmd": r'"C:\Program Files\x.exe" /c "do thing" -v'},
        {"Timestamp": T0 + dt.timedelta(minutes=2), "Host": "ws-1", "User": "b", "Port": 80,
         "Extra": {"Proc": "ps.exe"}, "Scores": [5], "Cmd": "ping 10.1.2.3"},
        {"Timestamp": T0 + dt.timedelta(minutes=50), "Host": "ws-1", "User": "a", "Port": 22,
         "Extra": {}, "Scores": [], "Cmd": "ssh 192.168.0.9"},
        {"Timestamp": T0 + dt.timedelta(minutes=5), "Host": "srv-2", "User": "c", "Port": 3389,
         "Extra": {"Pid": 7}, "Scores": [7, 2], "Cmd": "mstsc"},
    ])
    return store, engine


def run(engine, q):
    return engine.execute(q)


# -- rendering + chaining ----------------------------------------------------------
def test_method_chaining_matches_pipes():
    from cindertrace.schema.defender import DeviceLogonEvents as L

    piped = L | where(L.Timestamp > F.ago("1d")) | summarize(F.count(), by=L.DeviceName) | take(5)
    chained = L.where(L.Timestamp > F.ago("1d")).summarize(F.count(), by=L.DeviceName).take(5)
    assert piped.render() == chained.render()
    assert Table("X").where(col("a") == 1).render_chart("table").render() == "X | where a == 1 | render table"
    assert datatable({"a": "long"}, [[1]]).count().render().endswith("| count")


def test_new_operator_rendering():
    assert (Ev | mv_apply(x=Scores, to_type="long", on=[top(1, col("X"))])).render() == \
        "Ev | mv-apply X = Scores to typeof(long) on (top 1 by X desc)"
    assert (Ev | partition(Host, top(2, Ts), strategy="native")).render() == \
        "Ev | partition hint.strategy=native by Host (top 2 by Timestamp desc)"
    assert (Ev | top_nested(nested(2, Host), nested(None, User, hits=F.count()))).render() == \
        "Ev | top-nested 2 of Host by count() desc, top-nested of User by Hits = count() desc"
    assert (Ev | sample_distinct(3, Host)).render() == "Ev | sample-distinct 3 of Host"
    assert search("evil", tables=[Ev]).render() == 'search in (Ev) "evil"'
    assert (Ev | search(Host.has("ws"), case_sensitive=True)).render() == \
        'Ev | search kind=case_sensitive Host has "ws"'
    assert (Ev | evaluate("autocluster", 0.1)).render() == "Ev | evaluate autocluster(0.1)"
    assert (Ev | bag_unpack(Extra, "x_") | pivot(Host) | narrow()).render() == \
        'Ev | evaluate bag_unpack(Extra, "x_") | evaluate pivot(Host) | evaluate narrow()'
    assert externaldata({"Ip": "string"}, "https://x/iocs.csv", format="csv", ignoreFirstRecord=True).render() == \
        'externaldata(Ip:string) ["https://x/iocs.csv"] with (format="csv", ignoreFirstRecord=true)'


def test_let_function_rendering_and_coercion():
    is_admin = let_function("IsAdminPort", {"port": "long"}, lambda p: p.in_(22, 3389))
    q = Ev | where(is_admin(Port))
    assert q.render() == "let IsAdminPort = (port:long) { port in (22, 3389) };\nEv | where IsAdminPort(Port)"
    recent = let_function("Recent", {"span": "timespan"}, lambda span: Ev | where(Ts > F.now() - span))
    assert (recent("1h") | count()).render().endswith('Recent(1h) | count')
    with pytest.raises(Exception):
        is_admin(1, 2)


def test_multi_assignment_rendering():
    q = Ev | extend(F.series_decompose_anomalies(Scores, 1.5).alias(("Flags", "Score", "Baseline")))
    assert q.render() == "Ev | extend (Flags, Score, Baseline) = series_decompose_anomalies(Scores, 1.5)"


# -- lab: operators -------------------------------------------------------------
def test_mv_apply_top_item_per_row(lab):
    _, engine = lab
    rs = run(engine, Ev | mv_apply(s=Scores, to_type="long", on=[top(1, col("S"))]) | project(User, col("S")))
    assert sorted((r["User"], r["S"]) for r in rs) == [("a", 9), ("b", 5), ("c", 7)]
    rs = run(engine, Ev | mv_apply(s=Scores, to_type="long", on=[summarize(total=F.sum(col("S")))])
                        | project(User, col("Total")))
    # one output row per input row; the empty array sums to 0
    assert sorted((r["User"], r["Total"]) for r in rs) == [("a", 0), ("a", 13), ("b", 5), ("c", 9)]


def test_partition_top_per_group(lab):
    _, engine = lab
    rs = run(engine, Ev | partition(Host, top(1, Ts)) | project(Host, User))
    assert sorted((r["Host"], r["User"]) for r in rs) == [("srv-2", "c"), ("ws-1", "a")]


def test_top_nested(lab):
    _, engine = lab
    rs = run(engine, Ev | top_nested(nested(1, Host), nested(2, User)))
    assert rs.columns == ["Host", "aggregated_Host", "User", "aggregated_User"]
    assert [(r["Host"], r["aggregated_Host"], r["User"], r["aggregated_User"]) for r in rs] == \
        [("ws-1", 3, "a", 2), ("ws-1", 3, "b", 1)]


def test_sample_distinct(lab):
    _, engine = lab
    rs = run(engine, Ev | sample_distinct(5, User))
    assert sorted(rs.column("User")) == ["a", "b", "c"]


def test_search_operator_and_source(lab):
    store, engine = lab
    assert len(run(engine, Ev | search("ping"))) == 1      # term match in Cmd
    assert len(run(engine, Ev | search("pin"))) == 0       # not a whole term
    rs = run(engine, search("mstsc"))
    assert rs.first()["$table"] == "Ev"
    rs = run(engine, search(Host.startswith("srv"), tables=[Ev]))
    assert rs.column("User") == ["c"]


def test_externaldata(lab, tmp_path):
    store, engine = lab
    feed = tmp_path / "iocs.csv"
    feed.write_text("Ip,Note\n10.1.2.3,scanner\n9.9.9.9,dns\n")
    q = externaldata({"Ip": "string", "Note": "string"}, str(feed), format="csv", ignoreFirstRecord=True)
    assert run(engine, q).column("Ip") == ["10.1.2.3", "9.9.9.9"]
    store.register_external("https://intel.example/feed.json", [{"Ip": "10.1.2.3", "Note": "x"}])
    feed_q = externaldata({"Ip": "string", "Note": "string"}, "https://intel.example/feed.json", format="json")
    hits = run(engine, Ev | where(F.has_any_ipv4(col("Cmd"), F.toscalar(feed_q | summarize(F.make_list(col("Ip")))))))
    assert hits.column("User") == ["b"]
    with pytest.raises(LabUnsupportedError, match="register_external"):
        run(engine, externaldata({"Ip": "string"}, "https://nowhere.example/x.csv"))


def test_evaluate_plugins(lab):
    _, engine = lab
    rs = run(engine, Ev | where(User == "a") | project(User, Extra) | bag_unpack(Extra))
    assert rs.columns == ["User", "Proc", "Pid"] and rs.first() == {"User": "a", "Proc": "cmd.exe", "Pid": 1}
    rs = run(engine, Ev | project(Host, User) | pivot(User))
    ws = next(r for r in rs if r["Host"] == "ws-1")
    assert (ws["a"], ws["b"], ws["c"]) == (2, 1, 0)
    rs = run(engine, Ev | take(1) | project(Host, Port) | narrow())
    assert rs.rows == [{"Row": 0, "Column": "Host", "Value": "ws-1"}, {"Row": 0, "Column": "Port", "Value": "443"}]
    with pytest.raises(LabUnsupportedError):
        run(engine, Ev | evaluate("autocluster"))


def test_let_functions_in_lab(lab):
    _, engine = lab
    is_admin = let_function("IsAdminPort", {"port": "long"}, lambda p: p.in_(22, 3389))
    assert sorted(run(engine, Ev | where(is_admin(Port))).column("User")) == ["a", "c"]
    by_host = let_function("ByHost", {"h": "string"}, lambda h: Ev | where(Host == h))
    assert run(engine, by_host("ws-1") | count()).scalar() == 3
    report = validate(by_host("ws-1") | count())
    assert report.ok, report


def test_series_and_multi_assignment(lab):
    store, engine = lab
    values = [10, 11, 10, 12, 11, 10, 95, 11, 10, 12]
    store.add_table("S", {"Y": "dynamic"}, [{"Y": values}])
    q = (Table("S") | extend(F.series_decompose_anomalies(col("Y"), 1.5).alias(("Flags", "Score", "Base")))
                    | project(col("Flags")))
    flags = run(engine, q).scalar()
    assert flags[6] == 1 and sum(abs(f) for f in flags) == 1
    rs = run(engine, Table("S") | extend(st=F.series_stats_dynamic(col("Y"))) | project(m=col("St")["max"]))
    assert rs.scalar() == 95


def test_make_series_then_anomalies(lab):
    _, engine = lab
    q = (Ev | make_series(n=F.count(), on=Ts, step="10m", start=T0, end=T0 + dt.timedelta(hours=1))
            | extend(filled=F.series_fill_const(col("N"), 0)))
    assert run(engine, q).first()["Filled"] == [3, 0, 0, 0, 0, 1]


def test_window_functions(lab):
    _, engine = lab
    q = (Ev | where(Host == "ws-1") | sort(Ts.asc())
            | serialize(session=F.row_window_session(Ts, "1h", "10m"), cum=F.row_cumsum(Port),
                        dense=F.row_rank_dense(User), rmin=F.row_rank_min(Host))
            | project(User, col("Session"), col("Cum"), col("Dense"), col("Rmin")))
    rows = run(engine, q).rows
    assert [r["Session"] for r in rows] == [T0, T0, T0 + dt.timedelta(minutes=50)]
    assert [r["Cum"] for r in rows] == [443, 523, 545]
    assert [r["Dense"] for r in rows] == [1, 2, 3]
    assert [r["Rmin"] for r in rows] == [1, 1, 1]


# -- lab: functions ---------------------------------------------------------------
def scalar(engine, expr):
    from cindertrace import print_

    return engine.execute(print_(v=expr)).scalar()


@pytest.mark.parametrize("expr,expected", [
    (F.indexof("abcabc", "c", 0, -1, 2), 5),
    (F.replace_regex("a1b22", r"\d+", "#"), "a#b#"),
    (F.extract_all(r"(\d+)", "a1 b22"), ["1", "22"]),
    (F.parse_command_line(r'"C:\Program Files\x.exe" /c "do thing"', "windows"),
     [r"C:\Program Files\x.exe", "/c", "do thing"]),
    (F.ipv4_is_in_any_range("10.1.2.3", F.dynamic(["192.168.0.0/16", "10.0.0.0/8"])), True),
    (F.has_ipv4("connect to 10.1.2.3:443", "10.1.2.3"), True),
    (F.has_ipv4("v110.1.2.30", "10.1.2.3"), False),
    (F.ipv4_is_match("10.1.2.3", "10.1.2.200", 24), True),
    (F.ipv4_compare("10.0.0.1", "10.0.0.2"), -1),
    (F.parse_ipv4("10.0.0.1"), 167772161),
    (F.format_ipv4(167772161), "10.0.0.1"),
    (F.datetime_add("month", 1, F.datetime("2026-01-31")), dt.datetime(2026, 2, 28, tzinfo=UTC)),
    (F.datetime_part("hour", F.datetime("2026-01-31T07:15:00Z")), 7),
    (F.startofweek(F.datetime("2026-06-03")), dt.datetime(2026, 5, 31, tzinfo=UTC)),
    (F.startofmonth(F.datetime("2026-06-03")), dt.datetime(2026, 6, 1, tzinfo=UTC)),
    (F.endofday(F.datetime("2026-06-03")), dt.datetime(2026, 6, 3, 23, 59, 59, 999999, tzinfo=UTC)),
    (F.make_datetime(2026, 6, 1, 8, 30), dt.datetime(2026, 6, 1, 8, 30, tzinfo=UTC)),
    (F.unixtime_seconds_todatetime(0), dt.datetime(1970, 1, 1, tzinfo=UTC)),
    (F.totimespan("01:30:00"), dt.timedelta(minutes=90)),
    (F.pow(2, 10), 1024),
    (F.log10(1000), 3.0),
    (F.max_of(3, None, 9, 1), 9),
    (F.array_concat(F.dynamic([1]), F.dynamic([2, 3])), [1, 2, 3]),
    (F.array_slice(F.dynamic([1, 2, 3, 4]), 1, -2), [2, 3]),
    (F.array_sort_desc(F.dynamic([2, 9, 1])), [9, 2, 1]),
    (F.array_index_of(F.dynamic(["a", "b"]), "b"), 1),
    (F.bag_keys(F.dynamic({"a": 1, "b": 2})), ["a", "b"]),
    (F.bag_merge(F.dynamic({"a": 1}), F.dynamic({"a": 2, "b": 3})), {"a": 1, "b": 3}),
    (F.bag_remove_keys(F.dynamic({"a": 1, "b": 2}), F.dynamic(["a"])), {"b": 2}),
    (F.set_intersect(F.dynamic([1, 2, 3]), F.dynamic([2, 3, 4])), [2, 3]),
    (F.set_difference(F.dynamic([1, 2, 3]), F.dynamic([2])), [1, 3]),
    (F.jaccard_index(F.dynamic([1, 2]), F.dynamic([2, 3])), 1 / 3),
    (F.zip(F.dynamic([1, 2]), F.dynamic(["a", "b"])), [[1, "a"], [2, "b"]]),
    (F.range(1, 7, 3), [1, 4, 7]),
    (F.extract_json("$.a.b[1]", '{"a":{"b":[5,6]}}'), 6),
    (F.series_add(F.dynamic([1, 2]), F.dynamic([10, 20])), [11.0, 22.0]),
    (F.series_fill_linear(F.dynamic([1, None, 3])), [1.0, 2.0, 3.0]),
    (F.url_decode("a%20b"), "a b"),
    (F.base64_encode_tostring("hi"), "aGk="),
    (F.strrep("ab", 3, "-"), "ab-ab-ab"),
])
def test_functions(empty_lab, expr, expected):
    _, engine = empty_lab
    assert scalar(engine, expr) == expected


def test_new_aggregates(lab):
    _, engine = lab
    rs = run(engine, Ev | summarize(h=F.hll(User), nulls=F.make_list_with_nulls(User),
                                    bits=F.binary_all_or(Port), sd=F.stdevp(Port))
                        | extend(distinct=F.dcount_hll(col("H"))))
    row = rs.first()
    assert row["Distinct"] == 3 and row["Bits"] == (443 | 80 | 22 | 3389) and len(row["Nulls"]) == 4


def test_validator_handles_new_operators():
    from cindertrace.schema.defender import DeviceEvents as D

    q = (D | where(D.Timestamp > F.ago("1d"))
           | mv_apply(item=D.AdditionalFields, on=[take(1)])
           | project(D.DeviceName, col("Item")))
    assert validate(q).ok
    q = D | where(D.Timestamp > F.ago("1d")) | mv_apply(item=D.AdditionalFields, on=[take(1)]) | project(col("Nope"))
    assert not validate(q).ok
    q = (D | where(D.Timestamp > F.ago("1d"))
           | extend(F.series_decompose_anomalies(col("Y")).alias(("A", "B", "C"))) | project(col("B")))
    assert not any("'B'" in i.message for i in validate(q).errors)
    q = D | where(D.Timestamp > F.ago("1d")) | bag_unpack(D.AdditionalFields) | project(col("Anything"))
    report = validate(q)
    assert report.ok and any("bag_unpack" in i.message for i in report.issues)


def test_find_across_tables(empty_lab):
    from cindertrace import find, top_hitters

    store, engine = empty_lab
    store.add_table("Files", {"Timestamp": "datetime", "SHA256": "string", "FolderPath": "string"},
                    [{"Timestamp": T0, "SHA256": "abc", "FolderPath": r"C:\x"}])
    store.add_table("Procs", {"Timestamp": "datetime", "SHA256": "string", "ProcessId": "long"},
                    [{"Timestamp": T0, "SHA256": "abc", "ProcessId": 7}, {"Timestamp": T0, "SHA256": "z", "ProcessId": 8}])
    q = find(col("SHA256") == "abc", tables=[Table("Files"), Table("Procs")])
    assert q.render() == 'find in (Files, Procs) where SHA256 == "abc"'
    rs = engine.execute(q)
    assert rs.columns == ["source_", "Timestamp", "SHA256", "pack_"]
    assert {r["source_"]: r["pack_"] for r in rs} == {"Files": {"FolderPath": r"C:\x"}, "Procs": {"ProcessId": 7}}
    rs = engine.execute(find(col("SHA256") == "abc", tables=[Table("Files"), Table("Procs")], project=["ProcessId"]))
    assert rs.rows == [{"source_": "Files", "ProcessId": None}, {"source_": "Procs", "ProcessId": 7}]
    store.insert("Procs", [{"Timestamp": T0, "SHA256": "z", "ProcessId": 9}])
    rs = engine.execute(Table("Procs") | top_hitters(1, col("SHA256")))
    assert rs.rows == [{"SHA256": "z", "approximate_count_SHA256": 2}]
    rs = engine.execute(Table("Procs") | top_hitters(1, col("SHA256"), by=col("ProcessId")))
    assert rs.rows == [{"SHA256": "z", "sum_ProcessId": 17}]


def test_find_is_validated():
    from cindertrace import find
    from cindertrace.schema.defender import DeviceFileEvents as FE, DeviceProcessEvents as PE

    good = find(FE.SHA256 == "abc", tables=[FE | where(FE.Timestamp > F.ago("1d")),
                                            PE | where(PE.Timestamp > F.ago("1d"))])
    assert validate(good).ok
    bad = find(col("Sha265") == "abc", tables=[FE, PE])
    assert any("Sha265" in i.message for i in validate(bad).errors)


def test_percentile_variants(lab):
    _, engine = lab
    rs = engine.execute(Ev | summarize(arr=F.percentiles_array(Port, 50, 100), td=F.tdigest(Port))
                           | extend(p50=F.percentile_tdigest(col("Td"), 50)))
    row = rs.first()
    assert row["Arr"] == [80, 3389] and row["P50"] == 80
