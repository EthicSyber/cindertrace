"""Hearth, CSV mapping, views, and the SQLite store (including pushdown equivalence)."""
import datetime as dt
import sqlite3

import pytest

from cindertrace import (
    F, Hearth, KqlSchemaError, Table, col, count, join, let, project, summarize, take, where,
)
from cindertrace.engine import LabEngine
from cindertrace.lab import Col, CsvExport, CsvMapping, LabStore, SqliteStore
from cindertrace.schema.registry import SchemaRegistry

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
NOW = dt.datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

COLS = {"Timestamp": "datetime", "Host": "string", "User": "string", "Port": "long", "Score": "real",
        "Admin": "bool", "Extra": "dynamic", "Gap": "timespan"}
ROWS = [
    {"Timestamp": T0, "Host": "ws-1", "User": "Alice", "Port": 443, "Score": 1.5, "Admin": True,
     "Extra": {"k": 1}, "Gap": dt.timedelta(minutes=5)},
    {"Timestamp": T0 + dt.timedelta(minutes=30), "Host": "WS-1", "User": "alice", "Port": 80, "Score": None,
     "Admin": False, "Extra": [1, 2], "Gap": None},
    {"Timestamp": T0 + dt.timedelta(hours=1), "Host": "srv-9.corp", "User": "", "Port": None, "Score": 9.0,
     "Admin": None, "Extra": None, "Gap": dt.timedelta(hours=1)},
    {"Timestamp": None, "Host": None, "User": None, "Port": 22, "Score": 0.0, "Admin": True,
     "Extra": {}, "Gap": dt.timedelta(0)},
    {"Timestamp": T0 - dt.timedelta(days=2), "Host": "db-1 prod", "User": "Bob", "Port": 3389, "Score": -2.0,
     "Admin": False, "Extra": {"k": 2}, "Gap": dt.timedelta(seconds=1)},
]


@pytest.fixture
def stores():
    mem = LabStore(registry=SchemaRegistry(), now=NOW)
    mem.add_table("T", COLS, ROWS)
    sq = SqliteStore(":memory:", registry=SchemaRegistry(), now=NOW)
    sq.add_table("T", COLS, ROWS)
    return mem, sq


T = Table("T")
Ts, Host, User, Port, Score, Admin, Gap = (col(n) for n in ("Timestamp", "Host", "User", "Port", "Score", "Admin", "Gap"))

CONDITIONS = [
    Host == "ws-1", Host != "ws-1", Host.ieq("WS-1"), Host.ine("ws-1"),
    Port > 80, Port <= 443, Port >= 22, Port < 1000, Port == 22, Port != 22,
    80 < Port, Score > 0, Score == 0.0, Score < 1, Admin == True, Admin == False,  # noqa: E712
    Ts > F.ago("3h"), Ts < F.datetime("2026-06-01T10:30:00Z"), Ts.between(T0, F.timespan("45m")),
    Ts.not_between(T0, T0 + dt.timedelta(hours=1)), Port.between(22, 443), Gap > F.timespan("1m"),
    Host.has("ws"), Host.has("corp"), Host.contains("S-1"), Host.contains("S-1", case_sensitive=True),
    Host.startswith("ws"), Host.endswith("prod"), Host.has("ws", negate=True), Host.not_contains("1"),
    Host.hasprefix("pro"), Host.matches_regex(r"^\w+-\d$"),
    Host.in_("ws-1", "db-1 prod"), Host.not_in("ws-1"), Host.in_ci("WS-1"), Host.not_in("ws-1", case_sensitive=False),
    Port.in_(22, 80), Port.not_in(22, 80), Host.has_any("corp", "prod"), Host.has_all("db", "prod"),
    Host.isempty(), Host.isnotempty(), User.isempty(), Port.isnull(), Port.isnotnull(), Port == None,  # noqa: E711
    ~(Host == "ws-1"), ~(Port > 100), ~Host.in_("ws-1"), ~((Port > 100) | (Host == "ws-1")),
    (Port > 100) | Host.has("srv"), (Port > 100) & ~Host.has("ws"), (Port > 100) | (User == "Bob"),
    User.in_(let("Who", ["Alice", "Bob"])), Host.in_(T | where(Port == 22) | project(Host)),
    F.strlen(Host) > 4,                        # not pushable: stays in Python
    (Port > 100) & (F.strlen(Host) > 4),       # half pushable
]


@pytest.mark.parametrize("condition", CONDITIONS, ids=[c.render() for c in CONDITIONS])
def test_sqlite_pushdown_matches_python(stores, condition):
    mem, sq = stores
    q = T | where(condition) | project(Host, User, Port)
    expected = LabEngine(mem).execute(q)
    got = LabEngine(sq).execute(q)
    key = lambda r: str(sorted(r.items()))  # noqa: E731
    assert sorted(got.rows, key=key) == sorted(expected.rows, key=key)


def test_pushdown_is_used_and_explained(stores):
    _, sq = stores
    rs = LabEngine(sq).execute(T | where(Port > 80, F.strlen(Host) > 4) | count())
    assert rs.stats["pushdown"] and '"Port" > ?' in rs.stats["pushdown"][0]
    text = sq.explain("T", (Port > 80) & (F.strlen(Host) > 4))
    assert '"Port" > ?' in text and "strlen(Host) > 4" in text


def test_sqlite_roundtrip_types_and_persistence(tmp_path):
    path = tmp_path / "lab.db"
    with SqliteStore(path, registry=SchemaRegistry(), now=NOW) as sq:
        sq.add_table("T", COLS, ROWS)
    with SqliteStore(path, registry=SchemaRegistry()) as again:
        assert again.now == NOW
        mem = LabStore(registry=SchemaRegistry())
        mem.add_table("T", COLS, ROWS)
        assert again.rows("T") == mem.rows("T")  # every type survives the trip through SQLite
        row = again.rows("T")[0]
        assert row["Timestamp"] == T0 and row["Admin"] is True and row["Gap"] == dt.timedelta(minutes=5)
        assert again.rows("T")[1]["Extra"] == [1, 2] and again.rows("T")[3]["Host"] == ""  # strings are never null in Kusto


def test_fake_lab_in_sqlite_runs_hunts_identically():
    from cindertrace import hunts
    from cindertrace.lab import plant_phishing_attachment

    mem = LabStore.fake(rows=300, seed=4)
    phish = plant_phishing_attachment(mem)
    sq = mem.copy_into(SqliteStore())
    for h in (hunts.office_spawning_shell(), hunts.malicious_hash_spread([phish.iocs["sha256"]]),
              hunts.bruteforce(threshold=1), hunts.encoded_powershell()):
        a, b = LabEngine(mem).execute(h), LabEngine(sq).execute(h)
        assert sorted(map(str, a.rows)) == sorted(map(str, b.rows))


def test_map_existing_sql_table(tmp_path):
    path = tmp_path / "other.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE auth_log (ts INTEGER, host TEXT, username TEXT, ok TEXT, details TEXT)")
    con.executemany("INSERT INTO auth_log VALUES (?, ?, ?, ?, ?)", [
        (int(T0.timestamp()), "ws-1", "alice", "false", '{"ip": "10.0.0.5"}'),
        (int(T0.timestamp()) + 60, "ws-1", "alice", "true", '{"ip": "10.0.0.5"}'),
        (int(T0.timestamp()) + 120, "srv-2", "bob", "false", "{}"),
    ])
    con.commit()
    con.close()
    with SqliteStore(path, now=NOW) as sq:
        assert sq.sql_tables() == ["auth_log"]
        sq.map_table("auth_log", "AuthLog", {
            "Timestamp": ("ts", "datetime", "unix"), "DeviceName": "host", "AccountName": "username",
            "Success": ("ok", "bool"), "Details": ("details", "dynamic"),
        })
        A = Table("AuthLog")
        rs = LabEngine(sq).execute(A | where(col("Success") == False, col("DeviceName").has("ws"))  # noqa: E712
                                     | project(col("Timestamp"), col("AccountName"), ip=col("Details")["ip"]))
        assert rs.rows == [{"Timestamp": T0, "AccountName": "alice", "Ip": "10.0.0.5"}]
        assert '"host"' in rs.stats["pushdown"][0] and "ok" not in rs.stats["pushdown"][0]  # bool conversion stays in Python
        with pytest.raises(KqlSchemaError):
            sq.insert("AuthLog", [{"DeviceName": "x"}])
        sq.unmap_table("AuthLog")
        assert sq.sql("SELECT COUNT(*) AS n FROM auth_log").scalar() == 3  # the user's table is untouched


def test_sql_escape_hatch_and_materialize(stores):
    _, sq = stores
    df = sq.sql('SELECT Host, Port FROM "T" WHERE Port > ? ORDER BY Port', [100])
    assert df.column("Port") == [443, 3389]
    sq.create_view("HighPorts", T | where(Port > 100))
    sq.materialize("HighPorts")
    assert "HighPorts" in sq.names() and sq.sql('SELECT COUNT(*) FROM "HighPorts"').scalar() == 2


# -- views ----------------------------------------------------------------------
def test_views_follow_the_data(stores):
    mem, _ = stores
    mem.create_view("Admins", T | where(Admin == True) | project(Host, User))  # noqa: E712
    engine = LabEngine(mem)
    assert engine.execute(Table("Admins") | count()).scalar() == 2
    mem.insert("T", [{"Host": "new", "Admin": True}])
    assert engine.execute(Table("Admins") | count()).scalar() == 3
    joined = engine.execute(T | join(Table("Admins") | project(Host), on=Host, kind="leftsemi"))
    assert sorted(joined.column("Host")) == ["", "new", "ws-1"]  # a missing host is "" and "" == "" joins, as in Kusto
    mem.create_view("Frame", Hearth({"Host": "string"}, [{"Host": "ws-1"}]))
    assert engine.execute(T | where(Host.in_(Table("Frame") | project(Host))) | count()).scalar() == 1
    mem.create_view("Loop", Table("Loop") | take(1))
    with pytest.raises(KqlSchemaError, match="itself"):
        engine.execute(Table("Loop") | take(1))


def test_store_schema_validates_views(stores):
    from cindertrace.validate import validate

    mem, _ = stores
    mem.create_view("Admins", T | where(Admin == True) | project(Host, User))  # noqa: E712
    reg = mem.schema()
    assert validate(Table("Admins") | project(Host), reg).ok
    assert not validate(Table("Admins") | project(Port), reg).ok


# -- Hearth ------------------------------------------------------------------
@pytest.fixture
def df():
    return Hearth({"Host": "string", "User": "string", "Fails": "long"}, [
        {"Host": "ws-1", "User": "a", "Fails": 3}, {"Host": "ws-1", "User": "b", "Fails": 12},
        {"Host": "srv-2", "User": "a", "Fails": None}, {"Host": "srv-2", "User": "c", "Fails": 7},
    ])


def test_hearth_basics(df):
    assert df.shape == (4, 3)
    assert df[df["Fails"] > 5].column("User") == ["b", "c"]
    assert df[(df["Fails"] > 5) & (df["Host"] == "ws-1")].column("User") == ["b"]
    assert df[df["User"].isin(["a"])].shape == (2, 3)
    assert df[["Host"]].columns == ["Host"] and df.head(1).shape == (1, 3)
    assert df.sort_values("Fails", ascending=False).column("Fails") == [12, 7, 3, None]
    assert df.rename({"Fails": "Failures"}).columns == ["Host", "User", "Failures"]
    assert df.assign(Double=lambda r: (r["Fails"] or 0) * 2).column("Double") == [6, 24, 0, 14]
    assert df.assign(Upper=col("User").toupper()).column("Upper") == ["A", "B", "A", "C"]
    assert df.fillna({"Fails": 0}).series("Fails").sum() == 22
    assert df.dropna().shape[0] == 3 and df.drop_duplicates(["Host"]).shape[0] == 2
    assert df.nunique("User") == 3 and df.unique("Host") == ["ws-1", "srv-2"]


def test_hearth_groupby_pivot_merge_describe(df):
    g = df.groupby("Host").agg(total=("Fails", "sum"), users=("User", "nunique"), worst=("Fails", "max"))
    assert g.to_dicts() == [{"Host": "ws-1", "total": 15, "users": 2, "worst": 12},
                            {"Host": "srv-2", "total": 7, "users": 2, "worst": 7}]
    assert df.groupby("User").size().column("count") == [2, 1, 1]
    p = df.pivot_table(index="Host", columns="User", values="Fails", aggfunc="sum", fill_value=0)
    assert p.to_dicts() == [{"Host": "ws-1", "a": 3, "b": 12, "c": 0}, {"Host": "srv-2", "a": 0, "b": 0, "c": 7}]
    owners = Hearth({"Host": "string", "Owner": "string"}, [{"Host": "ws-1", "Owner": "it"}, {"Host": "x", "Owner": "y"}])
    assert df.merge(owners, on="Host").shape == (2, 4)
    assert df.merge(owners, on="Host", how="left").shape == (4, 4)
    assert df.merge(owners, on="Host", how="outer").shape == (5, 4)
    d = df.describe()
    assert d.columns == ["stat", "Fails"] and d[d["stat"] == "max"].first()["Fails"] == 12.0
    assert df.value_counts("Host").to_dicts() == [{"Host": "ws-1", "count": 2}, {"Host": "srv-2", "count": 2}]


def test_hearth_takes_cindertrace_operators(df):
    out = df | where(col("Fails") > 2) | summarize(total=F.sum(col("Fails")), by=col("Host"))
    assert sorted(out.to_dicts(), key=lambda r: r["Host"]) == [{"Host": "srv-2", "Total": 7}, {"Host": "ws-1", "Total": 15}]
    assert df.filter(col("User") == "a").shape[0] == 2
    store = LabStore(registry=SchemaRegistry())
    store.add_table("Owners", {"Host": "string", "Owner": "string"}, [{"Host": "ws-1", "Owner": "it"}])
    joined = df.pipe(join(Table("Owners"), on=col("Host"), kind="inner"), store=store)
    assert joined.shape[0] == 2 and "Owners" in store.names() and "__frame__" not in store.names()


def test_resultset_is_a_hearth(stores):
    mem, _ = stores
    rs = LabEngine(mem).execute(T | project(Host, Port))
    assert isinstance(rs, Hearth)
    high = rs[rs["Port"] > 100]
    assert type(high).__name__ == "ResultSet" and high.source == "lab"
    assert rs.groupby("Host").size().shape[0] == 5


# -- CSV mapping ----------------------------------------------------------------
def test_csv_mapping_import(tmp_path):
    from cindertrace.schema.defender import DeviceLogonEvents

    path = tmp_path / "export.csv"
    path.write_text(
        "When,Computer,Domain\\User,Action Type,Remote IP,Is Local Admin,Junk\n"
        "12/10/2026 3:04:05 PM,ws-1,CONTOSO\\alice,LogonFailed,203.0.113.5,no,x\n"
        "12/10/2026 3:05:00 PM,ws-1,CONTOSO\\bob,,203.0.113.5,yes,y\n", encoding="utf-8")
    mapping = CsvMapping.for_table(DeviceLogonEvents, columns={
        "When": Col("Timestamp", format="%m/%d/%Y %I:%M:%S %p"),
        "Computer": "DeviceName",
        "Domain\\User": Col("AccountName", transform=lambda v: v.split("\\")[-1]),
    }, defaults={"ActionType": "LogonSuccess"})
    report = mapping.report(path)
    assert "'Action Type'" in report and "-> ActionType" in report and "'Junk'" in report and "(ignored)" in report
    store = LabStore(now=NOW)
    assert store.load_csv("DeviceLogonEvents", path, mapping=mapping) == 2
    rows = store.rows("DeviceLogonEvents")
    assert rows[0]["Timestamp"] == dt.datetime(2026, 12, 10, 15, 4, 5, tzinfo=UTC)
    assert [r["AccountName"] for r in rows] == ["alice", "bob"]
    assert [r["ActionType"] for r in rows] == ["LogonFailed", "LogonSuccess"]
    assert [r["IsLocalAdmin"] for r in rows] == [False, True] and rows[0]["RemoteIP"] == "203.0.113.5"


def test_csv_auto_mapping_and_errors(tmp_path):
    path = tmp_path / "x.csv"
    path.write_text("device name,remote port,timestamp\nws-1,443,2026-06-01 10:00:00\nws-2,abc,2026-06-01 11:00:00\n")
    store = LabStore(now=NOW)
    with pytest.raises(Exception, match="Line 3"):
        store.load_csv("DeviceNetworkEvents", path, mapping="auto")
    store.load_csv("DeviceNetworkEvents", path,
                   mapping=CsvMapping.for_table(store.registry["DeviceNetworkEvents"], errors="null"), replace=True)
    rows = store.rows("DeviceNetworkEvents")
    assert [r["RemotePort"] for r in rows] == [443, None] and rows[0]["Timestamp"] == T0
    df = Hearth.from_csv(path, CsvMapping(types={"RemotePort": "long"}, keep_unmapped=True, errors="null"))
    assert df.column("RemotePort") == [443, None] and "device name" in df.columns


def test_csv_export_mapping(df, tmp_path):
    text = df.to_csv(tmp_path / "out.csv", mapping=CsvExport({"User": "Account", "Fails": "Failures"}))
    assert text.splitlines() == ["Account,Failures", "a,3", "b,12", "a,", "c,7"]


def test_pinned_time_survives_reopen_after_copy(tmp_path):
    path = tmp_path / "copy.db"
    LabStore.fake(rows=10, seed=1, tables=["DeviceInfo"]).copy_into(SqliteStore(path))  # never closed
    reopened = SqliteStore(path)
    assert reopened.now == dt.datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    assert len(reopened.rows("DeviceInfo")) == 18



def test_hearth_access(stores):
    import cindertrace

    mem, _ = stores
    h = mem.hearth("T")
    assert isinstance(h, cindertrace.Hearth) and h.shape == (5, 8)
    rs = LabEngine(mem).execute(T | take(2))
    assert type(rs.to_hearth()) is cindertrace.Hearth
    assert not hasattr(cindertrace, "DataFrame")


def test_vertical_show():
    from cindertrace import Hearth

    h = Hearth.from_records([{"Host": "ws-1", "Cmd": "x" * 120, "Empty": ""}, {"Host": "ws-2", "Cmd": "y", "Empty": None}])
    text = h.vertical(max_rows=1)
    assert "── row 1 of 2" in text and "x" * 120 in text and "Empty :" in text and "1 more row(s)" in text
    assert "Empty" not in h.vertical(skip_empty=True)
