"""Queries that run in the lab and on a real engine, with the answers compared.

All data is inline (``datatable`` behind a ``let``), so the real engine needs no tables and
nothing is ever written to it. Times are fixed (no ago()/now()) so both sides agree.
"""
import datetime as dt

from cindertrace import (
    F, col, count, datatable, distinct, extend, join, let, make_series, mv_apply, mv_expand, nested,
    parse, partition, print_, project, project_away, serialize, sort, summarize, take, top, top_nested,
    union, where,
)

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=UTC)

EVENTS = let("Events", datatable(
    {"Timestamp": "datetime", "Host": "string", "User": "string", "Port": "long", "Score": "real",
     "Admin": "bool", "Cmd": "string", "Extra": "dynamic"},
    [
        [T0, "ws-1", "Alice", 443, 1.5, True, '"C:\\Program Files\\x.exe" /c "do thing"', {"k": 1, "ip": "10.1.2.3"}],
        [T0 + dt.timedelta(minutes=30), "WS-1", "alice", 80, None, False, "ping 10.1.2.3", [1, 2, 3]],
        [T0 + dt.timedelta(hours=1), "srv-9.corp", "", None, 9.0, None, "powershell -enc SQBFAFgA", None],
        [T0 + dt.timedelta(hours=2), "db-1 prod", "Bob", 3389, -2.0, False, "mstsc /v:db-1", {"k": 2}],
        [T0 + dt.timedelta(hours=3), "ws-2", "bob", 22, 0.0, True, "ssh admin@192.168.0.9", {}],
    ],
))
OWNERS = let("Owners", datatable({"Host": "string", "Owner": "string"},
                                 [["ws-1", "it"], ["ws-1", "sec"], ["db-1 prod", "dba"], ["nope", "x"]]))
E, O = EVENTS, OWNERS
Ts, Host, User, Port, Score, Admin, Cmd, Extra = (col(n) for n in
                                                  ("Timestamp", "Host", "User", "Port", "Score", "Admin", "Cmd", "Extra"))

# (id, query, unordered_lists): unordered_lists sorts list values before comparing (make_set order isn't defined)
CASES = [
    ("eq_case_sensitive", E | where(Host == "ws-1") | project(Host, User), False),
    ("ieq", E | where(Host.ieq("WS-1")) | project(Host), False),
    ("has_term", E | where(Host.has("ws")) | project(Host), False),
    ("has_not_partial", E | where(Host.has("w")) | project(Host), False),
    ("contains", E | where(Host.contains("S-")) | project(Host), False),
    ("contains_cs", E | where(Host.contains("S-", case_sensitive=True)) | project(Host), False),
    ("not_has", E | where(Host.has("ws", negate=True)) | project(Host), False),
    ("startswith_endswith", E | where(Host.startswith("ws") | Host.endswith("prod")) | project(Host), False),
    ("in_ci", E | where(User.in_ci("ALICE", "BOB")) | project(User), False),
    ("not_in_nulls", E | where(Port.not_in(22, 80)) | project(Host, Port), False),
    ("has_any", E | where(Cmd.has_any("ping", "ssh")) | project(Host), False),
    ("regex", E | where(Host.matches_regex(r"^[a-z]+-\d$")) | project(Host), False),
    ("null_compare", E | where(Port > 100) | project(Host), False),
    ("not_of_comparison", E | where(~(Port > 100)) | project(Host), False),
    ("isempty", E | where(User.isempty()) | project(Host), False),
    ("between_dt", E | where(Ts.between(T0, F.timespan("1h"))) | project(Host), False),
    ("int_division", E | where(Port.isnotnull()) | extend(half=Port / 2, rem=Port % 7) | project(Host, col("Half"), col("Rem")), False),
    ("iff_case_strcat", E | extend(kind=F.iff(Host.startswith("ws"), "wk", "other"),
                                   tier=F.case(Port > 400, "hi", Port > 50, "mid", "lo"),
                                   label=F.strcat(Host, "/", User)) | project(col("Kind"), col("Tier"), col("Label")), False),
    ("split_extract", E | extend(first=F.split(Host, "-")[0], num=Host.extract(r"-(\d+)", 1)) | project(col("First"), col("Num")), False),
    ("dynamic_index", E | extend(k=Extra["k"]) | project(Host, col("K")), False),
    ("bin_time", E | summarize(F.count(), by=Ts.bin("1h")), False),
    ("summarize_names", E | summarize(F.count(), F.dcount(User), F.max(Port), F.sum(Port), F.avg(Score), by=Admin), False),
    ("countif_ratio", E | summarize(admins=F.countif(Admin == True), pct=F.countif(Port > 100) * 100.0 / F.count()), False),  # noqa: E712
    ("make_set", E | summarize(F.make_set(Host), by=F.tolower(User)), True),
    ("arg_max_star", E | summarize(F.arg_max(Ts), by=F.tolower(User)), False),
    ("percentile", E | summarize(F.percentile(Port, 50), F.percentile(Port, 95)), False),
    ("sort_nulls", E | sort(Port.asc()) | project(Host, Port), False),
    ("top", E | top(2, Score) | project(Host, Score), False),
    ("distinct_count", E | distinct(Admin) | count(), False),
    ("project_away", E | project_away("Ex*", "Cmd", "Score") | take(1) | project(Host, Ts), False),
    ("join_inner", E | join(O, on=Host, kind="inner") | project(Host, col("Owner"), col("Host1")), False),
    ("join_innerunique", E | join(O, on=Host, kind=None) | project(Host, col("Owner")), False),
    ("join_leftouter", E | join(O, on=Host, kind="leftouter") | project(Host, col("Owner")), False),
    ("join_fullouter", E | join(O, on=Host, kind="fullouter") | project(Host, col("Host1")), False),
    ("join_anti_semi", E | join(O, on=Host, kind="leftanti") | project(Host), False),
    ("union_withsource", union(E | project(Host), O | project(Host), withsource="Src") | summarize(F.count(), by=col("Src")), False),
    ("mv_expand", E | where(Host == "WS-1") | mv_expand(Extra) | project(Extra), False),
    ("parse", E | parse(Cmd, "ssh ", ("Who", "string"), "@", ("Where", "string")) | where(col("Who").isnotempty())
               | project(col("Who"), col("Where")), False),
    ("serialize_windows", E | sort(Ts.asc()) | serialize(n=F.row_number(), prev_host=F.prev(Host), cum=F.row_cumsum(F.coalesce(Port, 0)))
                         | project(col("N"), col("PrevHost"), col("Cum")), False),
    ("make_series", E | make_series(n=F.count(), on=Ts, step="1h", start=T0, end=T0 + dt.timedelta(hours=4)), False),
    ("partition_top", E | partition(Admin, top(1, Ts)) | project(Host), False),
    ("top_nested", E | top_nested(nested(2, Admin), nested(1, Host)), False),
    ("mv_apply_max", E | where(Host == "WS-1") | mv_apply(x=Extra, to_type="long", on=[top(1, col("X"))]) | project(col("X")), False),
    ("scalar_functions", print_(
        a=F.indexof("abcabc", "c"), b=F.replace_regex("a1b22", r"\d+", "#"), c=F.strlen("héllo"),
        d=F.toupper("mixed"), e=F.has_ipv4("go 10.1.2.3:443", "10.1.2.3"), f=F.ipv4_is_in_range("10.1.2.3", "10.0.0.0/8"),
        g=F.ipv4_is_private("192.168.1.1"), h=F.datetime_part("hour", T0), i=F.startofweek(T0),
        j=F.dayofweek(T0), k=F.format_datetime(T0, "yyyy-MM-dd HH:mm"), l=F.extract_all(r"(\d+)", "a1 b22"),
        m=F.array_slice(F.dynamic([1, 2, 3, 4]), 1, 2), n=F.bag_keys(F.dynamic({"x": 1, "y": 2})),
        o=F.parse_command_line('"C:\\Program Files\\x.exe" /c "do thing"', "windows"),
        p=F.base64_decode_tostring("aGk="), q=F.datetime_diff("minute", T0 + dt.timedelta(hours=2), T0),
        r=F.round(2.567, 2), s=F.bin(7, 5), t=F.tolong("42"), u=F.coalesce("", "x"), v=F.isempty(""),
    ), True),
]
