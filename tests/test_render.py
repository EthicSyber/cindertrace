"""What the DSL renders."""
import datetime as dt
import uuid

import pytest

from cindertrace import (
    F, Column, QueryBuildError, Table, col, count, datatable, distinct, extend, join, join_kind, left,
    let, limit, lookup, make_series, mv_expand, parse, project, project_away, project_rename, range_,
    render, right, sort, summarize, take, top, union, where,
)
from cindertrace.literals import ident, quote_string, timespan_literal, to_literal


class Ev(Table):
    __tablename__ = "DeviceEvents"
    Timestamp = Column("datetime")
    ActionType = Column(str)
    DeviceName = Column("string")
    ProcessId = Column("long")
    AdditionalFields = Column("dynamic")
    ip = Column("string", name="RemoteIP")


def flat(q):
    return q.render()


# -- literals & escaping -----------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    ('a"b', r'"a\"b"'),
    ("back\\slash", r'"back\\slash"'),
    ("line\nbreak", r'"line\nbreak"'),
    (True, "true"),
    (5, "5"),
    (2.5, "2.5"),
    (None, "dynamic(null)"),
    (dt.datetime(2026, 5, 1), "datetime(2026-05-01)"),
    (dt.datetime(2026, 5, 1, 10, 30, tzinfo=dt.timezone.utc), "datetime(2026-05-01T10:30:00Z)"),
    (dt.timedelta(days=7), "7d"),
    (dt.timedelta(minutes=90), "90m"),
    (dt.timedelta(milliseconds=250), "250ms"),
    (["a", 1], 'dynamic(["a", 1])'),
    (uuid.UUID(int=1), "guid(00000000-0000-0000-0000-000000000001)"),
])
def test_literals(value, expected):
    assert to_literal(value) == expected


def test_injection_stays_inside_the_string():
    evil = '" or 1==1 | project Secret //'
    q = Ev | where(Ev.DeviceName == evil)
    assert flat(q) == r'DeviceEvents | where DeviceName == "\" or 1==1 | project Secret //"'


def test_identifiers_get_bracketed_when_needed():
    assert ident("DeviceName") == "DeviceName"
    assert ident("where") == "['where']"
    assert ident("Has Space") == "['Has Space']"
    assert ident("it's") == "['it\\'s']"


def test_timespan_literal_choice():
    assert timespan_literal(dt.timedelta(hours=36)) == "36h"
    assert timespan_literal(dt.timedelta(seconds=1.5)) == "1500ms"


def test_quote_control_chars():
    assert quote_string("\x01") == '"\\u0001"'


# -- expressions --------------------------------------------------------------
def test_and_or_precedence():
    q = Ev | where(((Ev.ProcessId > 4) | (Ev.ProcessId < 1)) & (Ev.ActionType == "x"))
    assert flat(q) == 'DeviceEvents | where (ProcessId > 4 or ProcessId < 1) and ActionType == "x"'


def test_where_args_are_anded():
    assert flat(Ev | where(Ev.ProcessId > 1, Ev.ActionType == "a")) == \
        'DeviceEvents | where ProcessId > 1 and ActionType == "a"'


def test_arithmetic_precedence():
    e = (Ev.ProcessId + 1) * 2 - (Ev.ProcessId - 3)
    assert e.render() == "(ProcessId + 1) * 2 - (ProcessId - 3)"


def test_not_and_none():
    assert (~(Ev.ActionType == "a")).render() == 'not(ActionType == "a")'
    assert (Ev.ActionType == None).render() == "isnull(ActionType)"  # noqa: E711


def test_string_operators():
    assert Ev.DeviceName.has("srv").render() == 'DeviceName has "srv"'
    assert Ev.DeviceName.has("srv", case_sensitive=True, negate=True).render() == 'DeviceName !has_cs "srv"'
    assert Ev.DeviceName.startswith("ws", negate=True).render() == 'DeviceName !startswith "ws"'
    assert Ev.DeviceName.ieq("A").render() == 'DeviceName =~ "A"'
    assert Ev.DeviceName.has_any("a", "b").render() == 'DeviceName has_any ("a", "b")'
    assert Ev.DeviceName.in_(["a", "b"]).render() == 'DeviceName in ("a", "b")'
    assert Ev.DeviceName.is_in(["a"]).render() == 'DeviceName in ("a")'
    assert Ev.DeviceName.in_ci("a").render() == 'DeviceName in~ ("a")'
    assert Ev.ProcessId.between(1, 5).render() == "ProcessId between (1 .. 5)"
    assert Ev.DeviceName.matches_regex(r"^ws-\d+").render() == r'DeviceName matches regex "^ws-\\d+"'


def test_dynamic_index_and_alias():
    assert Ev.AdditionalFields["Command"].render() == 'AdditionalFields["Command"]'
    assert F.split(Ev.DeviceName, ".")[0].render() == 'split(DeviceName, ".")[0]'


def test_python_name_maps_to_kql_name():
    assert flat(Ev | where(Ev.ip == "10.0.0.1")) == 'DeviceEvents | where RemoteIP == "10.0.0.1"'


def test_expression_truthiness_is_an_error():
    with pytest.raises(TypeError):
        if Ev.ActionType == "x":
            pass


def test_typo_hint():
    with pytest.raises(AttributeError, match="Did you mean DeviceName"):
        Ev.DeviceNmae


def test_functions():
    assert F.ago("7d").render() == "ago(7d)"
    assert F.bin(Ev.Timestamp, "1h").render() == "bin(Timestamp, 1h)"
    assert F.datetime("2026-05-01T10:00:00Z").render() == "datetime(2026-05-01T10:00:00Z)"
    assert F.arg_max(Ev.Timestamp).render() == "arg_max(Timestamp, *)"
    assert F.series_decompose_anomalies(Ev.ProcessId).render() == "series_decompose_anomalies(ProcessId)"
    with pytest.raises(QueryBuildError):
        F.ago("7 fortnights")
    with pytest.raises(QueryBuildError):
        F.datetime("yesterday")
    with pytest.raises(QueryBuildError):
        F.percentile(Ev.ProcessId, 120)


# -- operators ----------------------------------------------------------------
def test_pipeline_pretty():
    q = (Ev | where(Ev.Timestamp > F.ago("1d"))
            | summarize(F.count(), first_seen=F.min(Ev.Timestamp), by=[Ev.DeviceName, Ev.Timestamp.bin("1h")])
            | sort(col("count_")) | take(10))
    assert q.kql() == (
        "DeviceEvents\n"
        "| where Timestamp > ago(1d)\n"
        "| summarize count(), FirstSeen = min(Timestamp) by DeviceName, bin(Timestamp, 1h)\n"
        "| sort by count_ desc\n"
        "| take 10"
    )


def test_keyword_names_are_pascal_case():
    assert flat(Ev | extend(start_time=Ev.Timestamp, user=Ev.DeviceName)) == \
        "DeviceEvents | extend StartTime = Timestamp, User = DeviceName"
    assert flat(Ev | extend(Ev.DeviceName.alias("lower_case"))) == "DeviceEvents | extend lower_case = DeviceName"


def test_sort_orders():
    assert flat(Ev | sort(Ev.Timestamp, Ev.ProcessId, order=["dsc", "asc"])) == \
        "DeviceEvents | sort by Timestamp desc, ProcessId asc"
    assert flat(Ev | sort(Ev.Timestamp.asc(nulls="last"))) == "DeviceEvents | sort by Timestamp asc nulls last"
    with pytest.raises(QueryBuildError):
        sort(Ev.Timestamp, order="sideways")


def test_top_take_limit_count_distinct():
    assert flat(Ev | top(5, Ev.Timestamp)) == "DeviceEvents | top 5 by Timestamp desc"
    assert flat(Ev | limit(3)) == "DeviceEvents | limit 3"
    assert flat(Ev | count()) == "DeviceEvents | count"
    assert flat(Ev | distinct()) == "DeviceEvents | distinct *"
    assert flat(Ev | distinct(Ev.DeviceName, "ActionType")) == "DeviceEvents | distinct DeviceName, ActionType"


def test_count_operator_doubles_as_aggregate():
    assert flat(Ev | summarize(count(), by=Ev.DeviceName)) == "DeviceEvents | summarize count() by DeviceName"


def test_project_variants():
    assert flat(Ev | project(Ev.DeviceName, "ActionType", pid=Ev.ProcessId)) == \
        "DeviceEvents | project DeviceName, ActionType, Pid = ProcessId"
    assert flat(Ev | project_away("Additional*", Ev.ProcessId)) == \
        "DeviceEvents | project-away Additional*, ProcessId"
    assert flat(Ev | project_rename(Host=Ev.DeviceName)) == "DeviceEvents | project-rename Host = DeviceName"
    with pytest.raises(QueryBuildError):
        project_away("bad name; drop")


def test_join_variants():
    other = Ev | project(Ev.DeviceName, Ev.ProcessId)
    assert flat(Ev | join(other, on=Ev.DeviceName)) == \
        "DeviceEvents | join kind=inner (DeviceEvents | project DeviceName, ProcessId) on DeviceName"
    assert flat(Ev | join(Ev, on=[(Ev.DeviceName, Ev.ip)], kind="leftouter")) == \
        "DeviceEvents | join kind=leftouter DeviceEvents on $left.DeviceName == $right.RemoteIP"
    assert flat(Ev | join(Ev, on=left(Ev.DeviceName) == right("Host"))) == \
        "DeviceEvents | join kind=inner DeviceEvents on $left.DeviceName == $right.Host"
    assert flat(Ev | join(Ev, on="DeviceName", kind=None)) == "DeviceEvents | join DeviceEvents on DeviceName"
    assert flat(Ev | join_kind("leftanti", Ev, on=Ev.DeviceName)) == \
        "DeviceEvents | join kind=leftanti DeviceEvents on DeviceName"
    assert flat(Ev | lookup(Ev, on=Ev.DeviceName)) == "DeviceEvents | lookup DeviceEvents on DeviceName"
    with pytest.raises(QueryBuildError):
        join(Ev, on=Ev.DeviceName, kind="sideways")


def test_union():
    assert flat(union(Ev, Table("SigninLogs"), withsource="Src") | take(1)) == \
        "union withsource=Src DeviceEvents, SigninLogs | take 1"
    assert flat(Ev | union(Table("Other"))) == "DeviceEvents | union Other"


def test_let_hoisting_and_original_let_block():
    bad = let("Bad", ["x", "y"])
    q = Ev | where(Ev.DeviceName.in_(bad))
    assert flat(q) == 'let Bad = dynamic(["x", "y"]);\nDeviceEvents | where DeviceName in (Bad)'
    block = let({"Recent": Ev | where(Ev.Timestamp > F.ago("1d"))})
    q2 = block + Ev | where(Ev.DeviceName.in_(block.Recent | project(Ev.DeviceName)))
    assert flat(q2) == ("let Recent = DeviceEvents | where Timestamp > ago(1d);\n"
                        "DeviceEvents | where DeviceName in (Recent | project DeviceName)")
    # Tabular lets can start a pipeline.
    assert flat(block.Recent | count()).endswith("Recent | count")


def test_let_dependencies_come_first():
    a = let("A", 5)
    b = let("B", Ev | where(Ev.ProcessId > a))
    text = flat(b | count())
    assert text.index("let A") < text.index("let B")


def test_datatable_and_range():
    dtab = datatable({"User": "string", "Score": "long"}, [{"User": "a", "Score": None}, ["b", 2]])
    assert flat(dtab | take(1)) == 'datatable(User:string, Score:long) ["a", long(null), "b", 2] | take 1'
    assert flat(range_("x", 1, 10, 2)) == "range x from 1 to 10 step 2"


def test_other_operators():
    assert flat(Ev | mv_expand(Ev.AdditionalFields)) == "DeviceEvents | mv-expand AdditionalFields"
    assert flat(Ev | parse(Ev.DeviceName, "ws-", ("Num", "long"), ".", "*")) == \
        'DeviceEvents | parse DeviceName with "ws-" Num:long "." *'
    assert flat(Ev | render("timechart", title="Events")) == 'DeviceEvents | render timechart with (title="Events")'
    assert flat(Ev | make_series(F.count(), on=Ev.Timestamp, step="1h", by=Ev.DeviceName)) == \
        "DeviceEvents | make-series count() default=0 on Timestamp step 1h by DeviceName"
    with pytest.raises(QueryBuildError):
        render("sparkles")


def test_raw_escape_hatches_from_original_api():
    assert flat(Ev | where("ActionType == 'x'")) == "DeviceEvents | where ActionType == 'x'"
    assert flat(Ev | "take 3") == "DeviceEvents | take 3"
    assert flat(Table("Custom_CL") | take(1)) == "Custom_CL | take 1"


def test_queries_are_immutable():
    base = Ev | where(Ev.ProcessId > 1)
    a = base | take(1)
    b = base | take(2)
    assert flat(base) == "DeviceEvents | where ProcessId > 1"
    assert flat(a) != flat(b)
