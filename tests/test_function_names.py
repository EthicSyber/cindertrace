"""Function names in the validator: real ones pass, misspelled ones are pointed out."""
import pytest

from cindertrace import (
    F, LabUnsupportedError, QueryBuildError, QueryValidationError, Table, col, datatable, extend, join, let, let_function, project,
    summarize, union, where,
)
from cindertrace.engine import LabEngine
from cindertrace.engine.base import Engine
from cindertrace.engine.local import SCALARS
from cindertrace.expr import AGGREGATES
from cindertrace.known_functions import KNOWN_FUNCTIONS, is_known_function, similar_functions
from cindertrace.lab import LabStore
from cindertrace.results import ResultSet
from cindertrace.schema.defender import DeviceLogonEvents as L, DeviceProcessEvents as P
from cindertrace.schema.registry import SchemaRegistry
from cindertrace.validate import validate

RECENT = where(L.Timestamp > F.ago("1d"))
LATENCY = datatable({"ReqCount": "long", "Bucket": "long"}, [[8, 10], [6, 20], [3, 30], [1, 40]])
ROWS = datatable({"User": "string", "N": "long", "Ok": "bool"},
                 [["a", 1, True], ["a", 3, True], ["b", 5, True], ["c", 9, False], ["", 7, True]])


def warnings(q):
    return [i for i in validate(q).issues if i.level == "warning"]


def errors(q):
    return validate(q).errors


def lab(q):
    return LabEngine(LabStore(registry=SchemaRegistry())).execute(q)


# -- misspelled names ------------------------------------------------------------
def test_misspelled_function_is_reported_with_a_suggestion():
    found = errors(L | RECENT | where(F.tolowr(L.AccountName) == "x"))
    assert len(found) == 1 and found[0].step == 2
    assert "tolowr()" in found[0].message and "Did you mean tolower?" in found[0].message


def test_wrong_capitals_are_reported():
    assert similar_functions("ToLower") == ["tolower"]
    assert "Did you mean tolower?" in errors(L | RECENT | extend(x=F.ToLower(L.AccountName)))[0].message


def test_name_like_nothing_known_gets_no_suggestion():
    found = warnings(L | RECENT | extend(x=F.CorpAssetOwner(L.DeviceName)))
    assert found[0].level == "warning"
    assert len(found) == 1 and "Did you mean" not in found[0].message and "saved in your workspace" in found[0].message


def test_each_name_is_reported_once():
    q = L | RECENT | extend(x=F.tolowr(L.AccountName), y=F.tolowr(L.DeviceName)) | where(F.tolowr(col("X")) == "a")
    assert len(errors(q)) == 1


def test_misspelled_aggregation_gets_one_error_with_a_suggestion():
    report = validate(L | RECENT | summarize(F.cuont(), by=L.DeviceName))
    assert [i.message for i in report.issues] == ["cuont() is not an aggregation. Did you mean count?"]


@pytest.mark.parametrize("q", [
    L | RECENT | join(P | RECENT | where(F.tolowr(P.FileName) == "x") | project(P.DeviceId), on=L.DeviceId),
    L | RECENT | where(L.DeviceId.in_(P | where(F.tolowr(P.FileName) == "x") | project(P.DeviceId))),
    union(L | RECENT, Table("Unknown_CL") | where(F.tolowr(col("A")) == "x")),
    L | RECENT | "invoke Something()" | extend(x=F.tolowr(col("A"))),
    L | RECENT | extend(x=let("Name", F.tolowr("X"))),
    let({"Unused": F.tolowr("X")}) + (L | RECENT),
    L | RECENT | extend(x=let_function("Clean", {"s": "string"}, lambda s: F.tolowr(s))(L.AccountName)),
    let("Recent", L | RECENT | where(F.tolowr(L.AccountName) == "x")) | extend(y=1),
], ids=["join", "in", "union", "after-raw", "let", "explicit-let", "let-function", "tabular-let"])
def test_misspelling_is_found_wherever_it_is(q):
    assert sum("tolowr()" in w.message for w in errors(q)) == 1


def test_engines_refuse_a_misspelling_and_send_the_rest():
    class Sent(Engine):
        def _run(self, text, timespan, **kwargs):
            return ResultSet({}, [])

    engine = Sent()
    with pytest.raises(QueryValidationError, match="Did you mean tolower"):
        engine.execute(L | RECENT | where(F.tolowr(L.AccountName) == "x"))
    assert "CorpAssetOwner(" in engine.execute(L | RECENT | extend(x=F.CorpAssetOwner(L.DeviceName))).query
    assert "tolowr(" in engine.execute(L | RECENT | extend(x=F.raw("tolowr(AccountName)"))).query


# -- names that are fine -----------------------------------------------------------
def test_everything_the_dsl_wraps_is_known():
    constructs = {"raw", "null", "next_"}  # build literals or raw text, not calls of that name
    assert {n for n in dir(F) if not is_known_function(n)} <= constructs


def test_lab_functions_are_known_except_two_kusto_lacks():
    assert set(SCALARS) - KNOWN_FUNCTIONS == {"isarray", "startofhour"}
    assert AGGREGATES <= KNOWN_FUNCTIONS


def test_real_functions_pass():
    q = L | RECENT | extend(a=F.parse_xml(L.AdditionalFields), b=F.has_any_index("x", F.dynamic(["x"])),
                            c=F.long(5), d=F.parse_user_agent("x", "browser"), e=F.geo_distance_2points(1, 2, 3, 4),
                            f=F.convert_length(1.0, "Meter", "Foot"), g=F._GetWatchlist("x"))
    assert not validate(q).issues


def test_your_own_functions_pass():
    mine = let_function("IsAdminPort", {"port": "long"}, lambda port: port.in_(22, 3389))
    assert not warnings(P | RECENT | where(mine(P.ProcessId)))
    assert not warnings("let shorten = (s:string) { substring(s, 0, 3) };\n" + (L | RECENT | extend(x=F.shorten("abc"))))


# -- aggregations that used to be refused -----------------------------------------
@pytest.mark.parametrize("agg,name", [
    (F.buildschema(L.AdditionalFields), "schema_AdditionalFields"),
    (F.count_distinctif(L.AccountName, L.ActionType == "LogonFailed"), "count_distinctif_AccountName"),
    (F.percentilew(L.LogonId, L.ReportId, 95), "percentile_LogonId_95"),
    (F.percentilesw(L.LogonId, L.ReportId, 50, 99.9), "percentile_LogonId_50 percentile_LogonId_99_9"),
    (F.percentilesw_array(L.LogonId, L.ReportId, 50, 95), "percentile_LogonId"),
    (F.variancepif(L.LogonId, L.ActionType == "LogonFailed"), "variancepif_LogonId"),
], ids=["buildschema", "count_distinctif", "percentilew", "percentilesw", "percentilesw_array", "variancepif"])
def test_valid_aggregations_are_accepted(agg, name):
    report = validate(L | RECENT | summarize(agg))
    assert not report.issues
    assert list(report.columns) == name.split()


def test_percentiles_columns_can_be_used_afterwards():
    q = LATENCY | summarize(F.percentiles(col("Bucket"), 50, 99.9)) | where(col("percentile_Bucket_99_9") > 1)
    assert validate(q).ok
    assert lab(q).rows == [{"percentile_Bucket_50": 20, "percentile_Bucket_99_9": 40}]


def test_weighted_percentiles_match_the_documented_example():
    """The example on Microsoft's percentilesw() page: 50, 75 and 99.9 give 20, 20 and 40."""
    value, weight = col("Bucket"), col("ReqCount")
    assert lab(LATENCY | summarize(F.percentilesw(value, weight, 50, 75, 99.9))).rows == [
        {"percentile_Bucket_50": 20, "percentile_Bucket_75": 20, "percentile_Bucket_99_9": 40}]
    for args in ((50, 75, 99.9), (F.dynamic([50, 75, 99.9]),)):
        q = LATENCY | summarize(F.call("percentilesw_array", value, weight, *args))
        assert lab(q).rows == [{"percentile_Bucket": [20, 20, 40]}]
    assert lab(LATENCY | summarize(P=F.percentilew(value, weight, 75))).rows == [{"P": 20}]


def test_if_aggregations_in_the_lab():
    row = lab(ROWS | summarize(D=F.count_distinctif(col("User"), col("Ok")), V=F.variancepif(col("N"), col("N") < 6),
                               none=F.variancepif(col("N"), col("N") > 99))).rows[0]
    assert row["D"] == 3  # a, b and the empty string; c isn't Ok
    assert row["V"] == pytest.approx(8 / 3) and row["None"] == 0


@pytest.mark.parametrize("agg,match", [
    (F.buildschema(col("User")), "buildschema"),
    (F.percentilesw(col("N"), col("N") - 1, 50), "weights"),
    (F.percentilesw(col("N"), col("N"), 50, 95).alias("P"), "unnamed"),
])
def test_lab_refuses_what_it_cannot_do_exactly(agg, match):
    with pytest.raises(LabUnsupportedError, match=match):
        lab(ROWS | summarize(agg))


def test_weighted_percentiles_check_their_arguments():
    with pytest.raises(QueryBuildError):
        F.percentilesw(col("N"), col("W"))
    with pytest.raises(QueryBuildError):
        F.percentilesw_array(col("N"), col("W"), 101)
