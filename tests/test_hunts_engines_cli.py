import datetime as dt
import json

import pytest

from cindertrace import F, EngineError, QueryValidationError, col, hunts, project, take, where
from cindertrace.cli import main
from cindertrace.engine.base import ensure_read_only, iso8601_timespan
from cindertrace.engine.defender import DefenderEngine, parse_hunting_response
from cindertrace.schema.defender import DeviceProcessEvents as P


# -- hunts find the planted scenarios -------------------------------------------
def test_phishing_chain_is_found(lab):
    engine, phish, _ = lab
    rs = hunts.malicious_hash_spread([phish.iocs["sha256"].upper()]).run(engine)  # case-insensitive
    assert rs.check("SHA256", [phish.iocs["sha256"]])
    row = rs.first()
    assert sorted(row["Recipients"]) == sorted(phish.victims["recipients"])
    assert row["DevicesWithFile"] == [phish.victims["device"]]

    rs = hunts.office_spawning_shell().run(engine)
    assert rs.check("DeviceName", [phish.victims["device"]])
    rs = hunts.encoded_powershell().run(engine)
    assert len(rs) == 1 and rs.first()["Payload"].startswith("SQBFAFgA")
    rs = hunts.file_execution(phish.iocs["file_name"]).run(engine)
    assert rs.column("FileName") == ["winword.exe"]
    rs = hunts.sender_campaign_summary(phish.iocs["sender"]).run(engine)
    assert rs.first()["EmailCount"] == len(phish.victims["recipients"])


def test_bruteforce_is_found(lab):
    engine, _, brute = lab
    rs = hunts.bruteforce(threshold=10).run(engine)
    assert rs.first()["DeviceName"] == brute.victims["device"]
    assert rs.first()["Sources"] == [brute.iocs["source_ip"]]


def test_hunt_catalog():
    names = [h.name for h in hunts.catalog()]
    assert "malicious_hash_spread" in names and len(names) >= 15
    with pytest.raises(KeyError, match="Did you mean"):
        hunts.get("brutefroce")


# -- Defender engine (no network: fake transport and credential) ----------------
class FakeCred:
    def get_token(self, scope):
        assert scope == "https://graph.microsoft.com/.default"
        return type("T", (), {"token": "tok"})()


def test_defender_engine_request_and_parse(monkeypatch):
    calls = []
    response = {"schema": [{"name": "Timestamp", "type": "DateTime"}, {"name": "FileName", "type": "String"},
                           {"name": "Count", "type": "Int64"}],
                "results": [{"timestamp": "2024-03-26T09:39:50.7688641Z", "fileName": "cmd.exe", "count": 3}]}

    def transport(url, headers, body, timeout):
        calls.append((url, headers, json.loads(body)))
        if len(calls) == 1:
            return 429, {"Retry-After": "0"}, b"{}"
        return 200, {}, json.dumps(response).encode()

    monkeypatch.setattr("time.sleep", lambda s: None)
    engine = DefenderEngine(FakeCred(), transport=transport)
    q = P | where(P.Timestamp > F.ago("1d"), P.FileName == "cmd.exe") | take(5)
    rs = engine.execute(q, timespan="7d")
    url, headers, body = calls[-1]
    assert url.endswith("/security/runHuntingQuery") and headers["Authorization"] == "Bearer tok"
    assert body["Timespan"] == "P7D" and 'FileName == "cmd.exe"' in body["Query"]
    assert rs.first()["Timestamp"] == dt.datetime(2024, 3, 26, 9, 39, 50, 768864, tzinfo=dt.timezone.utc)
    assert rs.first()["FileName"] == "cmd.exe" and rs.first()["Count"] == 3
    assert len(calls) == 2  # retried after 429


def test_defender_engine_errors_and_validation():
    engine = DefenderEngine(FakeCred(), transport=lambda *a: (400, {}, b'{"error":{"message":"bad column"}}'))
    with pytest.raises(EngineError, match="bad column"):
        engine.execute(P | where(P.Timestamp > F.ago("1d")) | take(1))
    with pytest.raises(QueryValidationError, match="not sent"):
        engine.execute(P | project(col("NotAColumn")))


def test_read_only_guard():
    ensure_read_only('T | where X == ".drop table"')  # dots inside strings are fine
    with pytest.raises(EngineError):
        ensure_read_only(".drop table DeviceEvents")
    with pytest.raises(EngineError):
        ensure_read_only("let x = 1;\n.set-or-append T <| print 1")


def test_iso8601_timespans():
    assert iso8601_timespan(dt.timedelta(days=1, hours=2)) == "P1DT2H"
    assert iso8601_timespan("90m") == "PT1H30M"
    assert iso8601_timespan("P30D") == "P30D"
    a, b = dt.datetime(2024, 2, 1, 8), dt.datetime(2024, 2, 15, 8)
    assert iso8601_timespan((a, b)) == "2024-02-01T08:00:00Z/2024-02-15T08:00:00Z"


def test_parse_hunting_response_drops_graph_annotations():
    """Graph tags dynamic values with @odata.type; an empty bag must still come back as {} (seen live)."""
    tag = {"@odata.type": "#microsoft.graph.security.dynamicColumnValue"}
    rs = parse_hunting_response({"schema": [{"name": "Extra", "type": "Object"}, {"name": "Bag", "type": "Object"}],
                                 "results": [{"Extra": dict(tag), "Bag": {**tag, "k": [{**tag, "x": 1}]}}]})
    assert rs.first() == {"Extra": {}, "Bag": {"k": [{"x": 1}]}}


def test_parse_hunting_response_types():
    rs = parse_hunting_response({"schema": [{"name": "Ok", "type": "Boolean"}, {"name": "D", "type": "Object"}],
                                 "results": [{"Ok": True, "D": '{"a": 1}'}]})
    assert rs.first() == {"Ok": True, "D": {"a": 1}}


# -- CLI ------------------------------------------------------------------------
def test_cli_show_check_lab(capsys, tmp_path):
    assert main(["show", "bruteforce", "-p", "threshold=5", "--one-line"]) == 0
    assert "LogonFailures > 5" in capsys.readouterr().out
    assert main(["check", "bruteforce"]) == 0
    assert main(["lab", "bruteforce", "--scenario", "bruteforce", "--rows", "50",
                 "--csv", str(tmp_path / "out.csv")]) == 0
    assert "administrator" in (tmp_path / "out.csv").read_text()

    mine = tmp_path / "myhunts.py"
    mine.write_text(
        "from cindertrace import col, project, where\n"
        "from cindertrace.schema.defender import DeviceLogonEvents as L\n"
        "broken = L | project(L.DeviceName) | where(L.AccountName == 'x')\n")
    assert main(["check", f"{mine}:broken"]) == 1
    assert "AccountName" in capsys.readouterr().out


def test_cli_missing_param():
    with pytest.raises(SystemExit, match="needs"):
        main(["show", "malicious_hash_spread"])
