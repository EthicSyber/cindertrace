"""The email and click columns added from Microsoft's docs: schema, validator and lab data."""
import datetime as dt

import pytest

from cindertrace import F, col, count, project, summarize, where
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore
from cindertrace.lab.scenarios import plant_phishing_attachment
from cindertrace.schema import defender_registry
from cindertrace.schema.defender import EmailEvents
from cindertrace.validate import validate

NOW = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
ADDED = {
    "EmailEvents": {"OriginalThreatTypes": "string", "OriginalDetectionMethods": "string",
                    "OriginalConfidenceLevel": "string", "DistributionList": "string", "Context": "string",
                    "To": "string", "Cc": "string", "ThreatClassification": "string",
                    "RecipientDomain": "string", "IsFirstContact": "int"},
    "EmailPostDeliveryEvents": {"ApproverUpn": "string", "SenderFromAddress": "string",
                                "EmailDirection": "string", "SourceLocation": "string"},
    "UrlClickEvents": {"AppName": "string", "AppVersion": "string", "SourceId": "string"},
    "EmailUrlInfo": {"UrlChainId": "string", "UrlChainPosition": "int"},
    "EmailAttachmentInfo": {"AdditionalFields": "string"},
}


@pytest.fixture(scope="module")
def store():
    return LabStore.fake(rows=300, seed=7, now=NOW)


@pytest.mark.parametrize("name", ADDED)
def test_columns_validate_and_run_in_the_lab(name, store):
    table = defender_registry()[name]
    assert {c: table.__columns__[c].kql_type.value for c in ADDED[name]} == ADDED[name]
    query = table | where(table.Timestamp > F.ago("30d")) | project(*[col(c) for c in ADDED[name]])
    assert validate(query, defender_registry()).ok
    assert LabEngine(store).execute(query).columns == list(ADDED[name])


def test_first_contact_marks_only_the_earliest_email_of_a_pair(store):
    pairs = {}
    for row in sorted(store.rows("EmailEvents"), key=lambda r: r["Timestamp"]):
        pairs.setdefault((row["SenderFromAddress"], row["RecipientEmailAddress"]), []).append(row["IsFirstContact"])
        assert row["RecipientDomain"] == row["RecipientEmailAddress"].split("@")[1]
        assert row["OriginalThreatTypes"] == row["ThreatTypes"]
    assert all(flags == [1] + [0] * (len(flags) - 1) for flags in pairs.values())
    assert any(len(flags) > 1 for flags in pairs.values())


def test_links_and_clicks_carry_the_new_columns(store):
    links = store.rows("EmailUrlInfo")
    assert len({r["UrlChainId"] for r in links}) == len(links) and {r["UrlChainPosition"] for r in links} == {0}
    assert all(r["AppName"] and r["AppVersion"] for r in store.rows("UrlClickEvents"))


def test_the_planted_phish_is_a_first_contact():
    store = LabStore.fake(rows=50, seed=7, now=NOW)
    planted = plant_phishing_attachment(store)
    query = (EmailEvents
             | where(EmailEvents.IsFirstContact == 1, EmailEvents.SenderFromAddress == planted.iocs["sender"])
             | summarize(n=count()))
    assert LabEngine(store).execute(query).rows[0]["N"] == len(planted.victims["recipients"])
