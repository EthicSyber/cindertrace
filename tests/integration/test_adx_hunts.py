"""Every hunt on real Kusto vs the lab, on the same fake Defender data uploaded to your test database.

Writes tables (folder 'cindertrace' only), so it needs an explicit opt-in:
    CINDERTRACE_ADX_ALLOW_WRITE=1 pytest tests/integration -m adx -v -k hunts
"""
import datetime as dt
import os

import pytest

from cindertrace import hunts
from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce, plant_inbox_rule, plant_password_spray, plant_phishing_attachment

from .compare import assert_same

pytestmark = pytest.mark.adx


@pytest.fixture(scope="module")
def uploaded(adx_engine):
    if os.environ.get("CINDERTRACE_ADX_ALLOW_WRITE") != "1":
        pytest.skip("set CINDERTRACE_ADX_ALLOW_WRITE=1 to upload lab tables to your test database")
    from cindertrace.engine.kusto_loader import KustoLoader

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    store = LabStore.fake(rows=400, seed=21, days=5, now=now)
    phish = plant_phishing_attachment(store)
    plant_bruteforce(store)
    rule = plant_inbox_rule(store)
    plant_password_spray(store)
    KustoLoader(adx_engine.cluster, adx_engine.database, adx_engine.credential).upload_store(store)
    return store, phish, rule


def hunt_args(hunt, phish, rule):
    values = {"hashes": [phish.iocs["sha256"]], "senders": [phish.iocs["sender"]],
              "network_message_id": phish.iocs["network_message_ids"][0], "sender": phish.iocs["sender"],
              "internet_message_id": "<none@example.invalid>", "file_name": phish.iocs["file_name"],
              "account_name": phish.victims["user"], "upn": phish.victims["upn"], "lookback": "30d",
              "attachment": phish.iocs["file_name"], "users": [rule.victims["upn"]], "ips": [rule.iocs["source_ip"]],
              "sites": ["cdn-update-check.net"], "program": "winword.exe", "devices": [phish.victims["device"]]}
    return {k: v for k, v in values.items() if k in hunt.params}


@pytest.mark.parametrize("hunt", [h for h in hunts.catalog() if h.func.__module__.startswith("cindertrace.")],
                         ids=lambda h: h.name)
def test_hunt_matches_on_real_kusto(adx_engine, uploaded, hunt):
    store, phish, rule = uploaded
    query = hunt(**hunt_args(hunt, phish, rule))
    real = adx_engine.execute(query)
    lab = LabEngine(store).execute(query)
    assert_same(hunt.name, real, lab, unordered_lists=True)
