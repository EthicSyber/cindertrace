"""Integration tests: real Kusto engines. Skipped unless the environment variables are set.

Sign-in (both stages):
    CINDERTRACE_TENANT_ID     directory (tenant) id
    CINDERTRACE_CLIENT_ID     your app registration's id
    CINDERTRACE_CLIENT_SECRET optional: app secret; without it you sign in as yourself
    CINDERTRACE_AUTH          browser (default) | device

Azure Data Explorer (free cluster works):
    CINDERTRACE_ADX_CLUSTER   https://<name>.<region>.kusto.windows.net
    CINDERTRACE_ADX_DATABASE  your database name (default: MyDatabase)

Defender XDR live tenant (read-only queries only):
    CINDERTRACE_DEFENDER=1    opt in

See docs/TESTING.md.
"""
import os

import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "adx: runs against Azure Data Explorer")
    config.addinivalue_line("markers", "tenant: runs read-only queries against a live Defender tenant")


def _credential():
    from cindertrace.auth import BrowserCredential, DeviceCodeCredential, SecretCredential

    tenant = os.environ.get("CINDERTRACE_TENANT_ID")
    client = os.environ.get("CINDERTRACE_CLIENT_ID")
    if not tenant or not client:
        pytest.skip("CINDERTRACE_TENANT_ID / CINDERTRACE_CLIENT_ID not set")
    secret = os.environ.get("CINDERTRACE_CLIENT_SECRET")
    if secret:
        return SecretCredential(tenant, client, secret)
    if os.environ.get("CINDERTRACE_AUTH") == "device":
        return DeviceCodeCredential(tenant, client)
    return BrowserCredential(tenant, client)


@pytest.fixture(scope="session")
def adx_engine():
    cluster = os.environ.get("CINDERTRACE_ADX_CLUSTER")
    if not cluster:
        pytest.skip("CINDERTRACE_ADX_CLUSTER not set")
    from cindertrace.engine.azure import KustoEngine

    return KustoEngine(cluster, os.environ.get("CINDERTRACE_ADX_DATABASE", "MyDatabase"), _credential())


@pytest.fixture(scope="session")
def defender_engine():
    if os.environ.get("CINDERTRACE_DEFENDER") != "1":
        pytest.skip("set CINDERTRACE_DEFENDER=1 to run the live tenant tests")
    from cindertrace.engine.defender import DefenderEngine

    return DefenderEngine(_credential())
