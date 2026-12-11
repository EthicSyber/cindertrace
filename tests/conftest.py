import datetime as dt

import pytest

from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore, plant_bruteforce, plant_phishing_attachment

NOW = dt.datetime(2026, 6, 1, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture(scope="session")
def lab():
    store = LabStore.fake(rows=250, seed=11, now=NOW)
    phish = plant_phishing_attachment(store)
    brute = plant_bruteforce(store)
    return LabEngine(store), phish, brute


@pytest.fixture
def empty_lab():
    """A store with no rows, for hand-written tables."""
    store = LabStore(now=NOW)
    return store, LabEngine(store)
