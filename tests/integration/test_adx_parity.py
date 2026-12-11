"""Lab vs a real Kusto engine (Azure Data Explorer). Every difference is reported precisely."""
import pytest

from cindertrace.engine import LabEngine
from cindertrace.lab import LabStore
from cindertrace.schema.registry import SchemaRegistry

from .compare import assert_same
from .parity_cases import CASES

pytestmark = pytest.mark.adx


@pytest.fixture(scope="module")
def lab():
    return LabEngine(LabStore(registry=SchemaRegistry()))


@pytest.mark.parametrize("name,query,unordered", CASES, ids=[c[0] for c in CASES])
def test_lab_matches_kusto(adx_engine, lab, name, query, unordered):
    expected = adx_engine.execute(query)
    got = lab.execute(query)
    assert_same(name, expected, got, unordered_lists=unordered)
