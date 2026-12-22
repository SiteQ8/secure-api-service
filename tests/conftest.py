import pytest

from src.service import passwords
from tests.client import Lab


@pytest.fixture(autouse=True)
def cheap_passwords(monkeypatch, request):
    """A real hash takes a quarter of a second, which adds up here. The tests of the hash itself keep it."""
    if "real_cost" not in request.keywords:
        monkeypatch.setattr(passwords, "COST", 2**4)


@pytest.fixture
def lab():
    made = Lab()
    made.add("ali")
    made.add("sara")
    made.add("root", role="admin")
    return made


def pytest_configure(config):
    config.addinivalue_line("markers", "real_cost: hashes passwords at the cost of production")
