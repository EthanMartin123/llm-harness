import pytest

from harness.client import LabClient


@pytest.fixture(scope="session")
def lab():
    client = LabClient()
    try:
        h = client.health()
    except Exception as e:
        pytest.fail(f"Lab not reachable at {client.base_url}: {e}. Start uvicorn (see CLAUDE.md).")
    assert h.get("model"), f"/health returned no model: {h}"
    client.info = h
    yield client
    client.close()


@pytest.fixture(autouse=True)
def _reset_lab(request):
    """Reset the store before every test that talks to the lab, so uploads don't bleed across
    cases. Pure tests (e.g. test_detectors.py) don't request `lab` and never touch it."""
    if "lab" in request.fixturenames:
        request.getfixturevalue("lab").reset()
    yield
