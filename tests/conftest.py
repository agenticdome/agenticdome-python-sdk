from pathlib import Path

import pytest


@pytest.fixture
def without_explicit_runtime_credentials(monkeypatch):
    for name in (
        "AGENTICDOME_API_KEY",
        "AGENTICDOME_BEARER_TOKEN",
        "AGENTICDOME_SERVICE_TOKEN",
        "SERVICE_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def platform_checkout():
    sdk_root = Path(__file__).resolve().parents[1]
    if sdk_root.parts[-4:] != ("fastapi-services", "python-agent-service", "sdk", "python"):
        pytest.skip("Requires the platform checkout and its integration fixtures")
    return sdk_root.parents[3]
