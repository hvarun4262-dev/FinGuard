"""Shared Pytest fixtures for Bank Service tests."""

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Return isolated settings for automated tests."""
    return Settings(environment="test")


@pytest.fixture
def client(test_settings: Settings) -> Generator[TestClient, None, None]:
    """Yield an in-memory HTTP test client for the Bank Service."""
    application = create_app(settings=test_settings)
    with TestClient(application) as test_client:
        yield test_client
