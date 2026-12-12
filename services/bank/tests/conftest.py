"""Shared Pytest fixtures for Bank Service tests."""

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from tests.postgres_guard import (
    IsolatedPostgresTestUrls,
    resolve_test_postgres_urls,
)


@pytest.fixture
def test_settings() -> Settings:
    """Return isolated settings for automated tests without database env inheritance."""
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        _env_file=None,
    )


@pytest.fixture
def client(test_settings: Settings) -> Generator[TestClient, None, None]:
    """Yield an in-memory HTTP test client for the Bank Service."""
    application = create_app(settings=test_settings)
    with TestClient(application) as test_client:
        yield test_client


@pytest.fixture
def postgres_test_admin_url() -> str:
    """Return validated admin URL targeting the dedicated disposable test database."""
    urls = resolve_test_postgres_urls(require_admin=True)
    assert urls.admin_url is not None
    return urls.admin_url


@pytest.fixture
def postgres_test_migrator_url(monkeypatch: pytest.MonkeyPatch) -> str:
    """Return validated migrator URL for ``finguard_bank_test`` and bind Alembic env."""
    urls = resolve_test_postgres_urls(require_migrator=True)
    assert urls.migrator_url is not None
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)
    monkeypatch.setenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", urls.migrator_url)
    return urls.migrator_url


@pytest.fixture
def postgres_test_all_urls() -> IsolatedPostgresTestUrls:
    """Return all validated PostgreSQL test URLs targeting ``finguard_bank_test``."""
    return resolve_test_postgres_urls(
        require_admin=True,
        require_migrator=True,
        require_runtime=True,
    )
