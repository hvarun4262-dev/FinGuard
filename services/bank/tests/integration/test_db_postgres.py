"""Live PostgreSQL integration tests (skipped unless explicitly configured).

These tests verify actual network/driver connectivity against a running
PostgreSQL instance when FINGUARD_BANK_TEST_POSTGRES_URL is provided.
"""

import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from pydantic import SecretStr
import pytest
from sqlalchemy import text

from app.config import Settings
from app.db import create_db_engine, create_session_factory

POSTGRES_TEST_URL = os.getenv("FINGUARD_BANK_TEST_POSTGRES_URL")
ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"


@pytest.mark.postgres
@pytest.mark.skipif(
    not POSTGRES_TEST_URL,
    reason=(
        "Requires a running PostgreSQL instance; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL to execute."
    ),
)
def test_postgres_connectivity_select_one() -> None:
    """Verify real PostgreSQL connection and session execution via psycopg."""
    assert POSTGRES_TEST_URL is not None
    settings = Settings(database_url=SecretStr(POSTGRES_TEST_URL))
    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            result = session.execute(text("SELECT 1")).scalar_one()
            assert result == 1
    finally:
        engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(
    not POSTGRES_TEST_URL,
    reason=(
        "Requires a running PostgreSQL instance; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL to execute."
    ),
)
def test_postgres_alembic_baseline_upgrade_and_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Alembic online upgrade and downgrade against a real PostgreSQL instance."""
    assert POSTGRES_TEST_URL is not None
    monkeypatch.setenv("FINGUARD_BANK_DATABASE_URL", POSTGRES_TEST_URL)
    config = Config(str(ALEMBIC_INI_PATH))

    command.upgrade(config, "head")
    try:
        engine = create_db_engine(Settings(database_url=SecretStr(POSTGRES_TEST_URL)))
        try:
            with engine.connect() as conn:
                revision = conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
            assert revision == "0001_baseline"
        finally:
            engine.dispose()
    finally:
        command.downgrade(config, "base")
