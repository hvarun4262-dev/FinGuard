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

from app.config import Settings, get_settings
from app.db import create_db_engine, create_migration_engine, create_session_factory

POSTGRES_TEST_URL = os.getenv("FINGUARD_BANK_TEST_POSTGRES_URL")
POSTGRES_MIGRATOR_URL = os.getenv("FINGUARD_BANK_TEST_MIGRATOR_URL")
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
    not POSTGRES_MIGRATOR_URL,
    reason=(
        "Requires a running PostgreSQL instance with initialized migrator role; set "
        "FINGUARD_BANK_TEST_MIGRATOR_URL to execute."
    ),
)
def test_postgres_alembic_baseline_upgrade_and_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Alembic runs as finguard_migrator and creates migrator-owned alembic_version."""
    assert POSTGRES_MIGRATOR_URL is not None
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)
    monkeypatch.setenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", POSTGRES_MIGRATOR_URL)

    # Verify the authenticated migration connection identity before running Alembic.
    migration_engine = create_migration_engine(get_settings())
    try:
        with migration_engine.connect() as conn:
            identity = conn.execute(
                text("SELECT current_user AS current_user, session_user AS session_user")
            ).mappings().one()
        assert identity["current_user"] == "finguard_migrator"
        assert identity["session_user"] == "finguard_migrator"
    finally:
        migration_engine.dispose()

    config = Config(str(ALEMBIC_INI_PATH))

    command.upgrade(config, "head")
    try:
        engine = create_migration_engine(get_settings())
        try:
            with engine.connect() as conn:
                revision = conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                alembic_owner = conn.execute(
                    text(
                        "SELECT tableowner FROM pg_tables "
                        "WHERE schemaname = 'public' AND tablename = 'alembic_version'"
                    )
                ).scalar_one()

            assert revision == "0001_baseline"
            assert alembic_owner == "finguard_migrator"
        finally:
            engine.dispose()
    finally:
        command.downgrade(config, "base")
