"""Live PostgreSQL integration tests (skipped unless explicitly configured).

These tests verify actual network/driver connectivity against a running
PostgreSQL instance when FINGUARD_BANK_TEST_POSTGRES_URL is provided.
"""

import os

from pydantic import SecretStr
import pytest
from sqlalchemy import text

from app.config import Settings
from app.db import create_db_engine, create_session_factory

POSTGRES_TEST_URL = os.getenv("FINGUARD_BANK_TEST_POSTGRES_URL")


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
