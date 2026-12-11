"""Unit tests for fail-closed PostgreSQL integration-test database isolation."""

import inspect
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from tests.integration import test_db_postgres
from tests.postgres_guard import (
    DEDICATED_TEST_DATABASE_NAME,
    PROTECTED_DEV_DATABASE_NAME,
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    UnsafeTestDatabaseError,
    resolve_test_postgres_urls,
    validate_test_postgres_url,
)

REPO_ROOT = Path(__file__).resolve().parents[4]


def test_dedicated_test_database_urls_are_accepted() -> None:
    """Valid PostgreSQL URLs targeting finguard_bank_test pass fail-closed checks."""
    env = {
        "FINGUARD_DB_NAME": "finguard_bank",
        "FINGUARD_BANK_DATABASE_URL": "postgresql+psycopg://finguard_bank_runtime:pw@localhost:5432/finguard_bank",
        "FINGUARD_BANK_MIGRATION_DATABASE_URL": "postgresql+psycopg://finguard_migrator:pw@localhost:5432/finguard_bank",
        TEST_POSTGRES_URL_ENV: "postgresql+psycopg://postgres:pw@localhost:5432/finguard_bank_test",
        TEST_MIGRATOR_URL_ENV: "postgresql+psycopg://finguard_migrator:pw@localhost:5432/finguard_bank_test",
        TEST_RUNTIME_URL_ENV: "postgresql+psycopg://finguard_bank_runtime:pw@localhost:5432/finguard_bank_test",
    }

    resolved = resolve_test_postgres_urls(
        require_admin=True,
        require_migrator=True,
        require_runtime=True,
        env=env,
    )

    assert resolved.database_name == DEDICATED_TEST_DATABASE_NAME
    assert make_url(resolved.admin_url or "").database == "finguard_bank_test"
    assert make_url(resolved.migrator_url or "").database == "finguard_bank_test"
    assert make_url(resolved.runtime_url or "").database == "finguard_bank_test"


@pytest.mark.parametrize(
    "bad_db_name",
    ["finguard_bank", "FINGUARD_BANK", "finguard_bank_other", "postgres"],
)
def test_test_migrator_url_targeting_finguard_bank_or_wrong_db_rejected(
    bad_db_name: str,
) -> None:
    """Test migrator URLs targeting finguard_bank or any non-test DB must fail closed."""
    url = f"postgresql+psycopg://finguard_migrator:top-secret@localhost:5432/{bad_db_name}"

    with pytest.raises(UnsafeTestDatabaseError) as exc_info:
        validate_test_postgres_url(
            url,
            env_var_name=TEST_MIGRATOR_URL_ENV,
            env={},
        )

    assert "top-secret" not in str(exc_info.value)
    assert DEDICATED_TEST_DATABASE_NAME in str(exc_info.value)


def test_test_url_matching_configured_development_database_is_rejected() -> None:
    """Even with a custom dev DB name, matching test URLs are rejected."""
    env = {
        "FINGUARD_DB_NAME": "custom_dev_bank",
        "FINGUARD_BANK_DATABASE_URL": "postgresql+psycopg://rt:pw@localhost:5432/custom_dev_bank",
        "FINGUARD_BANK_MIGRATION_DATABASE_URL": "postgresql+psycopg://mig:pw@localhost:5432/custom_dev_bank",
        TEST_MIGRATOR_URL_ENV: "postgresql+psycopg://mig:pw@localhost:5432/custom_dev_bank",
    }

    with pytest.raises(UnsafeTestDatabaseError, match="protected development database"):
        resolve_test_postgres_urls(require_migrator=True, env=env)


def test_optional_misconfigured_test_url_also_fails_closed() -> None:
    """If admin/runtime test URL points to finguard_bank, migrator resolution still fails."""
    env = {
        TEST_MIGRATOR_URL_ENV: "postgresql+psycopg://finguard_migrator:pw@localhost:5432/finguard_bank_test",
        TEST_RUNTIME_URL_ENV: "postgresql+psycopg://finguard_bank_runtime:pw@localhost:5432/finguard_bank",
    }

    with pytest.raises(UnsafeTestDatabaseError, match=PROTECTED_DEV_DATABASE_NAME):
        resolve_test_postgres_urls(require_migrator=True, env=env)


@pytest.mark.parametrize("missing_value", [None, "", "   "])
def test_missing_or_blank_test_database_config_is_rejected(
    missing_value: str | None,
) -> None:
    """Missing or blank test DB configuration must fail closed without dev fallback."""
    env: dict[str, str] = {}
    if missing_value is not None:
        env[TEST_MIGRATOR_URL_ENV] = missing_value

    with pytest.raises(UnsafeTestDatabaseError):
        resolve_test_postgres_urls(require_migrator=True, env=env)


@pytest.mark.parametrize(
    "invalid_url",
    [
        "://not-a-valid-url",
        "postgresql+psycopg://user:secret-password-123@localhost:notaport/finguard_bank_test",
        "sqlite+pysqlite:///:memory:",
        "postgresql+psycopg://finguard_migrator:secret-password-123@localhost:5432",
        "postgresql+psycopg://finguard_migrator:secret-password-123@localhost:5432/",
    ],
)
def test_invalid_or_non_postgres_urls_rejected_without_leaking_secrets(
    invalid_url: str,
) -> None:
    """Malformed, non-PostgreSQL, or DB-less URLs fail closed and mask passwords."""
    with pytest.raises(UnsafeTestDatabaseError) as exc_info:
        validate_test_postgres_url(
            invalid_url,
            env_var_name=TEST_MIGRATOR_URL_ENV,
            env={},
        )

    assert "secret-password-123" not in str(exc_info.value)


def test_postgres_migration_tests_depend_on_isolated_migrator_fixture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Destructive Postgres migration tests require the guarded fixture and never run if unsafe."""
    for test_fn in (
        test_db_postgres.test_postgres_alembic_baseline_upgrade_and_downgrade,
        test_db_postgres.test_postgres_alembic_stage2_upgrade_schema_inspection_and_downgrade,
    ):
        sig = inspect.signature(test_fn)
        assert "postgres_test_migrator_url" in sig.parameters

    monkeypatch.setenv(
        TEST_MIGRATOR_URL_ENV,
        "postgresql+psycopg://finguard_migrator:pw@localhost:5432/finguard_bank",
    )
    with pytest.raises(UnsafeTestDatabaseError, match="finguard_bank"):
        resolve_test_postgres_urls(require_migrator=True)


def test_env_example_separates_development_and_test_databases() -> None:
    """Repository .env.example must separate finguard_bank (dev) from finguard_bank_test."""
    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    parsed: dict[str, str] = {}
    for line in env_example.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        parsed[key.strip()] = value.strip()

    assert parsed["FINGUARD_DB_NAME"] == PROTECTED_DEV_DATABASE_NAME
    assert parsed["FINGUARD_TEST_DB_NAME"] == DEDICATED_TEST_DATABASE_NAME
    assert make_url(parsed["FINGUARD_BANK_DATABASE_URL"]).database == PROTECTED_DEV_DATABASE_NAME
    assert (
        make_url(parsed["FINGUARD_BANK_MIGRATION_DATABASE_URL"]).database
        == PROTECTED_DEV_DATABASE_NAME
    )

    for test_key in (TEST_POSTGRES_URL_ENV, TEST_MIGRATOR_URL_ENV, TEST_RUNTIME_URL_ENV):
        assert make_url(parsed[test_key]).database == DEDICATED_TEST_DATABASE_NAME
