"""Fail-closed safety guard isolating live PostgreSQL tests from development DBs.

Destructive PostgreSQL integration tests (such as Alembic ``upgrade`` and
``downgrade`` to ``base``) must run exclusively against the dedicated disposable
test database (``finguard_bank_test``) and must fail closed if configured to
target ``finguard_bank`` or any configured development database.
"""

from collections.abc import Mapping
from dataclasses import dataclass
import os

from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

PROTECTED_DEV_DATABASE_NAME: str = "finguard_bank"
DEDICATED_TEST_DATABASE_NAME: str = "finguard_bank_test"

TEST_POSTGRES_URL_ENV: str = "FINGUARD_BANK_TEST_POSTGRES_URL"
TEST_MIGRATOR_URL_ENV: str = "FINGUARD_BANK_TEST_MIGRATOR_URL"
TEST_RUNTIME_URL_ENV: str = "FINGUARD_BANK_TEST_RUNTIME_URL"

_DEV_URL_ENV_VARS: tuple[str, ...] = (
    "FINGUARD_BANK_DATABASE_URL",
    "FINGUARD_BANK_MIGRATION_DATABASE_URL",
)
_DEV_NAME_ENV_VAR: str = "FINGUARD_DB_NAME"


class UnsafeTestDatabaseError(RuntimeError):
    """Raised when PostgreSQL test configuration is missing, invalid, or unsafe."""


@dataclass(frozen=True, slots=True)
class IsolatedPostgresTestUrls:
    """Validated PostgreSQL test URLs guaranteed to target the disposable test DB."""

    admin_url: str | None
    migrator_url: str | None
    runtime_url: str | None
    database_name: str


def _parse_url_safely(raw_url: str, *, env_var_name: str) -> URL:
    """Parse a SQLAlchemy URL without leaking credentials in error messages."""
    try:
        return make_url(raw_url)
    except (ArgumentError, ValueError):
        raise UnsafeTestDatabaseError(
            f"{env_var_name} is not a valid SQLAlchemy database URL."
        ) from None


def collect_protected_database_names(
    env: Mapping[str, str] | None = None,
) -> frozenset[str]:
    """Return lowercase database names that PostgreSQL tests must never target."""
    source = os.environ if env is None else env
    protected: set[str] = {PROTECTED_DEV_DATABASE_NAME}

    configured_dev_name = source.get(_DEV_NAME_ENV_VAR)
    if configured_dev_name is not None and configured_dev_name.strip():
        protected.add(configured_dev_name.strip().lower())

    for dev_var in _DEV_URL_ENV_VARS:
        raw_dev_url = source.get(dev_var)
        if raw_dev_url is None or not raw_dev_url.strip():
            continue
        parsed_dev = _parse_url_safely(raw_dev_url.strip(), env_var_name=dev_var)
        if parsed_dev.database and parsed_dev.database.strip():
            protected.add(parsed_dev.database.strip().lower())

    return frozenset(protected)


def validate_test_postgres_url(
    raw_url: str | None,
    *,
    env_var_name: str,
    env: Mapping[str, str] | None = None,
    expected_database: str = DEDICATED_TEST_DATABASE_NAME,
) -> str:
    """Validate that a PostgreSQL test URL targets the dedicated disposable test DB.

    Fails closed on missing/blank values, invalid URLs, non-PostgreSQL backends,
    missing database names, ``finguard_bank``, or any database matching the
    configured development environment.
    """
    if raw_url is None or not isinstance(raw_url, str) or not raw_url.strip():
        raise UnsafeTestDatabaseError(
            f"{env_var_name} is missing or empty; set it to the dedicated "
            f"disposable test database '{expected_database}'."
        )

    cleaned_url = raw_url.strip()
    parsed = _parse_url_safely(cleaned_url, env_var_name=env_var_name)

    if parsed.get_backend_name() != "postgresql":
        raise UnsafeTestDatabaseError(
            f"{env_var_name} must use a PostgreSQL backend, got "
            f"{parsed.get_backend_name()!r}."
        )

    if not parsed.database or not parsed.database.strip():
        raise UnsafeTestDatabaseError(
            f"{env_var_name} must specify a PostgreSQL database name "
            f"('{expected_database}')."
        )

    db_name = parsed.database.strip()
    protected_names = collect_protected_database_names(env)
    if db_name.lower() in protected_names:
        raise UnsafeTestDatabaseError(
            f"Refusing to run PostgreSQL integration tests: {env_var_name} targets "
            f"protected development database '{db_name}' instead of '{expected_database}'."
        )

    if db_name != expected_database:
        raise UnsafeTestDatabaseError(
            f"Refusing to run PostgreSQL integration tests: {env_var_name} targets "
            f"'{db_name}', but dedicated test database '{expected_database}' is required."
        )

    return cleaned_url


def resolve_test_postgres_urls(
    *,
    require_admin: bool = False,
    require_migrator: bool = False,
    require_runtime: bool = False,
    env: Mapping[str, str] | None = None,
    expected_database: str = DEDICATED_TEST_DATABASE_NAME,
) -> IsolatedPostgresTestUrls:
    """Resolve and validate configured PostgreSQL test URLs fail-closed."""
    source = os.environ if env is None else env

    def _resolve_one(var_name: str, required: bool) -> str | None:
        raw_value = source.get(var_name)
        if raw_value is None:
            if required:
                raise UnsafeTestDatabaseError(
                    f"{var_name} is not set; configure it for dedicated test "
                    f"database '{expected_database}'."
                )
            return None
        return validate_test_postgres_url(
            raw_value,
            env_var_name=var_name,
            env=source,
            expected_database=expected_database,
        )

    admin_url = _resolve_one(TEST_POSTGRES_URL_ENV, require_admin)
    migrator_url = _resolve_one(TEST_MIGRATOR_URL_ENV, require_migrator)
    runtime_url = _resolve_one(TEST_RUNTIME_URL_ENV, require_runtime)

    return IsolatedPostgresTestUrls(
        admin_url=admin_url,
        migrator_url=migrator_url,
        runtime_url=runtime_url,
        database_name=expected_database,
    )
