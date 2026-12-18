"""Shared Pytest fixtures for Bank Service tests."""

from collections.abc import Generator
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import Engine, text

from app.config import Settings
from app.db import create_db_engine
from app.main import create_app
from tests.postgres_guard import (
    IsolatedPostgresTestUrls,
    resolve_test_postgres_urls,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[1] / "alembic.ini"


class PostgresDbTestHarness:
    """Session-scoped coordinator for isolated ``finguard_bank_test`` engines and schema.

    Never mutates ``FINGUARD_BANK_MIGRATION_DATABASE_URL`` in ``os.environ`` so
    ``tests/postgres_guard.py`` never misclassifies ``finguard_bank_test`` as a
    protected development database across subsequent tests. Alembic migrations
    receive an open ``Connection`` directly via ``config.attributes["connection"]``.
    """

    def __init__(self) -> None:
        self._admin_url: str | None = None
        self._migrator_url: str | None = None
        self._runtime_url: str | None = None
        self._admin_engine: Engine | None = None
        self._migrator_engine: Engine | None = None
        self._runtime_engine: Engine | None = None
        self._schema_touched: bool = False

    def make_alembic_config(self) -> Config:
        """Build a fresh Alembic Config pointing at ``services/bank/alembic.ini``."""
        return Config(str(ALEMBIC_INI_PATH))

    def resolve_head_revision(self) -> str:
        """Return the single Alembic head revision identifier."""
        scripts = ScriptDirectory.from_config(self.make_alembic_config())
        head = scripts.get_current_head()
        assert head is not None
        return head

    @property
    def admin_url(self) -> str:
        """Return validated admin URL for ``finguard_bank_test``."""
        if self._admin_url is None:
            urls = resolve_test_postgres_urls(require_admin=True)
            assert urls.admin_url is not None
            self._admin_url = urls.admin_url
        return self._admin_url

    @property
    def migrator_url(self) -> str:
        """Return validated migrator URL for ``finguard_bank_test``."""
        if self._migrator_url is None:
            urls = resolve_test_postgres_urls(require_migrator=True)
            assert urls.migrator_url is not None
            self._migrator_url = urls.migrator_url
        return self._migrator_url

    @property
    def runtime_url(self) -> str:
        """Return validated runtime URL for ``finguard_bank_test``."""
        if self._runtime_url is None:
            urls = resolve_test_postgres_urls(require_runtime=True)
            assert urls.runtime_url is not None
            self._runtime_url = urls.runtime_url
        return self._runtime_url

    @property
    def all_urls(self) -> IsolatedPostgresTestUrls:
        """Return validated admin, migrator, and runtime URLs."""
        return IsolatedPostgresTestUrls(
            admin_url=self.admin_url,
            migrator_url=self.migrator_url,
            runtime_url=self.runtime_url,
            database_name="finguard_bank_test",
        )

    @property
    def admin_engine(self) -> Engine:
        """Return a reused SQLAlchemy Engine for the PostgreSQL admin test role."""
        if self._admin_engine is None:
            self._admin_engine = create_db_engine(
                Settings(
                    database_url=SecretStr(self.admin_url),
                    db_pool_pre_ping=False,
                    _env_file=None,
                )
            )
        return self._admin_engine

    @property
    def migrator_engine(self) -> Engine:
        """Return a reused SQLAlchemy Engine for ``finguard_migrator``."""
        if self._migrator_engine is None:
            self._migrator_engine = create_db_engine(
                Settings(
                    database_url=SecretStr(self.migrator_url),
                    db_pool_pre_ping=False,
                    _env_file=None,
                )
            )
        return self._migrator_engine

    @property
    def runtime_engine(self) -> Engine:
        """Return a reused SQLAlchemy Engine for ``finguard_bank_runtime``."""
        if self._runtime_engine is None:
            self._runtime_engine = create_db_engine(
                Settings(
                    database_url=SecretStr(self.runtime_url),
                    db_pool_pre_ping=False,
                    _env_file=None,
                )
            )
        return self._runtime_engine

    def dispose_engines(self, *, include_migrator: bool = False) -> None:
        """Dispose cached SQLAlchemy engines before DDL or teardown."""
        if self._runtime_engine is not None:
            self._runtime_engine.dispose()
            self._runtime_engine = None
        if self._admin_engine is not None:
            self._admin_engine.dispose()
            self._admin_engine = None
        if include_migrator and self._migrator_engine is not None:
            self._migrator_engine.dispose()
            self._migrator_engine = None

    def current_revision(self) -> str | None:
        """Return the current Alembic revision in ``finguard_bank_test``, or ``None``."""
        with self.migrator_engine.connect() as conn:
            has_version_table = conn.execute(
                text("SELECT to_regclass('public.alembic_version') IS NOT NULL")
            ).scalar_one()
            if not has_version_table:
                return None
            return conn.execute(
                text("SELECT version_num FROM public.alembic_version")
            ).scalar_one_or_none()

    def upgrade(self, revision: str) -> None:
        """Upgrade ``finguard_bank_test`` reusing ``migrator_engine`` via Alembic connection."""
        _ = self.migrator_url
        self.dispose_engines(include_migrator=False)
        config = self.make_alembic_config()
        with self.migrator_engine.connect() as conn:
            config.attributes["connection"] = conn
            command.upgrade(config, revision)
        self._schema_touched = True

    def downgrade(self, revision: str) -> None:
        """Downgrade ``finguard_bank_test`` reusing ``migrator_engine`` via Alembic connection."""
        _ = self.migrator_url
        self.dispose_engines(include_migrator=False)
        config = self.make_alembic_config()
        with self.migrator_engine.connect() as conn:
            config.attributes["connection"] = conn
            command.downgrade(config, revision)
        self._schema_touched = True

    def prepare_clean_base(self) -> None:
        """Ensure ``finguard_bank_test`` is cleanly at ``base`` before or after migration tests."""
        if self.current_revision() is not None:
            self.downgrade("base")

    def ensure_revision(self, target: str) -> None:
        """Ensure ``finguard_bank_test`` is migrated to ``target``, reusing if already there.

        When the database is already at the exact target revision, no Alembic
        operations are executed. When it is at a different non-base revision
        (for example ``0005`` before a ``head`` test), it resets through
        ``base`` first so test data from an earlier revision never leaks across
        revision families.
        """
        resolved_target = (
            self.resolve_head_revision() if target == "head" else target
        )
        current = self.current_revision()
        if current == resolved_target:
            return
        if current is not None:
            self.downgrade("base")
        self.upgrade(resolved_target)

    def ensure_clean_head(self) -> None:
        """Ensure ``finguard_bank_test`` is at ``head`` with empty domain tables."""
        head_rev = self.resolve_head_revision()
        current = self.current_revision()
        if current == head_rev:
            with self.migrator_engine.connect() as conn:
                has_rows = conn.execute(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM public.accounts) "
                        "OR EXISTS (SELECT 1 FROM public.beneficiaries) "
                        "OR EXISTS (SELECT 1 FROM public.invoices) "
                        "OR EXISTS (SELECT 1 FROM public.transactions) "
                        "OR EXISTS (SELECT 1 FROM public.ledger_entries) "
                        "OR EXISTS (SELECT 1 FROM public.payments) "
                        "OR EXISTS (SELECT 1 FROM public.audit_events)"
                    )
                ).scalar_one()
            if not has_rows:
                return
        if current is not None:
            self.downgrade("base")
        self.upgrade(head_rev)

    def teardown(self) -> None:
        """Reset schema to ``base`` if migrated and dispose all cached engines."""
        try:
            if self._schema_touched and self._migrator_url is not None:
                self.prepare_clean_base()
        finally:
            self.dispose_engines(include_migrator=True)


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


@pytest.fixture(scope="session")
def pg_harness() -> Generator[PostgresDbTestHarness, None, None]:
    """Provide a session-scoped PostgreSQL test harness for integration/security tests."""
    harness = PostgresDbTestHarness()
    try:
        yield harness
    finally:
        harness.teardown()


@pytest.fixture
def isolated_base_postgres(
    pg_harness: PostgresDbTestHarness,
) -> Generator[PostgresDbTestHarness, None, None]:
    """Provide a clean ``base`` database for destructive migration lifecycle tests."""
    pg_harness.prepare_clean_base()
    try:
        yield pg_harness
    finally:
        pg_harness.prepare_clean_base()


@pytest.fixture
def migrated_head_postgres(
    pg_harness: PostgresDbTestHarness,
) -> IsolatedPostgresTestUrls:
    """Ensure ``finguard_bank_test`` is at ``head``, reusing the schema when safe."""
    pg_harness.ensure_revision("head")
    return pg_harness.all_urls


@pytest.fixture
def clean_head_postgres(
    pg_harness: PostgresDbTestHarness,
) -> IsolatedPostgresTestUrls:
    """Ensure ``finguard_bank_test`` is at ``head`` with empty domain tables."""
    pg_harness.ensure_clean_head()
    return pg_harness.all_urls
