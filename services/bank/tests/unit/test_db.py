"""Unit tests for SQLAlchemy engine, session factory, and request session lifecycle.

These unit tests must NOT require a running PostgreSQL instance.
"""

import importlib

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session
from sqlalchemy.pool import QueuePool

from app.config import Settings
from app.db import (
    create_db_engine,
    create_migration_engine,
    create_session_factory,
    get_db,
)
from app.main import create_app


def test_create_db_engine_requires_database_url() -> None:
    """create_db_engine() should fail clearly when database_url is missing."""
    settings = Settings(database_url=None)

    with pytest.raises(ValueError, match="FINGUARD_BANK_DATABASE_URL"):
        create_db_engine(settings)


def test_create_migration_engine_requires_migration_url_without_fallback() -> None:
    """create_migration_engine() must fail rather than falling back to runtime URL."""
    settings = Settings(
        database_url=SecretStr(
            "postgresql+psycopg://finguard_bank_runtime:secret@localhost:5432/finguard_bank"
        ),
        migration_database_url=None,
    )

    with pytest.raises(ValueError, match="FINGUARD_BANK_MIGRATION_DATABASE_URL"):
        create_migration_engine(settings)


def test_create_db_engine_configures_postgresql_pool_without_connecting() -> None:
    """PostgreSQL Engine creation should configure pooling without a live DB."""
    settings = Settings(
        database_url=SecretStr(
            "postgresql+psycopg://bank_user:test-secret@localhost:5432/finguard"
        ),
        db_pool_size=6,
        db_max_overflow=3,
        db_pool_timeout=20,
        db_pool_recycle=1200,
        db_pool_pre_ping=True,
        db_echo=False,
    )

    engine = create_db_engine(settings)
    try:
        assert engine.dialect.name == "postgresql"
        assert engine.driver == "psycopg"
        assert engine.echo is False
        assert isinstance(engine.pool, QueuePool)
        assert engine.pool.size() == 6
    finally:
        engine.dispose()


def test_create_session_factory_and_sqlite_query_execution() -> None:
    """Session factory should bind cleanly and execute queries against SQLite in-memory."""
    settings = Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"))
    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)

    try:
        assert session_factory.kw["bind"] is engine
        assert session_factory.kw["autoflush"] is False
        assert session_factory.kw["expire_on_commit"] is False

        with session_factory() as session:
            assert isinstance(session, Session)
            assert session.get_bind() is engine
            result = session.execute(text("SELECT 1")).scalar_one()
            assert result == 1
    finally:
        engine.dispose()


def test_get_db_dependency_reuses_pool_and_closes_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_db() should lazily initialize app.state, yield a Session, and close it."""
    close_calls = 0
    original_close = Session.close

    def tracked_close(self: Session) -> None:
        nonlocal close_calls
        close_calls += 1
        original_close(self)

    monkeypatch.setattr(Session, "close", tracked_close)

    test_app = FastAPI()
    test_app.state.settings = Settings(
        database_url=SecretStr("sqlite+pysqlite:///:memory:")
    )

    @test_app.get("/db-check")
    def db_check(db: Session = Depends(get_db)) -> dict[str, int]:
        value = db.execute(text("SELECT 1")).scalar_one()
        return {"value": value}

    with TestClient(test_app) as client:
        first_response = client.get("/db-check")
        first_factory = test_app.state.session_factory
        second_response = client.get("/db-check")
        second_factory = test_app.state.session_factory

    try:
        assert first_response.status_code == 200
        assert first_response.json() == {"value": 1}
        assert second_response.status_code == 200
        assert first_factory is second_factory
        assert close_calls == 2
    finally:
        test_app.state.db_engine.dispose()


def test_get_db_dependency_rolls_back_and_closes_on_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_db() must roll back and close the session when a handler raises."""
    rollback_calls = 0
    close_calls = 0
    original_rollback = Session.rollback
    original_close = Session.close

    def tracked_rollback(self: Session) -> None:
        nonlocal rollback_calls
        rollback_calls += 1
        original_rollback(self)

    def tracked_close(self: Session) -> None:
        nonlocal close_calls
        close_calls += 1
        original_close(self)

    monkeypatch.setattr(Session, "rollback", tracked_rollback)
    monkeypatch.setattr(Session, "close", tracked_close)

    test_app = FastAPI()
    test_app.state.settings = Settings(
        database_url=SecretStr("sqlite+pysqlite:///:memory:")
    )

    @test_app.get("/db-fail")
    def db_fail(db: Session = Depends(get_db)) -> dict[str, str]:
        db.execute(text("SELECT 1"))
        raise RuntimeError("simulated handler error")

    with TestClient(test_app, raise_server_exceptions=False) as client:
        response = client.get("/db-fail")

    try:
        assert response.status_code == 500
        assert rollback_calls >= 1
        assert close_calls == 1
    finally:
        test_app.state.db_engine.dispose()


def test_application_import_and_health_do_not_require_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Importing app.main and calling /health must work without database settings."""
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)

    import app.main as main_module

    reloaded_main = importlib.reload(main_module)
    isolated_app = create_app(Settings(environment="test", database_url=None))

    assert reloaded_main.app is not None
    with TestClient(isolated_app) as client:
        response = client.get("/health")
    assert response.status_code == 200
