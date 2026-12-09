"""Database engine and session management for the FinGuard Bank Service.

Database initialization is kept separate from FastAPI app creation so the
application can be imported and tested without a live PostgreSQL instance.
"""

from collections.abc import Generator
import threading
from typing import Any

from fastapi import Request
from sqlalchemy import Engine, MetaData, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import Settings, get_settings

# Deterministic constraint names make future Alembic migrations predictable
# and clean to review or downgrade across PostgreSQL and SQLite.
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Shared declarative base holding SQLAlchemy MetaData for Bank Service models.

    Domain ORM models in ``app.models`` inherit from this Base so all mapped
    tables, naming conventions, and ordinary constraints live on one MetaData.
    """

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


_engine_init_lock = threading.Lock()


def _create_engine_from_url(database_url: str, settings: Settings) -> Engine:
    """Build a SQLAlchemy Engine for a specific database URL without connecting."""
    parsed_url = make_url(database_url)

    engine_kwargs: dict[str, Any] = {
        "echo": settings.db_echo,
        "pool_pre_ping": settings.db_pool_pre_ping,
    }

    if parsed_url.get_backend_name() == "sqlite":
        # SQLite uses SingletonThreadPool/StaticPool, which do not accept QueuePool
        # sizing arguments. StaticPool keeps in-memory test DBs usable across threads.
        engine_kwargs["connect_args"] = {"check_same_thread": False}
        if parsed_url.database in (None, "", ":memory:"):
            engine_kwargs["poolclass"] = StaticPool
    else:
        engine_kwargs.update(
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_timeout=settings.db_pool_timeout,
            pool_recycle=settings.db_pool_recycle,
        )

    return create_engine(database_url, **engine_kwargs)


def create_db_engine(settings: Settings) -> Engine:
    """Create the runtime SQLAlchemy Engine from ``settings.database_url``.

    Raises ValueError if ``FINGUARD_BANK_DATABASE_URL`` is not configured.
    """
    if settings.database_url is None:
        raise ValueError(
            "Database URL is not configured. Set FINGUARD_BANK_DATABASE_URL."
        )
    return _create_engine_from_url(settings.database_url.get_secret_value(), settings)


def create_migration_engine(settings: Settings) -> Engine:
    """Create the Alembic migration Engine strictly from ``migration_database_url``.

    Never falls back to the runtime or administrator URL.
    """
    if settings.migration_database_url is None:
        raise ValueError(
            "Migration database URL is not configured. "
            "Set FINGUARD_BANK_MIGRATION_DATABASE_URL."
        )
    return _create_engine_from_url(
        settings.migration_database_url.get_secret_value(),
        settings,
    )


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Build a SQLAlchemy session factory bound to the given Engine."""
    return sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a request-scoped SQLAlchemy Session for FastAPI dependencies.

    The Engine and session factory are lazily created once per FastAPI app
    instance on first use rather than at module import time.
    """
    session_factory: sessionmaker[Session] | None = getattr(
        request.app.state, "session_factory", None
    )
    if session_factory is None:
        with _engine_init_lock:
            session_factory = getattr(request.app.state, "session_factory", None)
            if session_factory is None:
                settings = (
                    getattr(request.app.state, "settings", None)
                    or get_settings()
                )
                engine = create_db_engine(settings)
                session_factory = create_session_factory(engine)
                request.app.state.db_engine = engine
                request.app.state.session_factory = session_factory

    session = session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
