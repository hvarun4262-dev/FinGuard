"""Alembic migration environment for the FinGuard Bank Service.

Migration execution stays completely separate from FastAPI application startup,
while reusing ``app.config.get_settings`` and ``app.db`` so database credentials
are never hardcoded in ``alembic.ini``.
"""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection

from app.config import Settings, get_settings
from app.db import Base, create_migration_engine
import app.models  # noqa: F401 - register domain ORM models onto Base.metadata

config = context.config

# Configure logging from alembic.ini without disabling existing app/test loggers.
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# SQLAlchemy MetaData inspected by Alembic for future schema autogeneration.
target_metadata = Base.metadata


def _get_database_url(settings: Settings) -> str:
    """Return the migration database URL without placing secrets into ConfigParser."""
    if settings.migration_database_url is None:
        raise ValueError(
            "Migration database URL is not configured. "
            "Set FINGUARD_BANK_MIGRATION_DATABASE_URL."
        )
    return settings.migration_database_url.get_secret_value()


def _run_migrations_with_connection(connection: Connection) -> None:
    """Configure Alembic context on an active connection and run migrations."""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode to emit SQL without a live DB connection."""
    url = _get_database_url(get_settings())
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        output_buffer=config.output_buffer,
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using an existing or newly built Engine."""
    provided_connection = config.attributes.get("connection")
    if provided_connection is not None:
        _run_migrations_with_connection(provided_connection)
        return

    engine = create_migration_engine(get_settings())
    try:
        with engine.connect() as connection:
            _run_migrations_with_connection(connection)
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
