"""FastAPI application entrypoint for the FinGuard Bank Service."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.health import router as health_router
from app.config import Settings, get_settings
from app.db import create_db_engine, create_session_factory
from app.db_security import verify_runtime_database_privileges


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Verify runtime DB privileges on startup when a database URL is configured."""
    active_settings: Settings = application.state.settings
    if active_settings.database_url is None:
        yield
        return

    engine = getattr(application.state, "db_engine", None)
    owns_engine = engine is None
    if engine is None:
        engine = create_db_engine(active_settings)
        application.state.db_engine = engine
        application.state.session_factory = create_session_factory(engine)

    try:
        verify_runtime_database_privileges(engine)
    except Exception:
        if owns_engine:
            engine.dispose()
            application.state.db_engine = None
            application.state.session_factory = None
        raise

    try:
        yield
    finally:
        if owns_engine:
            engine.dispose()
            application.state.db_engine = None
            application.state.session_factory = None


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Bank Service FastAPI application.

    No database connections are opened during ``create_app()``; when a runtime
    database URL is configured, privilege verification runs in app lifespan
    startup before requests are served.
    """
    active_settings = settings if settings is not None else get_settings()

    application = FastAPI(
        title=active_settings.service_name,
        version=active_settings.service_version,
        debug=active_settings.debug,
        lifespan=_lifespan,
    )
    # Attach settings to app.state so handlers and tests avoid global state.
    application.state.settings = active_settings
    application.include_router(health_router)
    return application


app = create_app()
