"""FastAPI application entrypoint for the FinGuard Bank Service."""

from fastapi import FastAPI

from app.api.health import router as health_router
from app.config import Settings, get_settings


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Bank Service FastAPI application.

    No database connections or external services are initialized here, so the
    application can be imported and tested in isolation.
    """
    active_settings = settings if settings is not None else get_settings()

    application = FastAPI(
        title=active_settings.service_name,
        version=active_settings.service_version,
        debug=active_settings.debug,
    )
    # Attach settings to app.state so handlers and tests avoid global state.
    application.state.settings = active_settings
    application.include_router(health_router)
    return application


app = create_app()
