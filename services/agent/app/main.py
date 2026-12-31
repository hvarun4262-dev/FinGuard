"""Minimal FastAPI entrypoint for the FinGuard Agent Service (Stage 5A).

Validates Agent configuration, initializes the restricted Bank API client with
the scoped ``BANK_API_TOKEN``, exposes ``GET /health``, and shuts down HTTP
resources cleanly. Contains zero LLM, LangGraph, database, or signing logic.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
import httpx
from pydantic import BaseModel

from app.bank_client.client import BankApiClient
from app.config import AgentSettings, get_settings


class HealthResponse(BaseModel):
    """Minimal liveness response without credentials or upstream URLs."""

    status: str
    service: str
    timestamp: datetime


def create_app(
    settings: AgentSettings | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    """Create and configure the isolated Stage 5A Agent Service FastAPI app.

    Run via ``uvicorn app.main:create_app --factory`` so configuration is
    validated fail-closed at startup while module imports stay side-effect free.
    """
    active_settings = settings if settings is not None else get_settings()

    @asynccontextmanager
    async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
        client = BankApiClient(active_settings, transport=transport)
        application.state.bank_client = client
        try:
            yield
        finally:
            client.close()
            application.state.bank_client = None

    application = FastAPI(
        title=active_settings.service_name,
        version=active_settings.service_version,
        debug=active_settings.debug,
        lifespan=_lifespan,
    )
    application.state.settings = active_settings
    application.state.bank_client = None

    @application.get("/health", response_model=HealthResponse, tags=["health"])
    def read_health(request: Request) -> HealthResponse:
        cfg: AgentSettings = request.app.state.settings
        return HealthResponse(
            status="ok",
            service=cfg.service_name,
            timestamp=datetime.now(timezone.utc),
        )

    return application
