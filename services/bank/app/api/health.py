"""Health check endpoint for the FinGuard Bank Service."""

from datetime import datetime

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app.clock import utc_now

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """Public health status payload without internal config or secrets."""

    status: str
    service: str
    timestamp: datetime


@router.get("/health", response_model=HealthResponse)
def read_health(request: Request) -> HealthResponse:
    """Return minimal service liveness status."""
    settings = request.app.state.settings
    return HealthResponse(
        status="ok",
        service=settings.service_name,
        timestamp=utc_now(),
    )
