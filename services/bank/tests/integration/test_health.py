"""Integration tests for Bank Service initialization and GET /health."""

from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_create_app_initializes_without_database() -> None:
    """create_app() should wire metadata, settings, and /health without DB access."""
    custom_settings = Settings(
        service_name="FinGuard Bank Isolated",
        service_version="0.1.0",
        environment="test",
    )

    application = create_app(settings=custom_settings)
    openapi_paths = application.openapi()["paths"]

    assert application.title == "FinGuard Bank Isolated"
    assert application.state.settings.environment == "test"
    assert "/health" in openapi_paths
    assert "get" in openapi_paths["/health"]
    assert application.url_path_for("read_health") == "/health"


def test_health_endpoint_returns_expected_payload(client: TestClient) -> None:
    """GET /health should return HTTP 200 with status, service, and UTC timestamp."""
    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "FinGuard Bank Service"

    # Normalize trailing 'Z' for compatibility across Python 3.10+ fromisoformat.
    parsed_timestamp = datetime.fromisoformat(
        payload["timestamp"].replace("Z", "+00:00")
    )
    assert parsed_timestamp.tzinfo is not None
    assert parsed_timestamp.utcoffset() == timedelta(0)


def test_health_endpoint_does_not_expose_internal_config() -> None:
    """GET /health must not expose environment, debug, or log-level settings."""
    sensitive_settings = Settings(
        environment="test",
        debug=True,
        log_level="DEBUG",
    )
    application = create_app(settings=sensitive_settings)

    with TestClient(application) as local_client:
        response = local_client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert set(payload.keys()) == {"status", "service", "timestamp"}
