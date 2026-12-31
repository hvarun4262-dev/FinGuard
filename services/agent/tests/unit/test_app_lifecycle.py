"""Unit tests for the minimal Stage 5A Agent Service FastAPI lifecycle."""

from __future__ import annotations

from fastapi.testclient import TestClient
import httpx

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.main import create_app
from tests.conftest import TEST_BANK_API_TOKEN, TEST_BANK_BASE_URL


def test_app_initializes_bank_client_serves_health_and_closes_cleanly(
    agent_settings: AgentSettings,
) -> None:
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    application = create_app(settings=agent_settings, transport=transport)
    assert application.state.bank_client is None

    with TestClient(application) as client:
        bank_client = application.state.bank_client
        assert isinstance(bank_client, BankApiClient)
        assert bank_client.is_closed is False

        response = client.get("/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["service"] == agent_settings.service_name
        assert "timestamp" in body
        assert TEST_BANK_API_TOKEN not in response.text
        assert TEST_BANK_BASE_URL not in response.text

    assert bank_client.is_closed is True
    assert application.state.bank_client is None
