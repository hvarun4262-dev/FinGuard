"""Unit tests for the minimal Stage 5A/5B Agent Service FastAPI lifecycle."""

from __future__ import annotations

from fastapi.testclient import TestClient
import httpx

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.main import create_app
from app.tools import APPROVED_BANKING_TOOL_NAMES, ToolExecutor, ToolRegistry
from tests.conftest import TEST_BANK_API_TOKEN, TEST_BANK_BASE_URL


def test_app_initializes_bank_client_serves_health_and_closes_cleanly(
    agent_settings: AgentSettings,
) -> None:
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    application = create_app(settings=agent_settings, transport=transport)
    assert application.state.bank_client is None
    assert application.state.tool_registry is None
    assert application.state.tool_executor is None

    with TestClient(application) as client:
        bank_client = application.state.bank_client
        tool_registry = application.state.tool_registry
        tool_executor = application.state.tool_executor
        assert isinstance(bank_client, BankApiClient)
        assert bank_client.is_closed is False
        assert isinstance(tool_registry, ToolRegistry)
        assert tool_registry.is_sealed is True
        assert set(tool_registry.list_names()) == APPROVED_BANKING_TOOL_NAMES
        assert isinstance(tool_executor, ToolExecutor)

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
    assert application.state.tool_registry is None
    assert application.state.tool_executor is None
