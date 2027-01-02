"""Unit tests for the Stage 5A-5E Agent Service FastAPI lifecycle."""

from __future__ import annotations

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr

from app.auth import CallerAuthVerifier
from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import (
    GEMINI_PROVIDER_NAME,
    GeminiToolSelectionModel,
    MockToolSelectionModel,
    ToolSelectionModel,
)
from app.main import create_app
from app.persistence import WorkflowStore
from app.tools import APPROVED_BANKING_TOOL_NAMES, ToolExecutor, ToolRegistry
from app.tracing import TraceStore
from app.workflow import AgentWorkflow
from tests.conftest import TEST_BANK_API_TOKEN, TEST_BANK_BASE_URL


def test_app_initializes_bank_client_serves_health_and_closes_cleanly(
    agent_settings: AgentSettings,
) -> None:
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    application = create_app(settings=agent_settings, transport=transport)
    assert application.state.bank_client is None
    assert application.state.tool_registry is None
    assert application.state.tool_executor is None
    assert application.state.caller_auth is None
    assert application.state.workflow_store is None
    assert application.state.trace_store is None
    assert application.state.llm_model is None
    assert application.state.workflow is None

    with TestClient(application) as client:
        bank_client = application.state.bank_client
        tool_registry = application.state.tool_registry
        tool_executor = application.state.tool_executor
        caller_auth = application.state.caller_auth
        workflow_store = application.state.workflow_store
        trace_store = application.state.trace_store
        llm_model = application.state.llm_model
        workflow = application.state.workflow
        assert isinstance(bank_client, BankApiClient)
        assert bank_client.is_closed is False
        assert isinstance(tool_registry, ToolRegistry)
        assert tool_registry.is_sealed is True
        assert set(tool_registry.list_names()) == APPROVED_BANKING_TOOL_NAMES
        assert isinstance(tool_executor, ToolExecutor)
        assert isinstance(caller_auth, CallerAuthVerifier)
        assert isinstance(workflow_store, WorkflowStore)
        assert workflow_store.is_closed is False
        assert isinstance(trace_store, TraceStore)
        assert trace_store.is_closed is False
        assert isinstance(llm_model, ToolSelectionModel)
        assert isinstance(workflow, AgentWorkflow)

        response = client.get("/health")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "ok"
        assert body["service"] == agent_settings.service_name
        assert "timestamp" in body
        assert TEST_BANK_API_TOKEN not in response.text
        assert TEST_BANK_BASE_URL not in response.text

    assert bank_client.is_closed is True
    assert workflow_store.is_closed is True
    assert trace_store.is_closed is True
    assert application.state.bank_client is None
    assert application.state.tool_registry is None
    assert application.state.tool_executor is None
    assert application.state.caller_auth is None
    assert application.state.workflow_store is None
    assert application.state.trace_store is None
    assert application.state.llm_model is None
    assert application.state.workflow is None


def test_app_selects_mock_by_default_and_gemini_when_explicitly_configured() -> None:
    mock_settings = AgentSettings(
        environment="test",
        bank_api_base_url=TEST_BANK_BASE_URL,
        bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
        llm_provider="mock",
        _env_file=None,  # type: ignore[call-arg]
    )
    mock_app = create_app(
        settings=mock_settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    with TestClient(mock_app):
        assert isinstance(mock_app.state.llm_model, MockToolSelectionModel)

    fake_key = "fake-gemini-lifecycle-key-0123456789"
    gemini_settings = AgentSettings(
        environment="test",
        bank_api_base_url=TEST_BANK_BASE_URL,
        bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
        llm_provider="gemini",
        gemini_api_key=SecretStr(fake_key),
        gemini_model="gemini-3.5-flash-lite",
        _env_file=None,  # type: ignore[call-arg]
    )
    gemini_app = create_app(
        settings=gemini_settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    with TestClient(gemini_app) as client:
        assert isinstance(gemini_app.state.llm_model, GeminiToolSelectionModel)
        assert gemini_app.state.llm_model.provider_name == GEMINI_PROVIDER_NAME
        health = client.get("/health")
        assert health.status_code == 200
        assert fake_key not in health.text
        assert TEST_BANK_API_TOKEN not in health.text
