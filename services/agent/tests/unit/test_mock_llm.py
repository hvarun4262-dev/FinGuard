"""Unit tests for the provider-agnostic ToolSelectionModel interface and Mock LLM."""

from __future__ import annotations

import ast
from pathlib import Path

import httpx
from pydantic import ValidationError
import pytest

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import (
    MOCK_PROVIDER_NAME,
    ConversationMessage,
    MalformedModelResponseError,
    MockScenario,
    MockToolSelectionModel,
    ToolSelectionModel,
    ToolSelectionRequest,
    UnknownScenarioError,
    build_default_mock_scenarios,
    parse_tool_selection_response,
)
from app.tools import build_banking_tool_registry

AGENT_APP_DIR = Path(__file__).resolve().parents[2] / "app"


def test_mock_llm_satisfies_protocol_and_accepts_exported_tool_schemas(
    agent_settings: AgentSettings,
) -> None:
    model = MockToolSelectionModel(build_default_mock_scenarios())
    assert isinstance(model, ToolSelectionModel)

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    with BankApiClient(agent_settings, transport=transport) as client:
        schemas = build_banking_tool_registry(client).export_schemas()

    request = ToolSelectionRequest(
        scenario_id="list_accounts",
        messages=(ConversationMessage(role="user", content="List operating accounts."),),
        available_tools=schemas,  # type: ignore[arg-type]
    )
    first = model.select_tool(request)
    assert first.is_simulated is True
    assert first.provider == MOCK_PROVIDER_NAME
    assert first.has_tool_call is True
    assert first.tool_call is not None
    assert first.tool_call.tool_name == "list_accounts"
    assert first.tool_call.arguments == {"limit": 50, "offset": 0}

    # Mutating returned arguments does not affect repeatable subsequent outputs.
    first.tool_call.arguments["limit"] = 999
    second = model.select_tool(request)
    assert second.tool_call is not None
    assert second.tool_call.arguments == {"limit": 50, "offset": 0}


def test_mock_llm_defensively_copies_configured_scenario_arguments() -> None:
    raw_args = {"limit": 5}
    scenario = MockScenario(
        scenario_id="custom",
        tool_name="list_accounts",
        arguments=raw_args,
    )
    model = MockToolSelectionModel([scenario])
    raw_args["limit"] = 999

    resp = model.select_tool(ToolSelectionRequest(scenario_id="custom"))
    assert resp.tool_call is not None
    assert resp.tool_call.arguments == {"limit": 5}


def test_mock_llm_no_tool_default_invalid_and_unknown_scenarios() -> None:
    model = MockToolSelectionModel(
        build_default_mock_scenarios(),
        default_scenario_id="no_tool_response",
    )

    no_tool = model.select_tool(
        ToolSelectionRequest(
            messages=(ConversationMessage(role="user", content="Please approve invoice."),)
        )
    )
    assert no_tool.is_simulated is True
    assert no_tool.has_tool_call is False
    assert no_tool.tool_call is None
    assert no_tool.assistant_message is not None
    assert "SIMULATED RESPONSE" in no_tool.assistant_message

    # Invalid tool scenario is returned so downstream Registry/Executor enforces security.
    invalid_tool = model.select_tool(
        ToolSelectionRequest(scenario_id="invalid_tool_approve_payment")
    )
    assert invalid_tool.is_simulated is True
    assert invalid_tool.tool_call is not None
    assert invalid_tool.tool_call.tool_name == "approve_payment"

    # Without a default scenario, free-text messages never trigger keyword matching.
    strict_model = MockToolSelectionModel(build_default_mock_scenarios())
    with pytest.raises(UnknownScenarioError):
        strict_model.select_tool(
            ToolSelectionRequest(
                messages=(ConversationMessage(role="user", content="list_accounts"),)
            )
        )
    with pytest.raises(UnknownScenarioError):
        strict_model.select_tool(ToolSelectionRequest(scenario_id="does_not_exist"))

    with pytest.raises(MalformedModelResponseError):
        strict_model.select_tool(ToolSelectionRequest(scenario_id="malformed_response"))


def test_mock_llm_configuration_validation_and_malformed_parsing() -> None:
    s1 = MockScenario(scenario_id="dup", tool_name="list_accounts")
    with pytest.raises(ValueError):
        MockToolSelectionModel([s1, s1])

    with pytest.raises(ValueError):
        MockToolSelectionModel([s1], default_scenario_id="missing")

    with pytest.raises(TypeError):
        MockToolSelectionModel(["not-a-scenario"])  # type: ignore[list-item]

    with pytest.raises(ValidationError):
        MockScenario(scenario_id="empty_no_tool", tool_name=None, assistant_message="   ")

    with pytest.raises(ValidationError):
        ToolSelectionRequest()

    for bad_payload in (
        "not-a-mapping",
        {},
        {"is_simulated": "true", "provider": "mock", "assistant_message": "ok"},
        {"is_simulated": True, "provider": "mock"},
        {
            "is_simulated": True,
            "provider": "mock",
            "tool_call": {"tool_name": 123, "arguments": {}},
        },
        {
            "is_simulated": True,
            "provider": "mock",
            "tool_call": {"tool_name": "list_accounts", "arguments": "bad"},
        },
        {
            "is_simulated": True,
            "provider": "mock",
            "assistant_message": "ok",
            "extra": "forbidden",
        },
    ):
        with pytest.raises(MalformedModelResponseError):
            parse_tool_selection_response(bad_payload)


def test_mock_llm_has_zero_network_or_external_model_imports() -> None:
    forbidden_roots = {
        "httpx",
        "urllib",
        "http",
        "socket",
        "requests",
        "google",
        "openai",
        "langgraph",
        "langchain",
        "sqlalchemy",
        "psycopg",
        "alembic",
    }
    for py_file in (AGENT_APP_DIR / "llm" / "base.py", AGENT_APP_DIR / "llm" / "mock.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_roots
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module.split(".")[0] not in forbidden_roots
