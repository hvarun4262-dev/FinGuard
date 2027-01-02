"""Offline unit tests for Stage 5F deterministic ModelRouter."""

from __future__ import annotations

import sys

from pydantic import SecretStr
import pytest

from app.config import AgentSettings
from app.llm import (
    MOCK_PROVIDER_NAME,
    ConversationMessage,
    MockToolSelectionModel,
    ModelAuthenticationError,
    ModelConfigurationError,
    ModelRouter,
    ModelServiceUnavailableError,
    ToolSelectionModel,
    ToolSelectionRequest,
    ToolSelectionResponse,
    build_default_mock_scenarios,
    build_routed_llm_model,
)
from tests.conftest import TEST_BANK_API_TOKEN, TEST_BANK_BASE_URL


class _CountingModel:
    def __init__(
        self,
        *,
        provider: str,
        model_name: str,
        error: Exception | None = None,
    ) -> None:
        self.provider_name = provider
        self.model_name = model_name
        self._error = error
        self.calls = 0
        self.last_retry_count = 0
        self.last_token_usage = None

    def select_tool(self, request: ToolSelectionRequest) -> ToolSelectionResponse:
        self.calls += 1
        if self._error is not None:
            raise self._error
        return ToolSelectionResponse(
            is_simulated=(self.provider_name == MOCK_PROVIDER_NAME),
            provider=self.provider_name,
            model_name=self.model_name,
            assistant_message="Static helpful guidance.",
        )


def test_router_defaults_to_mock_and_never_imports_gemini_sdk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "google.genai", None)  # type: ignore[arg-type]
    settings = AgentSettings(
        environment="test",
        bank_api_base_url=TEST_BANK_BASE_URL,
        bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
        _env_file=None,  # type: ignore[call-arg]
    )
    routed = build_routed_llm_model(settings)
    assert isinstance(routed, ModelRouter)
    assert isinstance(routed, ToolSelectionModel)
    assert routed.primary_provider == "mock"
    assert routed.provider_name == MOCK_PROVIDER_NAME
    assert isinstance(routed.primary_model, MockToolSelectionModel)

    resp = routed.select_tool(
        ToolSelectionRequest(
            scenario_id="no_tool_response",
            messages=(ConversationMessage(role="user", content="Hello there."),),
        )
    )
    assert resp.is_simulated is True
    assert resp.provider == MOCK_PROVIDER_NAME


def test_router_selects_gemini_only_when_explicitly_configured() -> None:
    fake_key = "fake-router-gemini-key-0123456789abcdef"
    settings = AgentSettings(
        environment="test",
        bank_api_base_url=TEST_BANK_BASE_URL,
        bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
        llm_provider="gemini",
        gemini_api_key=SecretStr(fake_key),
        gemini_model="gemini-3.5-flash-lite",
        _env_file=None,  # type: ignore[call-arg]
    )
    routed = build_routed_llm_model(settings)
    assert isinstance(routed, ModelRouter)
    assert routed.primary_provider == "gemini"
    assert routed.provider_name == "gemini"
    assert routed.model_name == "gemini-3.5-flash-lite"
    assert fake_key not in repr(routed)


def test_router_rejects_invalid_unconfigured_provider_and_fallback() -> None:
    mock_model = MockToolSelectionModel(build_default_mock_scenarios())

    with pytest.raises(ModelConfigurationError):
        ModelRouter(providers={"mock": mock_model}, primary_provider="openai")

    with pytest.raises(ModelConfigurationError):
        ModelRouter(providers={"mock": mock_model}, primary_provider="gemini")

    with pytest.raises(ModelConfigurationError):
        ModelRouter(
            providers={"mock": mock_model},
            primary_provider="mock",
            fallback_enabled=True,
        )

    with pytest.raises(ModelConfigurationError):
        ModelRouter(
            providers={"openai": mock_model},
            primary_provider="openai",
        )


def test_router_never_silently_switches_to_mock_when_gemini_fails() -> None:
    mock_model = _CountingModel(provider=MOCK_PROVIDER_NAME, model_name="mock-v1")
    failing_gemini = _CountingModel(
        provider="gemini",
        model_name="gemini-3.5-flash-lite",
        error=ModelServiceUnavailableError("Gemini unavailable", provider="gemini"),
    )
    router = ModelRouter(
        providers={"gemini": failing_gemini, "mock": mock_model},
        primary_provider="gemini",
        fallback_enabled=False,
    )
    req = ToolSelectionRequest(
        messages=(ConversationMessage(role="user", content="Hello there."),)
    )
    with pytest.raises(ModelServiceUnavailableError):
        router.select_tool(req)
    assert failing_gemini.calls == 1
    assert mock_model.calls == 0

    auth_gemini = _CountingModel(
        provider="gemini",
        model_name="gemini-3.5-flash-lite",
        error=ModelAuthenticationError("Auth failed", provider="gemini"),
    )
    auth_router = ModelRouter(
        providers={"gemini": auth_gemini, "mock": mock_model},
        primary_provider="gemini",
        fallback_enabled=False,
    )
    with pytest.raises(ModelAuthenticationError):
        auth_router.select_tool(req)
    assert auth_gemini.calls == 1
    assert mock_model.calls == 0
