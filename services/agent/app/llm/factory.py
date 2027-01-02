"""Explicit LLM provider selection factory (Mock vs optional Gemini).

Never falls back silently from Gemini to Mock on missing credentials or errors.
Never imports or initializes the Gemini SDK when ``llm_provider == "mock"``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from app.llm.base import ModelConfigurationError, ToolSelectionModel
from app.llm.mock import MockToolSelectionModel, build_default_mock_scenarios

if TYPE_CHECKING:
    from app.config import AgentSettings


def build_llm_model(settings: AgentSettings) -> ToolSelectionModel:
    """Instantiate the explicitly configured ``ToolSelectionModel`` provider."""
    provider = settings.llm_provider
    if provider == "mock":
        return MockToolSelectionModel(
            build_default_mock_scenarios(),
            default_scenario_id="no_tool_response",
        )
    if provider == "gemini":
        if settings.gemini_api_key is None or not settings.gemini_api_key.get_secret_value().strip():
            raise ModelConfigurationError(
                "AGENT_GEMINI_API_KEY must be configured when AGENT_LLM_PROVIDER is 'gemini'.",
                provider="gemini",
                model_name=settings.gemini_model,
            )
        # Lazy import ensures Mock mode never imports google-genai.
        from app.llm.gemini import GeminiToolSelectionModel

        return GeminiToolSelectionModel(
            api_key=settings.gemini_api_key,
            model_name=settings.gemini_model,
            timeout_seconds=settings.gemini_timeout_seconds,
            max_retries=settings.gemini_max_retries,
            redacted_secrets=(settings.bank_api_token, settings.gemini_api_key),
        )
    raise ModelConfigurationError(
        f"Unsupported AGENT_LLM_PROVIDER value {provider!r}; expected 'mock' or 'gemini'."
    )
