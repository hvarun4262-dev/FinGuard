"""Explicit LLM provider selection factory (Mock vs optional Gemini + Stage 5F router).

Preserves ``build_llm_model(settings)`` returning the concrete configured provider
(for Stage 5E compatibility) and exposes ``build_routed_llm_model(settings, ...)``
which wraps the provider in ``ModelRouter`` + ``ResponseCache`` +
``TokenBudgetManager`` when ``AGENT_LLM_ROUTING_ENABLED=true`` (default).

Never falls back silently from Gemini to Mock on missing credentials or errors.
Never imports or initializes the Gemini SDK when the selected provider is ``mock``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.llm.base import ModelConfigurationError, ToolSelectionModel
from app.llm.budget import TokenBudgetManager
from app.llm.cache import ResponseCache
from app.llm.mock import MockToolSelectionModel, build_default_mock_scenarios
from app.llm.router import ModelRouter

if TYPE_CHECKING:
    from app.config import AgentSettings


def _build_raw_provider(settings: AgentSettings) -> tuple[str, ToolSelectionModel]:
    provider = settings.effective_llm_provider
    if provider == "mock":
        return (
            "mock",
            MockToolSelectionModel(
                build_default_mock_scenarios(),
                default_scenario_id="no_tool_response",
                enable_dynamic_proposal_demo=True,
            ),
        )
    if provider == "gemini":
        if (
            settings.gemini_api_key is None
            or not settings.gemini_api_key.get_secret_value().strip()
        ):
            raise ModelConfigurationError(
                "AGENT_GEMINI_API_KEY must be configured when AGENT_LLM_PROVIDER is 'gemini'.",
                provider="gemini",
                model_name=settings.gemini_model,
            )
        # Lazy import ensures Mock mode never imports google-genai.
        from app.llm.gemini import GeminiToolSelectionModel

        return (
            "gemini",
            GeminiToolSelectionModel(
                api_key=settings.gemini_api_key,
                model_name=settings.gemini_model,
                timeout_seconds=settings.gemini_timeout_seconds,
                max_retries=settings.gemini_max_retries,
                redacted_secrets=(settings.bank_api_token, settings.gemini_api_key),
            ),
        )
    raise ModelConfigurationError(
        f"Unsupported AGENT_LLM_PROVIDER value {provider!r}; expected 'mock' or 'gemini'."
    )


def build_llm_model(settings: AgentSettings) -> ToolSelectionModel:
    """Instantiate the concrete configured ``ToolSelectionModel`` provider."""
    if getattr(settings, "llm_fallback_enabled", False):
        raise ModelConfigurationError(
            "AGENT_LLM_FALLBACK_ENABLED is not permitted: automatic fallback from Gemini "
            "to Mock or unconfigured providers is disabled."
        )
    if hasattr(settings, "effective_llm_provider"):
        _provider_key, raw_model = _build_raw_provider(settings)
        return raw_model
    raw_provider = getattr(settings, "llm_provider", None)
    if raw_provider == "mock":
        return MockToolSelectionModel(
            build_default_mock_scenarios(),
            default_scenario_id="no_tool_response",
            enable_dynamic_proposal_demo=True,
        )
    raise ModelConfigurationError(
        f"Unsupported AGENT_LLM_PROVIDER value {raw_provider!r}; expected 'mock' or 'gemini'."
    )


def build_routed_llm_model(
    settings: AgentSettings,
    *,
    workflow_store: Any = None,
) -> ToolSelectionModel:
    """Build the configured provider wrapped in ``ModelRouter`` when routing is enabled."""
    if getattr(settings, "llm_fallback_enabled", False):
        raise ModelConfigurationError(
            "AGENT_LLM_FALLBACK_ENABLED is not permitted: automatic fallback from Gemini "
            "to Mock or unconfigured providers is disabled."
        )
    provider_key, raw_model = _build_raw_provider(settings)
    if not settings.llm_routing_enabled:
        return raw_model

    redacted_secrets = tuple(
        secret
        for secret in (settings.bank_api_token, settings.gemini_api_key)
        if secret is not None
    )
    cache = ResponseCache(
        enabled=settings.llm_cache_enabled,
        ttl_seconds=settings.llm_cache_ttl_seconds,
        max_entries=settings.llm_cache_max_entries,
        schema_version=settings.llm_cache_schema_version,
    )
    budget_manager = TokenBudgetManager(
        max_tokens_per_request=settings.llm_max_tokens_per_request,
        max_tokens_per_workflow=settings.llm_max_tokens_per_workflow,
        max_calls_per_workflow=settings.llm_max_calls_per_workflow,
        estimate_multiplier=settings.llm_token_estimate_multiplier,
        workflow_store=workflow_store,
    )
    prompt_version = f"{settings.llm_cache_schema_version}:{provider_key}-planner-v1"
    return ModelRouter(
        providers={provider_key: raw_model},
        primary_provider=provider_key,
        fallback_enabled=False,
        cache=cache,
        budget_manager=budget_manager,
        prompt_version=prompt_version,
        redacted_secrets=redacted_secrets,
        owns_providers=True,
    )
