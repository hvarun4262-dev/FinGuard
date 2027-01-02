"""Provider-agnostic tool-selection interface, Mock LLM, optional Gemini, and Stage 5F router/cache/budget.

Gemini exports are loaded lazily via PEP 562 ``__getattr__`` so importing
``app.llm`` in Mock mode never imports ``app.llm.gemini`` or ``google-genai``.
"""

from typing import TYPE_CHECKING

from app.llm.base import (
    ConversationMessage,
    EmptyModelResponseError,
    MalformedModelResponseError,
    ModelAdapterError,
    ModelAuthenticationError,
    ModelBudgetExceededError,
    ModelBudgetStateError,
    ModelConfigurationError,
    ModelConnectionError,
    ModelPermissionError,
    ModelQuotaExhaustedError,
    ModelRateLimitError,
    ModelRequestRejectedError,
    ModelServiceUnavailableError,
    ModelTimeoutError,
    ProviderTokenUsage,
    ToolCallProposal,
    ToolDeclaration,
    ToolSelectionModel,
    ToolSelectionRequest,
    ToolSelectionResponse,
    UnknownScenarioError,
    UnsupportedModelError,
    parse_tool_selection_response,
    sanitize_model_text,
)
from app.llm.budget import (
    BudgetReservation,
    TokenBudgetManager,
    WorkflowBudgetSnapshot,
    estimate_input_tokens,
    validate_budget_snapshot,
)
from app.llm.cache import (
    CacheBypassReason,
    CacheEligibility,
    ResponseCache,
    build_cache_key,
    evaluate_cache_eligibility,
    is_response_cacheable,
)
from app.llm.factory import build_llm_model, build_routed_llm_model
from app.llm.mock import (
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    MockScenario,
    MockToolSelectionModel,
    build_default_mock_scenarios,
)
from app.llm.router import ModelRouter, RoutingCallMetadata

if TYPE_CHECKING:
    from app.llm.gemini import (
        GEMINI_MODEL_DEFAULT,
        GEMINI_PROVIDER_NAME,
        GEMINI_SYSTEM_INSTRUCTION,
        GeminiToolSelectionModel,
    )

__all__ = [
    "BudgetReservation",
    "CacheBypassReason",
    "CacheEligibility",
    "ConversationMessage",
    "EmptyModelResponseError",
    "GEMINI_MODEL_DEFAULT",
    "GEMINI_PROVIDER_NAME",
    "GEMINI_SYSTEM_INSTRUCTION",
    "GeminiToolSelectionModel",
    "MOCK_MODEL_NAME",
    "MOCK_PROVIDER_NAME",
    "MalformedModelResponseError",
    "MockScenario",
    "MockToolSelectionModel",
    "ModelAdapterError",
    "ModelAuthenticationError",
    "ModelBudgetExceededError",
    "ModelBudgetStateError",
    "ModelConfigurationError",
    "ModelConnectionError",
    "ModelPermissionError",
    "ModelQuotaExhaustedError",
    "ModelRateLimitError",
    "ModelRequestRejectedError",
    "ModelRouter",
    "ModelServiceUnavailableError",
    "ModelTimeoutError",
    "ProviderTokenUsage",
    "ResponseCache",
    "RoutingCallMetadata",
    "TokenBudgetManager",
    "ToolCallProposal",
    "ToolDeclaration",
    "ToolSelectionModel",
    "ToolSelectionRequest",
    "ToolSelectionResponse",
    "UnknownScenarioError",
    "UnsupportedModelError",
    "WorkflowBudgetSnapshot",
    "build_cache_key",
    "build_default_mock_scenarios",
    "build_llm_model",
    "build_routed_llm_model",
    "estimate_input_tokens",
    "evaluate_cache_eligibility",
    "is_response_cacheable",
    "parse_tool_selection_response",
    "sanitize_model_text",
    "validate_budget_snapshot",
]


def __getattr__(name: str) -> object:
    if name in {
        "GEMINI_MODEL_DEFAULT",
        "GEMINI_PROVIDER_NAME",
        "GEMINI_SYSTEM_INSTRUCTION",
        "GeminiToolSelectionModel",
    }:
        from app.llm import gemini

        return getattr(gemini, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
