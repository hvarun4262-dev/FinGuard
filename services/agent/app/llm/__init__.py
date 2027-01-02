"""Provider-agnostic tool-selection interface, Mock LLM, and optional Gemini adapter.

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
    ModelConfigurationError,
    ModelConnectionError,
    ModelPermissionError,
    ModelQuotaExhaustedError,
    ModelRateLimitError,
    ModelRequestRejectedError,
    ModelServiceUnavailableError,
    ModelTimeoutError,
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
from app.llm.factory import build_llm_model
from app.llm.mock import (
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    MockScenario,
    MockToolSelectionModel,
    build_default_mock_scenarios,
)

if TYPE_CHECKING:
    from app.llm.gemini import (
        GEMINI_MODEL_DEFAULT,
        GEMINI_PROVIDER_NAME,
        GEMINI_SYSTEM_INSTRUCTION,
        GeminiToolSelectionModel,
    )

__all__ = [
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
    "ModelConfigurationError",
    "ModelConnectionError",
    "ModelPermissionError",
    "ModelQuotaExhaustedError",
    "ModelRateLimitError",
    "ModelRequestRejectedError",
    "ModelServiceUnavailableError",
    "ModelTimeoutError",
    "ToolCallProposal",
    "ToolDeclaration",
    "ToolSelectionModel",
    "ToolSelectionRequest",
    "ToolSelectionResponse",
    "UnknownScenarioError",
    "UnsupportedModelError",
    "build_default_mock_scenarios",
    "build_llm_model",
    "parse_tool_selection_response",
    "sanitize_model_text",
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
