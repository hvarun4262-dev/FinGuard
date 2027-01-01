"""Provider-agnostic tool-selection interface and deterministic Mock LLM."""

from app.llm.base import (
    ConversationMessage,
    MalformedModelResponseError,
    ModelAdapterError,
    ToolCallProposal,
    ToolDeclaration,
    ToolSelectionModel,
    ToolSelectionRequest,
    ToolSelectionResponse,
    UnknownScenarioError,
    parse_tool_selection_response,
)
from app.llm.mock import (
    MOCK_MODEL_NAME,
    MOCK_PROVIDER_NAME,
    MockScenario,
    MockToolSelectionModel,
    build_default_mock_scenarios,
)

__all__ = [
    "ConversationMessage",
    "MOCK_MODEL_NAME",
    "MOCK_PROVIDER_NAME",
    "MalformedModelResponseError",
    "MockScenario",
    "MockToolSelectionModel",
    "ModelAdapterError",
    "ToolCallProposal",
    "ToolDeclaration",
    "ToolSelectionModel",
    "ToolSelectionRequest",
    "ToolSelectionResponse",
    "UnknownScenarioError",
    "build_default_mock_scenarios",
    "parse_tool_selection_response",
]
