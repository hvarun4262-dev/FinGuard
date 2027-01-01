"""Provider-agnostic interface and schemas for untrusted LLM tool selection.

Stage 5B defines a deterministic ``MockToolSelectionModel`` behind this
``ToolSelectionModel`` protocol. Stage 5E can introduce a Gemini adapter
implementing the exact same protocol without modifying ``ToolRegistry`` or
``ToolExecutor``.

All outputs produced by any ``ToolSelectionModel`` are untrusted proposals and
must be independently validated and executed via ``ToolExecutor``.
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
import json
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.failures import redact_secret

_MAX_ERROR_CODE_LEN = 64


class ModelAdapterError(Exception):
    """Base exception for LLM adapter failures (never exposes credentials)."""

    default_code: str = "MODEL_ADAPTER_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        secret_to_redact: str | None = None,
    ) -> None:
        safe_message = redact_secret(message, secret_to_redact)
        super().__init__(safe_message)
        self.message = safe_message
        self.code = (code if code is not None else self.default_code)[:_MAX_ERROR_CODE_LEN]

    def to_dict(self) -> dict[str, str]:
        """Return a sanitized JSON-safe error dictionary."""
        return {"code": self.code, "message": self.message}


class UnknownScenarioError(ModelAdapterError):
    """Raised when a Mock LLM request references an unconfigured scenario."""

    default_code = "UNKNOWN_MOCK_SCENARIO"


class MalformedModelResponseError(ModelAdapterError):
    """Raised when a model response cannot be parsed as a valid ``ToolSelectionResponse``."""

    default_code = "MALFORMED_MODEL_RESPONSE"


class ConversationMessage(BaseModel):
    """Structured conversation message passed to a ``ToolSelectionModel``."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )

    role: Literal["system", "user", "assistant", "tool"]
    content: str = Field(max_length=16_000)
    tool_name: str | None = Field(default=None, min_length=1, max_length=64)


class ToolDeclaration(BaseModel):
    """LLM-consumable tool declaration matching ``ToolDefinition.to_llm_schema()``."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
    )

    name: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=500)
    parameters: dict[str, Any]

    @field_validator("parameters", mode="before")
    @classmethod
    def _copy_json_parameters(cls, value: object) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise ValueError("ToolDeclaration.parameters must be a mapping/object.")
        try:
            cloned = json.loads(json.dumps(dict(value), allow_nan=False))
        except (TypeError, ValueError):
            raise ValueError(
                "ToolDeclaration.parameters must be strictly JSON-serializable."
            ) from None
        if not isinstance(cloned, dict):
            raise ValueError("ToolDeclaration.parameters must be a JSON object.")
        return cloned


class ToolSelectionRequest(BaseModel):
    """Structured input passed to a ``ToolSelectionModel``."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )

    scenario_id: str | None = Field(default=None, min_length=1, max_length=128)
    messages: tuple[ConversationMessage, ...] = Field(default=(), max_length=100)
    available_tools: tuple[ToolDeclaration, ...] = Field(default=(), max_length=64)

    @model_validator(mode="after")
    def _require_scenario_or_messages(self) -> "ToolSelectionRequest":
        if self.scenario_id is None and len(self.messages) == 0:
            raise ValueError(
                "ToolSelectionRequest requires either scenario_id or at least one message."
            )
        return self


class ToolCallProposal(BaseModel):
    """Untrusted tool-selection proposal emitted by a model implementation.

    Intentionally permits arbitrary ``tool_name`` and ``arguments`` payloads so
    that the deterministic ``ToolRegistry`` and ``ToolExecutor`` remain the sole
    enforcement boundary during security testing and live operation.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )

    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("tool_name", mode="before")
    @classmethod
    def _require_exact_str_tool_name(cls, value: object) -> str:
        if type(value) is not str:
            raise ValueError("tool_name must be a string.")
        return value

    @field_validator("arguments", mode="before")
    @classmethod
    def _require_mapping_and_copy(cls, value: object) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise ValueError("arguments must be a mapping/object.")
        return copy.deepcopy(dict(value))


class ToolSelectionResponse(BaseModel):
    """Structured output returned by a ``ToolSelectionModel``.

    ``is_simulated`` and ``provider`` explicitly distinguish deterministic mock
    responses from future live LLM responses.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )

    is_simulated: bool
    provider: str = Field(min_length=1, max_length=64)
    model_name: str | None = Field(default=None, max_length=128)
    scenario_id: str | None = Field(default=None, min_length=1, max_length=128)
    tool_call: ToolCallProposal | None = None
    assistant_message: str | None = Field(default=None, max_length=4000)

    @field_validator("is_simulated", mode="before")
    @classmethod
    def _require_exact_bool(cls, value: object) -> bool:
        if type(value) is not bool:
            raise ValueError("is_simulated must be a boolean.")
        return value

    @model_validator(mode="after")
    def _require_tool_or_message(self) -> "ToolSelectionResponse":
        has_message = (
            self.assistant_message is not None
            and self.assistant_message.strip() != ""
        )
        if self.tool_call is None and not has_message:
            raise ValueError(
                "ToolSelectionResponse must include either tool_call or a non-blank assistant_message."
            )
        return self

    @property
    def has_tool_call(self) -> bool:
        """Return True when the model proposed invoking a tool."""
        return self.tool_call is not None


def parse_tool_selection_response(raw: object) -> ToolSelectionResponse:
    """Strictly parse an untrusted raw provider payload into ``ToolSelectionResponse``."""
    if not isinstance(raw, Mapping):
        raise MalformedModelResponseError(
            "Model response must be a mapping/object."
        )
    try:
        return ToolSelectionResponse.model_validate(dict(raw))
    except ValidationError:
        raise MalformedModelResponseError(
            "Model response did not match the ToolSelectionResponse schema."
        ) from None


@runtime_checkable
class ToolSelectionModel(Protocol):
    """Protocol implemented by deterministic mocks and future LLM adapters (Stage 5E)."""

    def select_tool(self, request: ToolSelectionRequest) -> ToolSelectionResponse:
        """Return a structured tool-selection proposal or no-tool response."""
        ...
