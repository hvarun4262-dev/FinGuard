"""Provider-agnostic interface and schemas for untrusted LLM tool selection.

Stage 5B defines a deterministic ``MockToolSelectionModel`` behind this
``ToolSelectionModel`` protocol. Stage 5E can introduce a Gemini adapter
implementing the exact same protocol without modifying ``ToolRegistry`` or
``ToolExecutor``.

All outputs produced by any ``ToolSelectionModel`` are untrusted proposals and
must be independently validated and executed via ``ToolExecutor``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import copy
import json
import re
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator, model_validator

from app.failures import redact_secret

_MAX_ERROR_CODE_LEN = 64

_MODEL_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "[REDACTED]"),
    (re.compile(r"(?i)(x-goog-api-key\s*[:=]\s*)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(postgresql(?:\+[a-z0-9_]+)?://)[^@\s]+@"), r"\1[REDACTED]@"),
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|gemini_api_key|key|password|secret|signing[_-]?key|bank_api_token)\s*[:=]\s*)[^\s&;,\"']+"
        ),
        r"\1[REDACTED]",
    ),
)


def sanitize_model_text(
    text: str,
    *,
    secret_to_redact: str | None = None,
    redacted_secrets: Iterable[SecretStr] = (),
    single_line: bool = True,
    max_length: int = 300,
) -> str:
    """Scrub explicit secrets and credential/API-key patterns from model text/errors."""
    cleaned = text.replace("\r", " ").replace("\n", " ").strip() if single_line else text.strip()
    if secret_to_redact:
        cleaned = cleaned.replace(secret_to_redact, "[REDACTED]")
    for secret in redacted_secrets:
        raw = secret.get_secret_value()
        if raw:
            cleaned = cleaned.replace(raw, "[REDACTED]")
    for pattern, replacement in _MODEL_SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if max_length == 300:
        return redact_secret(cleaned)
    if len(cleaned) > max_length:
        return f"{cleaned[: max_length - 3]}..."
    return cleaned


class ModelAdapterError(Exception):
    """Base exception for LLM adapter failures (never exposes credentials)."""

    default_code: str = "MODEL_ADAPTER_ERROR"
    default_retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        retryable: bool | None = None,
        retry_after_seconds: int | None = None,
        retry_count: int = 0,
        provider: str | None = None,
        model_name: str | None = None,
        secret_to_redact: str | None = None,
        redacted_secrets: Iterable[SecretStr] = (),
    ) -> None:
        safe_message = sanitize_model_text(
            message,
            secret_to_redact=secret_to_redact,
            redacted_secrets=redacted_secrets,
        )
        super().__init__(safe_message)
        self.message = safe_message
        self.code = (code if code is not None else self.default_code)[:_MAX_ERROR_CODE_LEN]
        self.status_code = status_code
        self.retryable = self.default_retryable if retryable is None else bool(retryable)
        self.retry_after_seconds = retry_after_seconds
        self.retry_count = max(0, int(retry_count)) if not isinstance(retry_count, bool) else 0
        self.provider = provider
        self.model_name = model_name

    def to_dict(self) -> dict[str, object]:
        """Return a sanitized JSON-safe error dictionary."""
        payload: dict[str, object] = {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "retry_count": self.retry_count,
        }
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        if self.retry_after_seconds is not None:
            payload["retry_after_seconds"] = self.retry_after_seconds
        if self.provider is not None:
            payload["provider"] = self.provider
        if self.model_name is not None:
            payload["model_name"] = self.model_name
        return payload


class UnknownScenarioError(ModelAdapterError):
    """Raised when a Mock LLM request references an unconfigured scenario."""

    default_code = "UNKNOWN_MOCK_SCENARIO"
    default_retryable = False


class MalformedModelResponseError(ModelAdapterError):
    """Raised when a model response cannot be parsed as a valid ``ToolSelectionResponse``."""

    default_code = "MALFORMED_MODEL_RESPONSE"
    default_retryable = False


class ModelConfigurationError(ModelAdapterError):
    """Raised when an LLM provider is misconfigured (e.g., missing key or unknown provider)."""

    default_code = "MODEL_CONFIGURATION_ERROR"
    default_retryable = False


class ModelAuthenticationError(ModelAdapterError):
    """Raised when provider authentication fails (invalid/rejected API key)."""

    default_code = "MODEL_AUTH_FAILED"
    default_retryable = False


class ModelPermissionError(ModelAdapterError):
    """Raised when the provider denies access/permissions for the requested model."""

    default_code = "MODEL_ACCESS_DENIED"
    default_retryable = False


class ModelRateLimitError(ModelAdapterError):
    """Raised on transient HTTP 429 rate-limit responses from the model provider."""

    default_code = "MODEL_RATE_LIMITED"
    default_retryable = True


class ModelQuotaExhaustedError(ModelAdapterError):
    """Raised when free-tier daily or billing quota is exhausted (do not retry)."""

    default_code = "MODEL_QUOTA_EXHAUSTED"
    default_retryable = False


class ModelTimeoutError(ModelAdapterError):
    """Raised when a model provider request times out."""

    default_code = "MODEL_TIMEOUT"
    default_retryable = True


class ModelConnectionError(ModelAdapterError):
    """Raised when connecting to the model provider fails."""

    default_code = "MODEL_CONNECTION_FAILED"
    default_retryable = True


class ModelServiceUnavailableError(ModelAdapterError):
    """Raised on HTTP 5xx temporary outage/error from the model provider."""

    default_code = "MODEL_UNAVAILABLE"
    default_retryable = True


class UnsupportedModelError(ModelAdapterError):
    """Raised when the configured model ID is unavailable or unsupported (HTTP 404)."""

    default_code = "UNSUPPORTED_MODEL"
    default_retryable = False


class EmptyModelResponseError(ModelAdapterError):
    """Raised when the model returns an empty, blank, or blocked response."""

    default_code = "EMPTY_MODEL_RESPONSE"
    default_retryable = False


class ModelRequestRejectedError(ModelAdapterError):
    """Raised on non-retryable HTTP 4xx invalid-request rejections from the provider."""

    default_code = "MODEL_REQUEST_REJECTED"
    default_retryable = False


class ModelBudgetExceededError(ModelAdapterError):
    """Raised when a model call would exceed per-request, per-workflow, or call limits."""

    default_code = "MODEL_BUDGET_EXCEEDED"
    default_retryable = False


class ModelBudgetStateError(ModelAdapterError):
    """Raised fail-closed when persisted token-budget state is corrupt or inconsistent."""

    default_code = "MODEL_BUDGET_STATE_INVALID"
    default_retryable = False


class ProviderTokenUsage(BaseModel):
    """Normalized token accounting metadata distinguishing reported vs estimated usage."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
    )

    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    source: Literal["provider_reported", "estimated_conservative"]

    @field_validator("input_tokens", "output_tokens", "total_tokens", mode="before")
    @classmethod
    def _reject_bool_token_counts(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Token count must be an integer, not a boolean.")
        return value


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
