"""Strict allowlisted models for redacted Stage 5D execution tracing.

Contains zero free-form message, prompt, argument, header, account number, or
API response payload fields so sensitive data cannot enter traces even if a
caller passes unexpected strings.
"""

from __future__ import annotations

from datetime import datetime, timezone
import math
import re
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator

TraceEventType = Literal[
    "workflow_started",
    "planning_completed",
    "tool_execution_started",
    "tool_execution_succeeded",
    "tool_execution_failed",
    "checkpoint_saved",
    "workflow_paused",
    "workflow_resumed",
    "bank_status_retrieved",
    "workflow_completed",
    "workflow_failed",
    "workflow_cancelled",
    "workflow_expired",
]

TraceExecutionStatus = Literal[
    "started",
    "succeeded",
    "failed",
    "paused",
    "resumed",
    "saved",
    "completed",
    "cancelled",
    "expired",
]

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$")
_SAFE_NODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SAFE_TOOL_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SAFE_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_SAFE_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SECRET_SUBSTRINGS = (
    "bearer",
    "token",
    "password",
    "secret",
    "signing",
    "postgresql",
    "api_key",
    "apikey",
    "aiza",
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in canonical ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def sanitize_trace_tool_name(value: object) -> str | None:
    """Allow only clean lowercase snake_case tool names without credential substrings."""
    if value is None:
        return None
    if type(value) is not str:
        return "redacted_tool"
    lowered = value.strip().lower()
    if not lowered:
        return None
    if any(marker in lowered for marker in _SECRET_SUBSTRINGS):
        return "redacted_tool"
    if _SAFE_TOOL_RE.fullmatch(lowered) is None:
        return "unknown_tool"
    return lowered


def sanitize_trace_node_name(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        return None
    lowered = value.strip().lower()
    if _SAFE_NODE_RE.fullmatch(lowered) is None:
        return "unknown_node"
    return lowered


def sanitize_trace_error_category(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        return "UNKNOWN_ERROR"
    normalized = value.strip().upper()
    if not normalized:
        return None
    if _SAFE_CODE_RE.fullmatch(normalized) is None:
        return "UNKNOWN_ERROR"
    return normalized


def sanitize_trace_provider(value: object) -> str | None:
    """Allow only clean lowercase provider identifiers without credential substrings."""
    if value is None:
        return None
    if type(value) is not str:
        return "redacted_provider"
    lowered = value.strip().lower()
    if not lowered:
        return None
    if any(marker in lowered for marker in _SECRET_SUBSTRINGS):
        return "redacted_provider"
    if _SAFE_PROVIDER_RE.fullmatch(lowered) is None:
        return "unknown_provider"
    return lowered


def sanitize_trace_model_name(value: object) -> str | None:
    """Allow only clean model identifiers without credential substrings."""
    if value is None:
        return None
    if type(value) is not str:
        return "redacted_model"
    stripped = value.strip()
    if not stripped:
        return None
    lowered = stripped.lower()
    if any(marker in lowered for marker in _SECRET_SUBSTRINGS):
        return "redacted_model"
    if _SAFE_MODEL_RE.fullmatch(stripped) is None:
        return "unknown_model"
    return stripped


TraceCacheStatus = Literal["hit", "miss", "bypass", "error"]

_ALLOWED_CACHE_BYPASS_REASONS: frozenset[str] = frozenset(
    {
        "cache_disabled",
        "proposal_intent",
        "dynamic_tool_context",
        "sensitive_financial_content",
        "potential_secret",
        "untrusted_or_ambiguous_request",
        "cache_error",
    }
)


def sanitize_trace_cache_bypass_reason(value: object) -> str | None:
    """Allow only explicitly allowlisted cache bypass categories."""
    if value is None:
        return None
    if type(value) is not str:
        return "untrusted_or_ambiguous_request"
    lowered = value.strip().lower()
    if not lowered:
        return None
    if lowered in _ALLOWED_CACHE_BYPASS_REASONS:
        return lowered
    return "untrusted_or_ambiguous_request"


class TraceEvent(BaseModel):
    """Allowlisted, metadata-only execution trace event."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1, max_length=64)
    workflow_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    timestamp: str = Field(default_factory=utc_now_iso, min_length=1, max_length=64)
    node_name: str | None = Field(default=None, max_length=64)
    event_type: TraceEventType
    tool_name: str | None = Field(default=None, max_length=64)
    execution_status: TraceExecutionStatus
    duration_ms: float | None = Field(default=None, ge=0.0, le=3_600_000.0)
    error_category: str | None = Field(default=None, max_length=64)
    retry_count: int = Field(default=0, ge=0, le=100)
    provider: str | None = Field(default=None, max_length=64)
    model_name: str | None = Field(default=None, max_length=128)
    cache_status: TraceCacheStatus | None = None
    cache_bypass_reason: str | None = Field(default=None, max_length=64)
    estimated_tokens: int | None = Field(default=None, ge=0, le=10_000_000)
    reported_tokens: int | None = Field(default=None, ge=0, le=10_000_000)
    budget_remaining: int | None = Field(default=None, ge=0, le=10_000_000)
    model_call_count: int | None = Field(default=None, ge=0, le=1_000)

    @field_validator("event_id", "workflow_id", "run_id")
    @classmethod
    def _validate_safe_id(cls, value: str) -> str:
        if _SAFE_ID_RE.fullmatch(value) is None:
            raise ValueError("Trace identifier contains disallowed characters.")
        return value

    @field_validator("timestamp")
    @classmethod
    def _validate_iso_timestamp(cls, value: str) -> str:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Trace timestamp must be timezone-aware.")
        return parsed.astimezone(timezone.utc).isoformat()

    @field_validator("node_name", mode="before")
    @classmethod
    def _clean_node(cls, value: object) -> str | None:
        return sanitize_trace_node_name(value)

    @field_validator("tool_name", mode="before")
    @classmethod
    def _clean_tool(cls, value: object) -> str | None:
        return sanitize_trace_tool_name(value)

    @field_validator("error_category", mode="before")
    @classmethod
    def _clean_error_category(cls, value: object) -> str | None:
        return sanitize_trace_error_category(value)

    @field_validator("provider", mode="before")
    @classmethod
    def _clean_provider(cls, value: object) -> str | None:
        return sanitize_trace_provider(value)

    @field_validator("model_name", mode="before")
    @classmethod
    def _clean_model_name(cls, value: object) -> str | None:
        return sanitize_trace_model_name(value)

    @field_validator("cache_bypass_reason", mode="before")
    @classmethod
    def _clean_cache_bypass_reason(cls, value: object) -> str | None:
        return sanitize_trace_cache_bypass_reason(value)

    @field_validator(
        "estimated_tokens",
        "reported_tokens",
        "budget_remaining",
        "model_call_count",
        mode="before",
    )
    @classmethod
    def _reject_bool_trace_ints(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Trace counter must be an integer, not a boolean.")
        return value

    @field_validator("duration_ms", mode="before")
    @classmethod
    def _validate_duration(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("duration_ms must be numeric.")
        as_float = float(value)
        if not math.isfinite(as_float) or as_float < 0.0:
            raise ValueError("duration_ms must be a finite non-negative number.")
        return round(as_float, 3)

    @field_validator("retry_count", mode="before")
    @classmethod
    def _reject_bool_retry(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("retry_count must be an integer, not a boolean.")
        return value
