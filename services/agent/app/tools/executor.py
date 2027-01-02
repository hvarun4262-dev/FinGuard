"""Application-controlled Tool Executor with strict validation and safe errors.

The executor resolves tools strictly through its ``ToolRegistry``, snapshots and
validates arguments against the tool's strict Pydantic schema, executes only the
registered handler, and returns an immutable structured ``ToolExecutionResult``.

It never executes arbitrary Python, SQL, shell commands, URLs, or HTTP methods,
never accesses PostgreSQL or signing keys, and preserves the Stage 5A
``BankClientError`` taxonomy (including ``PROPOSAL_OUTCOME_UNCERTAIN``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import Enum
import json
import logging
import math
import re
from typing import Any
import uuid

from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, model_validator

from app.failures import (
    BankClientError,
    OutcomeCertainty,
    ProposalOutcomeUncertainError,
    redact_secret,
)
from app.tools.errors import UnknownToolError
from app.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)

_MAX_ARG_NESTING_DEPTH = 16
_MAX_MAPPING_KEYS = 200
_MAX_SEQUENCE_ITEMS = 200
_MAX_VALIDATION_ISSUES = 20
_MAX_FIELD_PATH_LEN = 80
_MAX_TOOL_NAME_LEN = 64

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "[REDACTED]"),
    (re.compile(r"(?i)(x-goog-api-key\s*[:=]\s*)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(postgresql(?:\+[a-z0-9_]+)?://)[^@\s]+@"), r"\1[REDACTED]@"),
    (
        re.compile(
            r"(?i)\b((?:api[_-]?key|gemini_api_key|password|secret|signing[_-]?key|bank_api_token)\s*[:=]\s*)[^\s,;]+"
        ),
        r"\1[REDACTED]",
    ),
)


def _redact_sensitive_text(
    text: str,
    secrets: tuple[SecretStr, ...] = (),
) -> str:
    """Scrub explicit secrets and common credential patterns, then bound length."""
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()
    for secret in secrets:
        raw = secret.get_secret_value()
        if raw:
            cleaned = cleaned.replace(raw, "[REDACTED]")
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return redact_secret(cleaned)


def _sanitize_tool_name(name: object, secrets: tuple[SecretStr, ...]) -> str:
    if not isinstance(name, str):
        return "<invalid>"
    cleaned = _redact_sensitive_text(name, secrets)
    if not cleaned:
        return "<invalid>"
    if len(cleaned) > _MAX_TOOL_NAME_LEN:
        return f"{cleaned[: _MAX_TOOL_NAME_LEN - 3]}..."
    return cleaned


def _snapshot_and_validate_raw_value(value: Any, *, depth: int = 0) -> Any:
    """Copy caller arguments into a fresh plain snapshot rejecting unsafe types."""
    if depth > _MAX_ARG_NESTING_DEPTH:
        raise ValueError("Tool arguments exceed maximum nesting depth.")
    if value is None:
        return None
    if type(value) in (bool, int, str, uuid.UUID):
        return value
    if isinstance(value, Enum):
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Non-finite floating-point argument values are rejected.")
        return value
    if isinstance(value, Mapping):
        if len(value) > _MAX_MAPPING_KEYS:
            raise ValueError("Tool argument object exceeds maximum key count.")
        copied: dict[str, Any] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("Tool argument keys must be strings.")
            copied[key] = _snapshot_and_validate_raw_value(item, depth=depth + 1)
        return copied
    if isinstance(value, (list, tuple)):
        if len(value) > _MAX_SEQUENCE_ITEMS:
            raise ValueError("Tool argument sequence exceeds maximum item count.")
        items = [
            _snapshot_and_validate_raw_value(item, depth=depth + 1) for item in value
        ]
        return items if isinstance(value, list) else tuple(items)
    raise ValueError(f"Unsupported argument value type: {type(value).__name__}.")


def _prepare_json_value(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, (list, tuple)):
        return [_prepare_json_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _prepare_json_value(v) for k, v in value.items()}
    return value


def _normalize_result_data(value: Any) -> Any:
    """Convert handler output into a fresh, strictly JSON-safe value."""
    prepared = _prepare_json_value(value)
    serialized = json.dumps(prepared, allow_nan=False)
    return json.loads(serialized)


class FieldValidationIssue(BaseModel):
    """Sanitized validation error entry without raw input values or contexts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str = Field(max_length=_MAX_FIELD_PATH_LEN)
    type: str = Field(max_length=64)
    message: str


class ToolErrorDetail(BaseModel):
    """Sanitized structured error metadata preserving BankClientError fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    message: str
    status_code: int | None = None
    outcome_certainty: OutcomeCertainty = "definite"
    retryable: bool = False
    idempotency_key: str | None = None
    retry_after_seconds: int | None = None
    cause_code: str | None = None
    details: tuple[FieldValidationIssue, ...] = ()


class ToolExecutionResult(BaseModel):
    """Consistent, immutable structured result returned by ``ToolExecutor``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    success: bool
    tool_name: str
    data: Any = None
    error: str | None = None
    error_code: str | None = None
    error_detail: ToolErrorDetail | None = None

    @model_validator(mode="after")
    def _validate_result_consistency(self) -> "ToolExecutionResult":
        if self.success:
            if (
                self.error is not None
                or self.error_code is not None
                or self.error_detail is not None
            ):
                raise ValueError(
                    "Successful ToolExecutionResult must not include error fields."
                )
        else:
            if not self.error or not self.error_code:
                raise ValueError(
                    "Failed ToolExecutionResult must include error and error_code."
                )
            if self.data is not None:
                raise ValueError(
                    "Failed ToolExecutionResult must not include data."
                )
        return self


class ToolExecutor:
    """Validates and executes strictly registered tools via a ``ToolRegistry``."""

    def __init__(
        self,
        registry: ToolRegistry,
        *,
        redacted_secrets: Iterable[SecretStr] = (),
    ) -> None:
        if not isinstance(registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry instance.")
        secrets_tuple = tuple(redacted_secrets)
        for item in secrets_tuple:
            if not isinstance(item, SecretStr):
                raise TypeError("redacted_secrets entries must be SecretStr instances.")
        self._registry = registry
        self._redacted_secrets: tuple[SecretStr, ...] = secrets_tuple

    def __repr__(self) -> str:
        return f"ToolExecutor(registry={self._registry!r})"

    def _build_validation_error(
        self,
        *,
        tool_name: str,
        error_code: str,
        message: str,
        details: tuple[FieldValidationIssue, ...] = (),
    ) -> ToolExecutionResult:
        safe_message = (
            _redact_sensitive_text(message, self._redacted_secrets)
            or "Invalid tool arguments."
        )
        logger.warning(
            "Tool argument validation failed.",
            extra={"tool_name": tool_name, "error_code": error_code},
        )
        return ToolExecutionResult(
            success=False,
            tool_name=tool_name,
            error=safe_message,
            error_code=error_code,
            error_detail=ToolErrorDetail(
                code=error_code,
                message=safe_message,
                outcome_certainty="definite",
                retryable=False,
                details=details,
            ),
        )

    def _format_pydantic_issues(
        self,
        exc: ValidationError,
    ) -> tuple[str, tuple[FieldValidationIssue, ...]]:
        raw_errors = exc.errors(include_input=False, include_url=False)
        has_missing = any(err.get("type") == "missing" for err in raw_errors)
        error_code = "MISSING_TOOL_ARGUMENTS" if has_missing else "INVALID_TOOL_ARGUMENTS"

        issues: list[FieldValidationIssue] = []
        for err in raw_errors[:_MAX_VALIDATION_ISSUES]:
            loc_parts = [
                _redact_sensitive_text(str(part), self._redacted_secrets)
                for part in err.get("loc", ())
            ]
            field_path = ".".join(loc_parts) if loc_parts else "<root>"
            if len(field_path) > _MAX_FIELD_PATH_LEN:
                field_path = f"{field_path[: _MAX_FIELD_PATH_LEN - 3]}..."
            err_type = str(err.get("type", "validation_error"))[:64]
            err_msg = _redact_sensitive_text(
                str(err.get("msg", "Invalid argument.")),
                self._redacted_secrets,
            )
            issues.append(
                FieldValidationIssue(field=field_path, type=err_type, message=err_msg)
            )
        return error_code, tuple(issues)

    def execute(
        self,
        tool_name: object,
        arguments: Mapping[str, Any] | None = None,
        *,
        application_idempotency_key: str | None = None,
    ) -> ToolExecutionResult:
        """Resolve, validate, and execute an explicitly registered tool.

        For tools with ``requires_application_idempotency_key=True``, callers
        MUST supply ``application_idempotency_key`` out-of-band (never via untrusted
        model ``arguments``).
        """
        try:
            tool = self._registry.get(tool_name)
        except UnknownToolError:
            safe_name = _sanitize_tool_name(tool_name, self._redacted_secrets)
            message = f"Tool {safe_name!r} is not registered."
            logger.warning(
                "Rejected unknown tool request.",
                extra={"tool_name": safe_name, "error_code": "UNKNOWN_TOOL"},
            )
            return ToolExecutionResult(
                success=False,
                tool_name=safe_name,
                error=message,
                error_code="UNKNOWN_TOOL",
                error_detail=ToolErrorDetail(
                    code="UNKNOWN_TOOL",
                    message=message,
                    outcome_certainty="definite",
                    retryable=False,
                ),
            )

        if arguments is None:
            snapshot: dict[str, Any] = {}
        elif not isinstance(arguments, Mapping):
            return self._build_validation_error(
                tool_name=tool.name,
                error_code="INVALID_TOOL_ARGUMENTS",
                message="Tool arguments must be a mapping/object or null.",
            )
        else:
            try:
                copied = _snapshot_and_validate_raw_value(arguments)
            except ValueError as exc:
                return self._build_validation_error(
                    tool_name=tool.name,
                    error_code="INVALID_TOOL_ARGUMENTS",
                    message=str(exc),
                )
            snapshot = copied

        if tool.raw_validator is not None:
            try:
                tool.raw_validator(snapshot)
            except ValueError as exc:
                return self._build_validation_error(
                    tool_name=tool.name,
                    error_code="INVALID_TOOL_ARGUMENTS",
                    message=str(exc),
                )
            except Exception as exc:
                logger.error(
                    "Tool raw validator failed unexpectedly.",
                    extra={"tool_name": tool.name, "error_type": type(exc).__name__},
                )
                message = "Tool argument validation failed due to an internal error."
                return ToolExecutionResult(
                    success=False,
                    tool_name=tool.name,
                    error=message,
                    error_code="TOOL_EXECUTION_ERROR",
                    error_detail=ToolErrorDetail(
                        code="TOOL_EXECUTION_ERROR",
                        message=message,
                        outcome_certainty="definite",
                        retryable=False,
                    ),
                )

        try:
            validated_args = tool.args_schema.model_validate(snapshot)
        except ValidationError as exc:
            error_code, issues = self._format_pydantic_issues(exc)
            message = (
                f"Missing required arguments for tool {tool.name!r}."
                if error_code == "MISSING_TOOL_ARGUMENTS"
                else f"Invalid arguments for tool {tool.name!r}."
            )
            return self._build_validation_error(
                tool_name=tool.name,
                error_code=error_code,
                message=message,
                details=issues,
            )

        validated_idem_key: str | None = None
        if tool.requires_application_idempotency_key:
            if application_idempotency_key is None:
                return self._build_validation_error(
                    tool_name=tool.name,
                    error_code="MISSING_IDEMPOTENCY_KEY",
                    message="Application-owned idempotency key is required for proposal submission.",
                )
            if (
                type(application_idempotency_key) is not str
                or len(application_idempotency_key) > 128
                or any(not ch.isprintable() for ch in application_idempotency_key)
                or not application_idempotency_key.strip()
            ):
                return self._build_validation_error(
                    tool_name=tool.name,
                    error_code="INVALID_IDEMPOTENCY_KEY",
                    message="Application-owned idempotency key is invalid.",
                )
            validated_idem_key = application_idempotency_key.strip()
        elif application_idempotency_key is not None:
            return self._build_validation_error(
                tool_name=tool.name,
                error_code="INVALID_TOOL_ARGUMENTS",
                message="Idempotency key is not accepted for this tool.",
            )

        try:
            raw_result = (
                tool.handler(validated_args, idempotency_key=validated_idem_key)
                if tool.requires_application_idempotency_key
                else tool.handler(validated_args)
            )
            normalized_data = _normalize_result_data(raw_result)
        except BankClientError as exc:
            safe_message = (
                _redact_sensitive_text(exc.message, self._redacted_secrets)
                or "Bank API request failed."
            )
            cause_code = (
                exc.cause_code
                if isinstance(exc, ProposalOutcomeUncertainError)
                else None
            )
            logger.warning(
                "Banking tool call failed with structured BankClientError.",
                extra={
                    "tool_name": tool.name,
                    "error_code": exc.code,
                    "status_code": exc.status_code,
                    "outcome_certainty": exc.outcome_certainty,
                },
            )
            return ToolExecutionResult(
                success=False,
                tool_name=tool.name,
                error=safe_message,
                error_code=exc.code,
                error_detail=ToolErrorDetail(
                    code=exc.code,
                    message=safe_message,
                    status_code=exc.status_code,
                    outcome_certainty=exc.outcome_certainty,
                    retryable=exc.retryable,
                    idempotency_key=exc.idempotency_key,
                    retry_after_seconds=exc.retry_after_seconds,
                    cause_code=cause_code,
                ),
            )
        except Exception as exc:
            # Never expose raw exception text or stack traces to callers/LLMs.
            # If a financial proposal tool fails unexpectedly after dispatch began,
            # preserve outcome uncertainty rather than asserting non-submission.
            certainty: OutcomeCertainty = (
                "uncertain" if tool.metadata.produces_financial_proposal else "definite"
            )
            logger.error(
                "Tool handler failed unexpectedly.",
                extra={
                    "tool_name": tool.name,
                    "error_type": type(exc).__name__,
                    "outcome_certainty": certainty,
                },
            )
            message = (
                "Tool execution failed due to an unexpected internal error. "
                "Proposal outcome is uncertain; reconcile with the same idempotency_key."
                if certainty == "uncertain"
                else "Tool execution failed due to an unexpected internal error."
            )
            return ToolExecutionResult(
                success=False,
                tool_name=tool.name,
                error=message,
                error_code="TOOL_EXECUTION_ERROR",
                error_detail=ToolErrorDetail(
                    code="TOOL_EXECUTION_ERROR",
                    message=message,
                    outcome_certainty=certainty,
                    retryable=False,
                ),
            )

        return ToolExecutionResult(
            success=True,
            tool_name=tool.name,
            data=normalized_data,
        )
