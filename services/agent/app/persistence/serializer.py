"""Strict minimizing JSON serializer for LangGraph SQLite checkpoints.

Prevents pickle deserialization and arbitrary class loading, preserves exact
FinGuard Pydantic models from an explicit allowlist, strips sensitive/unneeded
fields (raw prompts, raw invoice text, account numbers, tokens, full API
response bodies), and delegates only LangGraph-internal objects (such as
``langgraph.types.Interrupt``) to ``JsonPlusSerializer``.
"""

from __future__ import annotations

from collections.abc import Iterable
import json
import math
import re
from typing import Any

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from pydantic import BaseModel, SecretStr, ValidationError

from app.persistence.errors import CorruptCheckpointError
from app.tools import FieldValidationIssue, ToolErrorDetail, ToolExecutionResult
from app.workflow.models import (
    EvaluationDecision,
    PlannedAction,
    ProposalOutcome,
    ToolCallRecord,
    WorkflowError,
    WorkflowRequest,
    WorkflowResponse,
)

FINGUARD_SERDE_TYPE = "finguard_json"

_ALLOWLISTED_MODELS: dict[str, type[BaseModel]] = {
    "FieldValidationIssue": FieldValidationIssue,
    "ToolErrorDetail": ToolErrorDetail,
    "ToolExecutionResult": ToolExecutionResult,
    "PlannedAction": PlannedAction,
    "ToolCallRecord": ToolCallRecord,
    "EvaluationDecision": EvaluationDecision,
    "ProposalOutcome": ProposalOutcome,
    "WorkflowError": WorkflowError,
    "WorkflowRequest": WorkflowRequest,
    "WorkflowResponse": WorkflowResponse,
}

# Sensitive or unnecessary keys excluded from persisted checkpoints.
_EXCLUDED_CHECKPOINT_KEYS: frozenset[str] = frozenset(
    {
        "raw_input",
        "user_request",
        "raw_source_text",
        "description",
        "account_number",
        "bank_account_number",
        "routing_code",
        "authorization",
        "bank_api_token",
        "gemini_api_key",
        "x-goog-api-key",
        "password",
        "signing_key",
        "secret",
        "bank_response",
    }
)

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

_MAX_DEPTH = 32


def _reject_non_finite(token: str) -> Any:
    raise CorruptCheckpointError(f"Checkpoint contains non-finite numeric constant {token!r}.")


def _is_langgraph_internal(value: Any, *, depth: int = 0) -> bool:
    if depth > _MAX_DEPTH:
        return False
    cls_module = getattr(type(value), "__module__", "")
    if isinstance(cls_module, str) and cls_module.startswith("langgraph."):
        return True
    if isinstance(value, (list, tuple)):
        return any(_is_langgraph_internal(item, depth=depth + 1) for item in value)
    if isinstance(value, dict):
        return any(_is_langgraph_internal(item, depth=depth + 1) for item in value.values())
    return False


def _scrub_str(value: str, secrets: tuple[SecretStr, ...]) -> str:
    cleaned = value
    for secret in secrets:
        raw = secret.get_secret_value()
        if raw:
            cleaned = cleaned.replace(raw, "[REDACTED]")
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


class FinguardCheckpointSerializer:
    """Allowlisted, minimizing LangGraph checkpoint serializer (zero pickle)."""

    def __init__(self, *, redacted_secrets: Iterable[SecretStr] = ()) -> None:
        self._secrets: tuple[SecretStr, ...] = tuple(redacted_secrets)
        self._fallback = JsonPlusSerializer()

    def _encode(self, value: Any, *, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise CorruptCheckpointError("Checkpoint nesting depth exceeded limit.")
        if value is None or type(value) is bool or type(value) is int:
            return value
        if type(value) is float:
            if not math.isfinite(value):
                raise CorruptCheckpointError("Non-finite float cannot be checkpointed.")
            return value
        if type(value) is str:
            return _scrub_str(value, self._secrets)
        if isinstance(value, BaseModel):
            model_name = type(value).__name__
            expected_cls = _ALLOWLISTED_MODELS.get(model_name)
            if expected_cls is None or type(value) is not expected_cls:
                raise CorruptCheckpointError(
                    f"Model type {model_name!r} is not permitted in checkpoints."
                )
            dumped = value.model_dump(mode="json")
            sanitized_data = self._encode_mapping(dumped, depth=depth + 1)
            if model_name == "WorkflowRequest":
                # Preserve strict WorkflowRequest schema compatibility across
                # LangGraph initial-input checkpoints without persisting raw prompts.
                sanitized_data["user_request"] = ""
            if model_name == "ProposalOutcome":
                sanitized_data.pop("bank_response", None)
            if model_name == "WorkflowResponse":
                sanitized_data.pop("retrieved_information", None)
            return {"__fg_model__": model_name, "data": sanitized_data}
        if isinstance(value, tuple):
            return {"__fg_tuple__": [self._encode(item, depth=depth + 1) for item in value]}
        if isinstance(value, list):
            return [self._encode(item, depth=depth + 1) for item in value]
        if isinstance(value, dict):
            return self._encode_mapping(value, depth=depth + 1)
        raise CorruptCheckpointError(
            f"Unsupported value type {type(value).__name__!r} in checkpoint state."
        )

    def _encode_mapping(self, mapping: dict[Any, Any], *, depth: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, item in mapping.items():
            if type(key) is not str:
                raise CorruptCheckpointError("Checkpoint mapping keys must be strings.")
            lowered = key.lower()
            if lowered in _EXCLUDED_CHECKPOINT_KEYS:
                continue
            out[key] = self._encode(item, depth=depth)
        return out

    def _decode(self, value: Any, *, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise CorruptCheckpointError("Checkpoint nesting depth exceeded limit.")
        if value is None or type(value) in (bool, int, float, str):
            return value
        if isinstance(value, list):
            return [self._decode(item, depth=depth + 1) for item in value]
        if isinstance(value, dict):
            if set(value.keys()) == {"__fg_tuple__"}:
                items = value["__fg_tuple__"]
                if not isinstance(items, list):
                    raise CorruptCheckpointError("Malformed tuple marker in checkpoint.")
                return tuple(self._decode(item, depth=depth + 1) for item in items)
            if set(value.keys()) == {"__fg_model__"} | {"data"}:
                model_name = value["__fg_model__"]
                if type(model_name) is not str or model_name not in _ALLOWLISTED_MODELS:
                    raise CorruptCheckpointError("Unknown or disallowed model tag in checkpoint.")
                raw_data = value["data"]
                if not isinstance(raw_data, dict):
                    raise CorruptCheckpointError("Malformed model payload in checkpoint.")
                decoded_data = {
                    k: self._decode(v, depth=depth + 1) for k, v in raw_data.items()
                }
                model_cls = _ALLOWLISTED_MODELS[model_name]
                try:
                    return model_cls.model_validate(decoded_data)
                except ValidationError:
                    raise CorruptCheckpointError(
                        f"Checkpoint payload failed schema validation for {model_name!r}."
                    ) from None
            return {k: self._decode(v, depth=depth + 1) for k, v in value.items()}
        raise CorruptCheckpointError("Unsupported JSON value in checkpoint payload.")

    def dumps_typed(self, obj: Any) -> tuple[str, bytes]:
        """Serialize ``obj`` safely to ``(type_tag, bytes)`` without pickle."""
        if _is_langgraph_internal(obj):
            type_tag, raw_bytes = self._fallback.dumps_typed(obj)
            if type_tag == "pickle":
                raise CorruptCheckpointError("Pickle checkpoint serialization is prohibited.")
            return type_tag, raw_bytes
        encoded = self._encode(obj)
        serialized = json.dumps(
            encoded,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        return FINGUARD_SERDE_TYPE, serialized

    def loads_typed(self, data: tuple[str, bytes]) -> Any:
        """Deserialize ``(type_tag, bytes)`` strictly rejecting pickle and corrupt data."""
        if not isinstance(data, tuple) or len(data) != 2:
            raise CorruptCheckpointError("Malformed checkpoint envelope.")
        type_tag, raw_bytes = data
        if type_tag == "pickle":
            raise CorruptCheckpointError("Pickle checkpoint deserialization is prohibited.")
        if type_tag == FINGUARD_SERDE_TYPE:
            try:
                parsed = json.loads(
                    raw_bytes.decode("utf-8"),
                    parse_constant=_reject_non_finite,
                )
            except CorruptCheckpointError:
                raise
            except (UnicodeDecodeError, ValueError, TypeError):
                raise CorruptCheckpointError(
                    "Stored checkpoint JSON is corrupted or unreadable."
                ) from None
            return self._decode(parsed)
        try:
            return self._fallback.loads_typed((type_tag, raw_bytes))
        except Exception:
            raise CorruptCheckpointError(
                "Stored LangGraph checkpoint payload could not be deserialized safely."
            ) from None
