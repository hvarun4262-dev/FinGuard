"""Strict, immutable Tool Definition primitives for the FinGuard Agent Service.

Every registered tool must declare:
- A unique snake_case name matching ``TOOL_NAME_PATTERN``.
- A single-line, human-readable printable description.
- A strict Pydantic v2 ``BaseModel`` argument schema with ``extra="forbid"``
  whose generated JSON Schema enforces ``additionalProperties: false`` on all
  object definitions.
- An explicit synchronous callable handler reference.
- Immutable ``ToolMetadata`` (validated against ``ALLOWED_OPERATION_KEYS`` when
  describing a Bank API operation).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import inspect
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.bank_client.generated import ALLOWED_OPERATION_KEYS
from app.tools.errors import InvalidToolDefinitionError

TOOL_NAME_PATTERN: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
_CATEGORY_PATTERN: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
_MAX_TOOL_NAME_LENGTH = 64
_MAX_DESCRIPTION_LENGTH = 500

ToolHandler = Callable[..., Any]
RawArgsValidator = Callable[[Mapping[str, Any]], None]


class ToolArgumentsModel(BaseModel):
    """Strict immutable base class for Agent tool argument schemas.

    Rejects unexpected keys, prevents mutation after validation, and hides raw
    input values from Pydantic validation errors to avoid secret leakage.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )


class ToolMetadata(BaseModel):
    """Immutable metadata attached to a registered ToolDefinition."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
    )

    category: str = Field(min_length=1, max_length=32)
    read_only: bool
    required_permission: str | None = Field(default=None, min_length=1, max_length=64)
    http_method: str | None = Field(default=None, min_length=1, max_length=16)
    path_template: str | None = Field(default=None, min_length=1, max_length=128)
    produces_financial_proposal: bool = False

    @model_validator(mode="after")
    def _validate_metadata_invariants(self) -> "ToolMetadata":
        if _CATEGORY_PATTERN.fullmatch(self.category) is None:
            raise ValueError(
                "ToolMetadata.category must be lowercase snake_case."
            )
        if (self.http_method is None) != (self.path_template is None):
            raise ValueError(
                "ToolMetadata.http_method and path_template must either both be set or both be None."
            )
        if self.http_method is not None and self.path_template is not None:
            key = (self.http_method, self.path_template)
            if key not in ALLOWED_OPERATION_KEYS:
                raise ValueError(
                    f"Bank operation {self.http_method} {self.path_template} is not in the Stage 5A allowlist."
                )
        if self.produces_financial_proposal and self.read_only:
            raise ValueError(
                "A tool that produces a financial proposal cannot be marked read_only=True."
            )
        return self


def _validate_tool_name(name: object) -> str:
    if not isinstance(name, str):
        raise InvalidToolDefinitionError("Tool name must be a string.")
    if not name or len(name) > _MAX_TOOL_NAME_LENGTH:
        raise InvalidToolDefinitionError(
            f"Tool name must be between 1 and {_MAX_TOOL_NAME_LENGTH} characters."
        )
    if TOOL_NAME_PATTERN.fullmatch(name) is None:
        raise InvalidToolDefinitionError(
            f"Tool name {name!r} must be lowercase snake_case without leading, trailing, or repeated underscores."
        )
    return name


def _validate_description(description: object) -> str:
    if not isinstance(description, str):
        raise InvalidToolDefinitionError("Tool description must be a string.")
    stripped = description.strip()
    if not stripped:
        raise InvalidToolDefinitionError("Tool description must not be blank.")
    if len(stripped) > _MAX_DESCRIPTION_LENGTH:
        raise InvalidToolDefinitionError(
            f"Tool description must be at most {_MAX_DESCRIPTION_LENGTH} characters."
        )
    if any(not ch.isprintable() for ch in stripped):
        raise InvalidToolDefinitionError(
            "Tool description must contain only printable characters."
        )
    return stripped


def _validate_and_serialize_args_schema(args_schema: object) -> str:
    if (
        not isinstance(args_schema, type)
        or not issubclass(args_schema, BaseModel)
        or args_schema is BaseModel
    ):
        raise InvalidToolDefinitionError(
            "args_schema must be a concrete Pydantic BaseModel subclass."
        )
    if args_schema.model_config.get("extra") != "forbid":
        raise InvalidToolDefinitionError(
            f"args_schema {args_schema.__name__!r} must set model_config extra='forbid'."
        )

    try:
        schema = args_schema.model_json_schema()
    except Exception:
        raise InvalidToolDefinitionError(
            f"Failed to generate JSON Schema for args_schema {args_schema.__name__!r}."
        ) from None

    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise InvalidToolDefinitionError(
            f"args_schema {args_schema.__name__!r} must generate an object JSON Schema."
        )
    if schema.get("additionalProperties") is not False:
        raise InvalidToolDefinitionError(
            f"args_schema {args_schema.__name__!r} JSON Schema must set additionalProperties=false."
        )

    defs = schema.get("$defs")
    if isinstance(defs, dict):
        for def_name, def_schema in defs.items():
            if (
                isinstance(def_schema, dict)
                and def_schema.get("type") == "object"
                and def_schema.get("additionalProperties") is not False
            ):
                raise InvalidToolDefinitionError(
                    f"Nested object schema {def_name!r} inside {args_schema.__name__!r} "
                    "must set additionalProperties=false."
                )

    try:
        return json.dumps(schema, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError):
        raise InvalidToolDefinitionError(
            f"args_schema {args_schema.__name__!r} JSON Schema must be strictly JSON-serializable."
        ) from None


def _validate_callable(value: object, *, label: str) -> None:
    if not callable(value) or isinstance(value, type):
        raise InvalidToolDefinitionError(
            f"{label} must be an explicit callable function or method, not {type(value).__name__}."
        )
    if inspect.iscoroutinefunction(value):
        raise InvalidToolDefinitionError(
            f"{label} must be synchronous; async handlers are not supported."
        )


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """Immutable definition of an application-approved Agent tool."""

    name: str
    description: str
    args_schema: type[BaseModel]
    handler: ToolHandler
    metadata: ToolMetadata
    raw_validator: RawArgsValidator | None = None
    requires_application_idempotency_key: bool = False
    _cached_schema_json: str = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        validated_name = _validate_tool_name(self.name)
        validated_description = _validate_description(self.description)
        schema_json = _validate_and_serialize_args_schema(self.args_schema)
        _validate_callable(self.handler, label="handler")
        if self.raw_validator is not None:
            _validate_callable(self.raw_validator, label="raw_validator")
        if not isinstance(self.metadata, ToolMetadata):
            raise InvalidToolDefinitionError(
                "metadata must be a ToolMetadata instance."
            )
        if type(self.requires_application_idempotency_key) is not bool:
            raise InvalidToolDefinitionError(
                "requires_application_idempotency_key must be a boolean."
            )
        if self.requires_application_idempotency_key and self.metadata.read_only:
            raise InvalidToolDefinitionError(
                "A read-only tool cannot require an application idempotency key."
            )

        object.__setattr__(self, "name", validated_name)
        object.__setattr__(self, "description", validated_description)
        object.__setattr__(self, "_cached_schema_json", schema_json)

    def args_json_schema(self) -> dict[str, Any]:
        """Return a fresh, unaliased copy of the tool's argument JSON Schema."""
        parsed: dict[str, Any] = json.loads(self._cached_schema_json)
        return parsed

    def to_llm_schema(self) -> dict[str, Any]:
        """Return an LLM-consumable tool declaration without handler or internal refs."""
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.args_json_schema(),
        }
