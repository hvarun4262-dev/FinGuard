"""Unit tests for strict immutable ToolDefinition validation and schema export."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

from pydantic import BaseModel, ValidationError
import pytest

from app.tools.definitions import ToolArgumentsModel, ToolDefinition, ToolMetadata
from app.tools.errors import InvalidToolDefinitionError


class _StrictSampleArgs(ToolArgumentsModel):
    item_id: str
    count: int = 1


class _PermissiveArgs(BaseModel):
    item_id: str


class _PermissiveNested(BaseModel):
    note: str


class _OuterWithPermissiveNested(ToolArgumentsModel):
    nested: _PermissiveNested


def _sample_handler(args: _StrictSampleArgs) -> dict[str, object]:
    return {"item_id": args.item_id, "count": args.count}


async def _async_handler(_args: _StrictSampleArgs) -> dict[str, object]:
    return {}


def _valid_metadata() -> ToolMetadata:
    return ToolMetadata(category="testing", read_only=True)


def test_valid_tool_definition_exports_unaliased_llm_schema() -> None:
    tool = ToolDefinition(
        name="sample_lookup",
        description="Look up a synthetic sample item.",
        args_schema=_StrictSampleArgs,
        handler=_sample_handler,
        metadata=_valid_metadata(),
    )

    assert tool.name == "sample_lookup"
    assert tool.description == "Look up a synthetic sample item."
    assert tool.args_schema is _StrictSampleArgs

    schema_copy_1 = tool.args_json_schema()
    assert schema_copy_1["type"] == "object"
    assert schema_copy_1["additionalProperties"] is False
    schema_copy_1["properties"]["injected"] = {"type": "string"}

    schema_copy_2 = tool.args_json_schema()
    assert "injected" not in schema_copy_2["properties"]

    llm_schema = tool.to_llm_schema()
    assert set(llm_schema.keys()) == {"name", "description", "parameters"}
    assert llm_schema["name"] == "sample_lookup"
    assert llm_schema["description"] == "Look up a synthetic sample item."
    assert "handler" not in llm_schema
    assert "metadata" not in llm_schema
    llm_schema["parameters"]["additionalProperties"] = True
    assert tool.args_json_schema()["additionalProperties"] is False


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "Uppercase",
        "list-accounts",
        "list.accounts",
        "list/accounts",
        "_leading",
        "trailing_",
        "double__underscore",
        "1starts_with_digit",
        "a" * 65,
        123,
    ],
)
def test_invalid_tool_names_rejected(bad_name: object) -> None:
    with pytest.raises(InvalidToolDefinitionError):
        ToolDefinition(
            name=bad_name,  # type: ignore[arg-type]
            description="Valid description.",
            args_schema=_StrictSampleArgs,
            handler=_sample_handler,
            metadata=_valid_metadata(),
        )


@pytest.mark.parametrize(
    "bad_description",
    [
        "",
        "   ",
        "Line one\nLine two",
        "Tab\there",
        "x" * 501,
        42,
    ],
)
def test_invalid_tool_descriptions_rejected(bad_description: object) -> None:
    with pytest.raises(InvalidToolDefinitionError):
        ToolDefinition(
            name="valid_tool",
            description=bad_description,  # type: ignore[arg-type]
            args_schema=_StrictSampleArgs,
            handler=_sample_handler,
            metadata=_valid_metadata(),
        )


@pytest.mark.parametrize(
    "bad_schema",
    [
        dict,
        BaseModel,
        "not-a-schema",
        _PermissiveArgs,
        _OuterWithPermissiveNested,
    ],
)
def test_invalid_argument_schemas_rejected(bad_schema: object) -> None:
    with pytest.raises(InvalidToolDefinitionError):
        ToolDefinition(
            name="valid_tool",
            description="Valid description.",
            args_schema=bad_schema,  # type: ignore[arg-type]
            handler=_sample_handler,
            metadata=_valid_metadata(),
        )


@pytest.mark.parametrize(
    "bad_handler",
    [
        None,
        "module:func",
        _StrictSampleArgs,
        _async_handler,
    ],
)
def test_invalid_handlers_rejected(bad_handler: object) -> None:
    with pytest.raises(InvalidToolDefinitionError):
        ToolDefinition(
            name="valid_tool",
            description="Valid description.",
            args_schema=_StrictSampleArgs,
            handler=bad_handler,  # type: ignore[arg-type]
            metadata=_valid_metadata(),
        )


def test_invalid_raw_validator_and_metadata_rejected() -> None:
    with pytest.raises(InvalidToolDefinitionError):
        ToolDefinition(
            name="valid_tool",
            description="Valid description.",
            args_schema=_StrictSampleArgs,
            handler=_sample_handler,
            metadata=_valid_metadata(),
            raw_validator=_async_handler,  # type: ignore[arg-type]
        )

    with pytest.raises(InvalidToolDefinitionError):
        ToolDefinition(
            name="valid_tool",
            description="Valid description.",
            args_schema=_StrictSampleArgs,
            handler=_sample_handler,
            metadata={"category": "testing", "read_only": True},  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        ToolMetadata(
            category="payments",
            read_only=True,
            http_method="POST",
            path_template="/api/v1/payments/{payment_id}/approve",
        )

    with pytest.raises(ValidationError):
        ToolMetadata(
            category="payments",
            read_only=True,
            produces_financial_proposal=True,
        )

    with pytest.raises(ValidationError):
        ToolMetadata(
            category="accounts",
            read_only=True,
            http_method="GET",
        )

    with pytest.raises(ValidationError):
        ToolMetadata(category="Invalid-Category", read_only=True)


def test_tool_definition_and_metadata_are_immutable() -> None:
    metadata = _valid_metadata()
    tool = ToolDefinition(
        name="immutable_tool",
        description="Immutability check tool.",
        args_schema=_StrictSampleArgs,
        handler=_sample_handler,
        metadata=metadata,
    )

    with pytest.raises((FrozenInstanceError, AttributeError)):
        tool.name = "tampered"  # type: ignore[misc]
    with pytest.raises((FrozenInstanceError, AttributeError)):
        tool.handler = lambda _args: {}  # type: ignore[misc]
    with pytest.raises((FrozenInstanceError, AttributeError, TypeError)):
        tool.extra_field = "bad"  # type: ignore[attr-defined]
    with pytest.raises(ValidationError):
        metadata.read_only = False  # type: ignore[misc]

    # Arguments model itself rejects mutation and extra fields.
    parsed = _StrictSampleArgs(item_id="abc")
    with pytest.raises(ValidationError):
        parsed.item_id = "xyz"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        _StrictSampleArgs(item_id="abc", extra_field=1)  # type: ignore[call-arg]

    # Sanity check: strict config keys are preserved on ToolArgumentsModel.
    assert ToolArgumentsModel.model_config.get("extra") == "forbid"
    assert ToolArgumentsModel.model_config.get("frozen") is True
    assert ToolArgumentsModel.model_config.get("str_strip_whitespace") is False
    assert ToolArgumentsModel.model_config.get("hide_input_in_errors") is True
