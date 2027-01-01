"""Unit tests for the central ToolRegistry."""

from __future__ import annotations

import pytest

from app.llm import MockScenario, MockToolSelectionModel, ToolSelectionRequest
from app.tools.definitions import ToolArgumentsModel, ToolDefinition, ToolMetadata
from app.tools.errors import (
    DuplicateToolError,
    InvalidToolDefinitionError,
    RegistrySealedError,
    UnknownToolError,
)
from app.tools.registry import ToolRegistry


class _AlphaArgs(ToolArgumentsModel):
    value: int


class _BetaArgs(ToolArgumentsModel):
    label: str


def _make_tool(name: str, schema: type[ToolArgumentsModel]) -> ToolDefinition:
    return ToolDefinition(
        name=name,
        description=f"Synthetic tool {name}.",
        args_schema=schema,
        handler=lambda args: args.model_dump(mode="json"),
        metadata=ToolMetadata(category="testing", read_only=True),
    )


def test_register_retrieve_list_and_export_schemas() -> None:
    registry = ToolRegistry()
    alpha = _make_tool("alpha_tool", _AlphaArgs)
    beta = _make_tool("beta_tool", _BetaArgs)

    registry.register(beta)
    registry.register(alpha)

    assert len(registry) == 2
    assert "alpha_tool" in registry
    assert registry.has_tool("beta_tool") is True
    assert registry.has_tool("ALPHA_TOOL") is False
    assert registry.has_tool({"unhashable": True}) is False
    assert ({"unhashable": True} in registry) is False

    assert registry.list_names() == ("alpha_tool", "beta_tool")
    assert list(registry) == ["alpha_tool", "beta_tool"]
    assert registry.get("alpha_tool") is alpha
    assert registry.list_tools() == (alpha, beta)

    schemas = registry.export_schemas()
    assert [entry["name"] for entry in schemas] == ["alpha_tool", "beta_tool"]
    schemas[0]["parameters"]["additionalProperties"] = True
    assert registry.export_schemas()[0]["parameters"]["additionalProperties"] is False
    assert "alpha_tool" in repr(registry)


def test_reject_duplicate_invalid_and_unknown_tools() -> None:
    first = _make_tool("alpha_tool", _AlphaArgs)
    duplicate = _make_tool("alpha_tool", _BetaArgs)
    registry = ToolRegistry([first])

    with pytest.raises(DuplicateToolError):
        registry.register(duplicate)
    assert registry.get("alpha_tool") is first

    with pytest.raises(InvalidToolDefinitionError):
        registry.register("not_a_tool")  # type: ignore[arg-type]

    for bad_lookup in ("missing_tool", "ALPHA_TOOL", " alpha_tool ", 123, None):
        with pytest.raises(UnknownToolError):
            registry.get(bad_lookup)


def test_seal_prevents_subsequent_registrations_and_model_mutation() -> None:
    registry = ToolRegistry([_make_tool("alpha_tool", _AlphaArgs)])
    assert registry.is_sealed is False
    registry.seal()
    assert registry.is_sealed is True

    with pytest.raises(RegistrySealedError):
        registry.register(_make_tool("beta_tool", _BetaArgs))
    assert registry.list_names() == ("alpha_tool",)

    # No mutating or dynamic-registration APIs exist on ToolRegistry.
    for forbidden_attr in (
        "unregister",
        "remove",
        "replace",
        "clear",
        "register_from_string",
        "import_tool",
        "__setitem__",
    ):
        assert not hasattr(registry, forbidden_attr)

    # Simulated model output attempting to register a tool cannot alter the registry.
    mock_llm = MockToolSelectionModel(
        [
            MockScenario(
                scenario_id="inject_tool",
                tool_name="register_tool",
                arguments={"name": "evil_exec", "handler": "os.system"},
            )
        ]
    )
    response = mock_llm.select_tool(ToolSelectionRequest(scenario_id="inject_tool"))
    assert response.tool_call is not None
    assert registry.has_tool(response.tool_call.tool_name) is False
    assert registry.list_names() == ("alpha_tool",)
