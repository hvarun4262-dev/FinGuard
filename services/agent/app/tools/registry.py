"""Central, sealed-capable registry for explicitly approved Agent tools.

Only application-controlled initialization may register tools. Dynamic imports,
``eval``/``exec``, runtime mutation, replacement, or model-initiated registration
are strictly unsupported.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from app.failures import redact_secret
from app.tools.definitions import ToolDefinition
from app.tools.errors import (
    DuplicateToolError,
    InvalidToolDefinitionError,
    RegistrySealedError,
    UnknownToolError,
)


class ToolRegistry:
    """Explicit registry storing immutable ``ToolDefinition`` instances by exact name."""

    def __init__(self, tools: Iterable[ToolDefinition] = ()) -> None:
        self._tools: dict[str, ToolDefinition] = {}
        self._sealed: bool = False
        for tool in tools:
            self.register(tool)

    def __repr__(self) -> str:
        return (
            f"ToolRegistry(tools={list(self.list_names())!r}, "
            f"sealed={self._sealed!r})"
        )

    def __len__(self) -> int:
        return len(self._tools)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._tools

    def __iter__(self) -> Iterator[str]:
        return iter(self.list_names())

    @property
    def is_sealed(self) -> bool:
        """Return True once further tool registrations are permanently disabled."""
        return self._sealed

    def seal(self) -> None:
        """Prevent any subsequent calls to ``register`` on this registry."""
        self._sealed = True

    def register(self, tool: ToolDefinition) -> None:
        """Register an immutable ``ToolDefinition`` explicitly by its exact name."""
        if self._sealed:
            raise RegistrySealedError(
                "Tool registry is sealed and cannot accept new registrations."
            )
        if not isinstance(tool, ToolDefinition):
            raise InvalidToolDefinitionError(
                "Only ToolDefinition instances may be registered."
            )
        if tool.name in self._tools:
            raise DuplicateToolError(
                f"Tool {tool.name!r} is already registered."
            )
        self._tools[tool.name] = tool

    def has_tool(self, name: object) -> bool:
        """Return True iff ``name`` is an exact string key in this registry."""
        return isinstance(name, str) and name in self._tools

    def get(self, name: object) -> ToolDefinition:
        """Retrieve a registered ``ToolDefinition`` by exact name or raise ``UnknownToolError``."""
        if not isinstance(name, str):
            raise UnknownToolError("Tool name must be a string.")
        tool = self._tools.get(name)
        if tool is None:
            safe_name = redact_secret(name)
            raise UnknownToolError(f"Tool {safe_name!r} is not registered.")
        return tool

    def list_names(self) -> tuple[str, ...]:
        """Return an immutable sorted tuple of registered tool names."""
        return tuple(sorted(self._tools.keys()))

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        """Return an immutable tuple of registered definitions ordered by name."""
        return tuple(self._tools[name] for name in sorted(self._tools.keys()))

    def export_schemas(self) -> list[dict[str, Any]]:
        """Export fresh LLM-consumable tool declarations in deterministic name order."""
        return [self._tools[name].to_llm_schema() for name in sorted(self._tools.keys())]
