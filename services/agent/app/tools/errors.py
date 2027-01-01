"""Structured error types for the Agent Service Tool Definition, Registry, and Executor."""

from __future__ import annotations

from app.failures import redact_secret

_MAX_ERROR_CODE_LEN = 64


class ToolSystemError(Exception):
    """Base exception for application-side Tool Definition and Registry failures."""

    default_code: str = "TOOL_SYSTEM_ERROR"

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
        resolved_code = code if code is not None else self.default_code
        self.code = resolved_code[:_MAX_ERROR_CODE_LEN]

    def to_dict(self) -> dict[str, str]:
        """Return a sanitized JSON-safe error dictionary."""
        return {"code": self.code, "message": self.message}


class InvalidToolDefinitionError(ToolSystemError):
    """Raised when a tool definition, schema, handler, or metadata is invalid."""

    default_code = "INVALID_TOOL_DEFINITION"


class DuplicateToolError(ToolSystemError):
    """Raised when registering a tool whose exact name is already registered."""

    default_code = "DUPLICATE_TOOL"


class UnknownToolError(ToolSystemError):
    """Raised when attempting to retrieve an unregistered tool name."""

    default_code = "UNKNOWN_TOOL"


class RegistrySealedError(ToolSystemError):
    """Raised when attempting to register a tool on a sealed ToolRegistry."""

    default_code = "REGISTRY_SEALED"
