"""Structured error taxonomy for Stage 5D checkpointing and workflow lifecycle."""

from __future__ import annotations

from app.failures import redact_secret


class PersistenceError(Exception):
    """Base error for Agent-owned checkpoint storage and workflow lifecycle failures."""

    default_code: str = "CHECKPOINT_STORAGE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        secret_to_redact: str | None = None,
    ) -> None:
        safe = redact_secret(message, secret_to_redact)
        super().__init__(safe)
        self.message = safe
        self.code = code if code is not None else self.default_code


class CheckpointStorageError(PersistenceError):
    """Raised when reading or writing durable workflow state fails."""

    default_code = "CHECKPOINT_STORAGE_ERROR"


class CorruptCheckpointError(PersistenceError):
    """Raised when stored checkpoint bytes cannot be safely validated."""

    default_code = "CORRUPT_CHECKPOINT"


class WorkflowNotFoundError(PersistenceError):
    """Raised on missing or unauthorized workflow access (non-enumerating)."""

    default_code = "WORKFLOW_NOT_FOUND"


class WorkflowAlreadyExistsError(PersistenceError):
    """Raised when creating a workflow with an already-used identifier."""

    default_code = "WORKFLOW_ALREADY_EXISTS"


class WorkflowExpiredError(PersistenceError):
    """Raised when resuming or modifying an expired workflow."""

    default_code = "WORKFLOW_EXPIRED"


class InvalidStatusTransitionError(PersistenceError):
    """Raised on disallowed lifecycle transitions (e.g., resuming a completed workflow)."""

    default_code = "INVALID_STATUS_TRANSITION"


class ConcurrentResumeError(PersistenceError):
    """Raised when another resume request currently holds the workflow lease."""

    default_code = "WORKFLOW_CONCURRENT_RESUME"
