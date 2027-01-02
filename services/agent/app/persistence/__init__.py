"""Agent-owned durable SQLite checkpoint persistence and workflow lifecycle."""

from app.persistence.errors import (
    CheckpointStorageError,
    ConcurrentResumeError,
    CorruptCheckpointError,
    InvalidStatusTransitionError,
    PersistenceError,
    WorkflowAlreadyExistsError,
    WorkflowExpiredError,
    WorkflowNotFoundError,
)
from app.persistence.lifecycle import (
    ACTIVE_NON_TERMINAL_STATUSES,
    RESUMABLE_STATUSES,
    TERMINAL_STATUSES,
    VALID_LIFECYCLE_TRANSITIONS,
    is_valid_transition,
    require_valid_transition,
    validate_workflow_id,
)
from app.persistence.serializer import FINGUARD_SERDE_TYPE, FinguardCheckpointSerializer
from app.persistence.store import WorkflowRecord, WorkflowStore

__all__ = [
    "ACTIVE_NON_TERMINAL_STATUSES",
    "CheckpointStorageError",
    "ConcurrentResumeError",
    "CorruptCheckpointError",
    "FINGUARD_SERDE_TYPE",
    "FinguardCheckpointSerializer",
    "InvalidStatusTransitionError",
    "PersistenceError",
    "RESUMABLE_STATUSES",
    "TERMINAL_STATUSES",
    "VALID_LIFECYCLE_TRANSITIONS",
    "WorkflowAlreadyExistsError",
    "WorkflowExpiredError",
    "WorkflowNotFoundError",
    "WorkflowRecord",
    "WorkflowStore",
    "is_valid_transition",
    "require_valid_transition",
    "validate_workflow_id",
]
