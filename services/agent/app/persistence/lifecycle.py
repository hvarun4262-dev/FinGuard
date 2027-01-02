"""Explicit workflow lifecycle statuses, transitions, and identifier validation."""

from __future__ import annotations

import re

from app.persistence.errors import InvalidStatusTransitionError

WORKFLOW_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

ACTIVE_NON_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"created", "initialized", "running", "paused", "awaiting_human_review"}
)

RESUMABLE_STATUSES: frozenset[str] = frozenset({"paused", "awaiting_human_review"})

TERMINAL_STATUSES: frozenset[str] = frozenset(
    {
        "completed",
        "failed",
        "cancelled",
        "expired",
        "insufficient_information",
        "proposal_blocked",
        "max_iterations_reached",
        "invalid_request",
    }
)

VALID_LIFECYCLE_TRANSITIONS: dict[str, frozenset[str]] = {
    "created": frozenset({"initialized", "running", "cancelled", "expired", "failed", "invalid_request"}),
    "initialized": frozenset(
        {
            "running",
            "paused",
            "awaiting_human_review",
            "completed",
            "failed",
            "insufficient_information",
            "proposal_blocked",
            "max_iterations_reached",
            "invalid_request",
            "cancelled",
            "expired",
        }
    ),
    "running": frozenset(
        {
            "running",
            "paused",
            "awaiting_human_review",
            "completed",
            "failed",
            "insufficient_information",
            "proposal_blocked",
            "max_iterations_reached",
            "invalid_request",
            "cancelled",
            "expired",
        }
    ),
    "paused": frozenset({"running", "awaiting_human_review", "completed", "failed", "cancelled", "expired"}),
    "awaiting_human_review": frozenset(
        {"running", "paused", "completed", "failed", "cancelled", "expired"}
    ),
    "completed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "expired": frozenset(),
    "insufficient_information": frozenset(),
    "proposal_blocked": frozenset(),
    "max_iterations_reached": frozenset(),
    "invalid_request": frozenset(),
}


def validate_workflow_id(value: object) -> str | None:
    """Return ``value`` if it is a safe workflow identifier, else None."""
    if type(value) is not str:
        return None
    if WORKFLOW_ID_RE.fullmatch(value) is None:
        return None
    return value


def is_valid_transition(from_status: str, to_status: str) -> bool:
    """Return True iff transitioning ``from_status`` -> ``to_status`` is permitted."""
    allowed = VALID_LIFECYCLE_TRANSITIONS.get(from_status)
    return allowed is not None and to_status in allowed


def require_valid_transition(from_status: str, to_status: str) -> None:
    """Raise ``InvalidStatusTransitionError`` if a lifecycle transition is disallowed."""
    if not is_valid_transition(from_status, to_status):
        raise InvalidStatusTransitionError(
            f"Workflow transition from {from_status!r} to {to_status!r} is not permitted."
        )
