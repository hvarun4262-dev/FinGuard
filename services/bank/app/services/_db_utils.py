"""Shared database transaction and error-sanitization helpers for domain services."""

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.exceptions import (
    AuditIntegrityError,
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    PersistenceError,
    ValidationDomainError,
)


def _extract_pg_raise_message(exc: SQLAlchemyError) -> str | None:
    """Return safe trigger RAISE EXCEPTION message text without SQL or credentials."""
    orig = getattr(exc, "orig", None)
    if orig is None:
        return None
    if type(orig).__name__ == "RaiseException":
        diag = getattr(orig, "diag", None)
        primary = getattr(diag, "message_primary", None) if diag is not None else None
        if isinstance(primary, str) and primary.strip():
            return primary.strip()
        raw = str(orig).splitlines()[0].strip()
        return raw if raw else None
    return None


def _extract_pg_sqlstate(exc: SQLAlchemyError) -> str | None:
    """Extract PostgreSQL SQLSTATE code from a driver exception if present."""
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None)
    return str(sqlstate) if sqlstate else None


def map_sqlalchemy_error(
    exc: SQLAlchemyError,
    *,
    conflict_message: str = "Operation conflicts with an existing record.",
    validation_message: str = "Operation violates database domain constraints.",
) -> Exception:
    """Translate SQLAlchemy/driver exceptions into sanitized domain exceptions."""
    raise_msg = _extract_pg_raise_message(exc)
    if raise_msg is not None:
        lower_msg = raise_msg.lower()
        if "sod violation" in lower_msg or "unauthorized approver_type" in lower_msg or "unauthorized reviewer_type" in lower_msg:
            return AuthorizationRequiredError(raise_msg)
        if (
            "payment status transition" in lower_msg
            or "reservation status transition" in lower_msg
            or "approval status transition" in lower_msg
            or "review_clearances status transition" in lower_msg
            or "terminal state" in lower_msg
        ):
            return InvalidStateTransitionError(raise_msg)
        if "audit hash-chain" in lower_msg or 'table "audit_events"' in lower_msg:
            return AuditIntegrityError(raise_msg)
        if (
            "reconciliation violation" in lower_msg
            or "ledger" in lower_msg
            or 'table "ledger_entries"' in lower_msg
        ):
            return LedgerIntegrityError(raise_msg)
        return ValidationDomainError(raise_msg)

    sqlstate = _extract_pg_sqlstate(exc)
    if sqlstate == "42501":
        return AuthorizationRequiredError(
            "Database role lacks required privilege for the requested operation."
        )

    if isinstance(exc, IntegrityError):
        if sqlstate == "23505":
            return ConflictError(conflict_message)
        if sqlstate in {"23503", "23514", "23502"}:
            return ValidationDomainError(validation_message)

        orig_lower = str(getattr(exc, "orig", "")).lower()
        if "unique constraint" in orig_lower or "duplicate key" in orig_lower:
            return ConflictError(conflict_message)
        if (
            "check constraint" in orig_lower
            or "foreign key constraint" in orig_lower
            or "not null constraint" in orig_lower
        ):
            return ValidationDomainError(validation_message)
        return ConflictError(conflict_message)

    return PersistenceError("Database operation failed due to an internal persistence error.")


def commit_session(
    session: Session,
    *,
    conflict_message: str = "Operation conflicts with an existing record.",
    validation_message: str = "Operation violates database domain constraints.",
) -> None:
    """Commit the current transaction or roll back and raise a sanitized domain error."""
    try:
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        raise map_sqlalchemy_error(
            exc,
            conflict_message=conflict_message,
            validation_message=validation_message,
        ) from None


def flush_session(
    session: Session,
    *,
    conflict_message: str = "Operation conflicts with an existing record.",
    validation_message: str = "Operation violates database domain constraints.",
) -> None:
    """Flush pending changes or roll back and raise a sanitized domain error."""
    try:
        session.flush()
    except SQLAlchemyError as exc:
        session.rollback()
        raise map_sqlalchemy_error(
            exc,
            conflict_message=conflict_message,
            validation_message=validation_message,
        ) from None
