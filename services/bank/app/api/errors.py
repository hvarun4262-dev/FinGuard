"""HTTP exception mapping for FinGuard Bank Service domain errors."""

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from app.exceptions import (
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuditIntegrityError,
    AuthorizationRequiredError,
    ConflictError,
    ExecutionOutcomeUncertainError,
    FinGuardDomainError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    NotFoundError,
    PersistenceError,
    PolicyConfigurationUnavailableError,
    ProposalRateLimitUnavailableError,
    RateLimitExceededError,
    ReversalPolicyUnavailableError,
    ValidationDomainError,
)


def _error_response(status_code: int, detail: str) -> JSONResponse:
    """Build a standard FastAPI-compatible JSON error payload."""
    return JSONResponse(status_code=status_code, content={"detail": detail})


def _status_code_for_domain_error(exc: FinGuardDomainError) -> int:
    """Map a domain exception to its deterministic HTTP status code."""
    if isinstance(exc, AuthorizationRequiredError):
        return status.HTTP_403_FORBIDDEN
    if isinstance(exc, NotFoundError):
        return status.HTTP_404_NOT_FOUND
    if isinstance(
        exc,
        (
            PolicyConfigurationUnavailableError,
            ProposalRateLimitUnavailableError,
            ApprovalKeyUnavailableError,
            ExecutionOutcomeUncertainError,
            ReversalPolicyUnavailableError,
        ),
    ):
        return status.HTTP_503_SERVICE_UNAVAILABLE
    if isinstance(
        exc,
        (
            InvalidStateTransitionError,
            IdempotencyConflictError,
            ConflictError,
            LedgerIntegrityError,
            AuditIntegrityError,
            ApprovalSignatureError,
            ApprovalExpiredError,
        ),
    ):
        return status.HTTP_409_CONFLICT
    if isinstance(exc, ValidationDomainError):
        return status.HTTP_422_UNPROCESSABLE_ENTITY
    if isinstance(exc, RateLimitExceededError):
        return status.HTTP_429_TOO_MANY_REQUESTS
    if isinstance(exc, PersistenceError):
        return status.HTTP_500_INTERNAL_SERVER_ERROR
    return status.HTTP_400_BAD_REQUEST


async def handle_domain_error(
    _request: Request,
    exc: FinGuardDomainError,
) -> JSONResponse:
    """Translate sanitized domain exceptions into consistent JSON error responses."""
    status_code = _status_code_for_domain_error(exc)
    detail = (
        "Database operation failed due to an internal persistence error."
        if isinstance(exc, PersistenceError)
        else str(exc)
    )
    response = _error_response(status_code, detail)
    if isinstance(exc, RateLimitExceededError):
        response.headers["Retry-After"] = str(exc.retry_after_seconds)
    return response


def register_exception_handlers(application: FastAPI) -> None:
    """Register shared domain exception handlers on the FastAPI application."""
    application.add_exception_handler(
        FinGuardDomainError,
        handle_domain_error,  # type: ignore[arg-type]
    )
