"""Structured, credential-safe failure taxonomy for the Agent Service Bank API client.

Distinguishes definite failures (safe to treat as not accepted by the Bank Service)
from uncertain proposal submission outcomes (where the Bank Service may have
committed the proposal despite a timeout, disconnect, 5xx, or malformed 201 body).
"""

from __future__ import annotations

from typing import Literal

OutcomeCertainty = Literal["definite", "uncertain"]

_MAX_ERROR_MESSAGE_LENGTH = 300


def redact_secret(text: str, secret: str | None = None) -> str:
    """Remove any occurrence of ``secret`` and bound message length safely."""
    sanitized = text.replace("\r", " ").replace("\n", " ").strip()
    if secret:
        sanitized = sanitized.replace(secret, "[REDACTED]")
    if len(sanitized) > _MAX_ERROR_MESSAGE_LENGTH:
        sanitized = f"{sanitized[: _MAX_ERROR_MESSAGE_LENGTH - 3]}..."
    return sanitized


def parse_retry_after_seconds(header_value: str | None) -> int | None:
    """Parse an integer ``Retry-After`` header value safely without raising."""
    if header_value is None:
        return None
    stripped = header_value.strip()
    if not stripped.isdigit():
        return None
    parsed = int(stripped)
    return parsed if parsed >= 0 else None


class BankClientError(Exception):
    """Base exception for all Bank API client failures (never holds credentials)."""

    default_code: str = "BANK_CLIENT_ERROR"
    default_certainty: OutcomeCertainty = "definite"
    default_retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        outcome_certainty: OutcomeCertainty | None = None,
        retryable: bool | None = None,
        idempotency_key: str | None = None,
        retry_after_seconds: int | None = None,
        secret_to_redact: str | None = None,
    ) -> None:
        safe_message = redact_secret(message, secret_to_redact)
        super().__init__(safe_message)
        self.message = safe_message
        self.code = code if code is not None else self.default_code
        self.status_code = status_code
        self.outcome_certainty: OutcomeCertainty = (
            outcome_certainty
            if outcome_certainty is not None
            else self.default_certainty
        )
        self.retryable = (
            retryable if retryable is not None else self.default_retryable
        )
        self.idempotency_key = idempotency_key
        self.retry_after_seconds = retry_after_seconds

    @property
    def is_outcome_uncertain(self) -> bool:
        """Return True when a proposal submission's server-side fate is unknown."""
        return self.outcome_certainty == "uncertain"

    def to_dict(self) -> dict[str, object]:
        """Return a sanitized, JSON-safe summary dictionary for callers/logging."""
        payload: dict[str, object] = {
            "code": self.code,
            "message": self.message,
            "status_code": self.status_code,
            "outcome_certainty": self.outcome_certainty,
            "retryable": self.retryable,
        }
        if self.idempotency_key is not None:
            payload["idempotency_key"] = self.idempotency_key
        if self.retry_after_seconds is not None:
            payload["retry_after_seconds"] = self.retry_after_seconds
        return payload


class DisallowedOperationError(BankClientError):
    """Raised if an internal request targets an operation outside the allowlist."""

    default_code = "DISALLOWED_OPERATION"
    default_certainty = "definite"
    default_retryable = False


class BankAuthenticationError(BankClientError):
    """Raised on HTTP 401 authentication failure (invalid, missing, or expired token)."""

    default_code = "BANK_AUTH_FAILED"
    default_certainty = "definite"
    default_retryable = False


class BankAuthorizationError(BankClientError):
    """Raised on HTTP 403 authorization failure (insufficient scope/permissions)."""

    default_code = "BANK_ACCESS_DENIED"
    default_certainty = "definite"
    default_retryable = False


class BankNotFoundError(BankClientError):
    """Raised on HTTP 404 (missing entity or non-enumerating unauthorized account)."""

    default_code = "BANK_RESOURCE_NOT_FOUND"
    default_certainty = "definite"
    default_retryable = False


class BankConflictError(BankClientError):
    """Raised on HTTP 409 conflict (e.g., idempotency conflict or duplicate active payment)."""

    default_code = "BANK_CONFLICT"
    default_certainty = "definite"
    default_retryable = False


class BankValidationError(BankClientError):
    """Raised on HTTP 422 request validation failure."""

    default_code = "BANK_VALIDATION_ERROR"
    default_certainty = "definite"
    default_retryable = False


class BankConnectionError(BankClientError):
    """Raised when establishing a network connection to the Bank Service fails."""

    default_code = "BANK_CONNECTION_FAILED"
    default_certainty = "definite"
    default_retryable = True


class BankTimeoutError(BankClientError):
    """Raised when a non-mutating request or connection attempt times out."""

    default_code = "BANK_REQUEST_TIMEOUT"
    default_certainty = "definite"
    default_retryable = True


class BankRateLimitError(BankClientError):
    """Raised on HTTP 429 rate-limit response from the Bank Service."""

    default_code = "BANK_RATE_LIMITED"
    default_certainty = "definite"
    default_retryable = True


class BankServiceUnavailableError(BankClientError):
    """Raised on HTTP 502/503/504 upstream unavailability for safe read operations."""

    default_code = "BANK_SERVICE_UNAVAILABLE"
    default_certainty = "definite"
    default_retryable = True


class BankInvalidResponseError(BankClientError):
    """Raised when the Bank Service returns malformed JSON, bad content type, or schema drift."""

    default_code = "BANK_INVALID_RESPONSE"
    default_certainty = "definite"
    default_retryable = False


class BankApiUnexpectedError(BankClientError):
    """Raised on unexpected HTTP status codes or unmapped API failures."""

    default_code = "BANK_UNEXPECTED_ERROR"
    default_certainty = "definite"
    default_retryable = False


class ProposalOutcomeUncertainError(BankClientError):
    """Raised when a proposal submission may have been processed but outcome is unknown.

    Callers MUST NOT treat this as a definite rejection and MUST NOT generate a
    new ``idempotency_key`` to resubmit blindly. Any subsequent retry or lookup
    must reuse the original ``idempotency_key`` for the exact same proposal.
    """

    default_code = "PROPOSAL_OUTCOME_UNCERTAIN"
    default_certainty = "uncertain"
    default_retryable = False

    def __init__(
        self,
        message: str,
        *,
        idempotency_key: str,
        cause_code: str = "OUTCOME_UNKNOWN",
        status_code: int | None = None,
        secret_to_redact: str | None = None,
    ) -> None:
        super().__init__(
            message,
            code="PROPOSAL_OUTCOME_UNCERTAIN",
            status_code=status_code,
            outcome_certainty="uncertain",
            retryable=False,
            idempotency_key=idempotency_key,
            secret_to_redact=secret_to_redact,
        )
        self.cause_code = cause_code

    def to_dict(self) -> dict[str, object]:
        payload = super().to_dict()
        payload["cause_code"] = self.cause_code
        return payload
