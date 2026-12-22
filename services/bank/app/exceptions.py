"""Domain exceptions for the FinGuard Bank Service.

These exceptions represent validated domain, business-rule, authorization, and
integrity failures independently of HTTP transport details. Error messages are
kept free of database credentials, connection strings, and raw SQL internals.
"""


class FinGuardDomainError(Exception):
    """Base exception for all FinGuard Bank Service domain errors."""


class ValidationDomainError(FinGuardDomainError):
    """Raised when domain inputs violate business or structural invariants."""


class NotFoundError(FinGuardDomainError):
    """Raised when a requested domain entity does not exist."""


class ConflictError(FinGuardDomainError):
    """Raised on uniqueness, active-lock, or state conflict violations."""


class InvalidStateTransitionError(ConflictError):
    """Raised when an entity lifecycle transition is illegal or terminal."""


class IdempotencyConflictError(ConflictError):
    """Raised when an idempotency key is reused with differing parameters."""


class AuthorizationRequiredError(FinGuardDomainError):
    """Raised when an operation lacks required principal or gateway authorization."""


class LedgerIntegrityError(FinGuardDomainError):
    """Raised when double-entry posting or balance reconciliation rules fail."""


class AuditIntegrityError(FinGuardDomainError):
    """Raised when audit hash-chain continuity or verification fails."""


class PersistenceError(FinGuardDomainError):
    """Raised when database persistence fails unexpectedly without leaking SQL."""


class RateLimitExceededError(FinGuardDomainError):
    """Raised when a principal exceeds the configured proposal-attempt limit."""

    def __init__(
        self,
        message: str = "Proposal attempt limit exceeded. Retry later.",
        *,
        retry_after_seconds: int = 1,
    ) -> None:
        super().__init__(message)
        self.retry_after_seconds = max(1, int(retry_after_seconds))


class ProposalRateLimitUnavailableError(FinGuardDomainError):
    """Raised fail-closed when proposal-attempt limiting is unconfigured or unavailable."""
