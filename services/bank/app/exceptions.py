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


class ApprovalCryptoError(FinGuardDomainError):
    """Base error for approval canonicalization, keyring, signing, or verification failures."""


class ApprovalKeyUnavailableError(ApprovalCryptoError):
    """Raised fail-closed when signing keyring configuration or key_id is unavailable/untrusted."""


class ApprovalSignatureError(ApprovalCryptoError):
    """Raised when an approval canonical version, algorithm, hash, or signature fails verification."""


class ApprovalExpiredError(ApprovalCryptoError):
    """Raised when an approval or review clearance is expired at evaluation time."""


class SeparationOfDutiesError(AuthorizationRequiredError):
    """Raised when an actor violates Stage 4 Separation of Duties identity rules."""

    def __init__(self, message: str, *, rule_code: str) -> None:
        super().__init__(message)
        self.rule_code = rule_code


class ExecutionOutcomeUncertainError(FinGuardDomainError):
    """Raised fail-closed (HTTP 503) when an execution outcome cannot be verified."""

    def __init__(
        self,
        message: str = "Execution outcome is uncertain; reconciliation is required.",
        *,
        reason_code: str = "EXECUTION_OUTCOME_UNCERTAIN",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class ReversalPolicyUnavailableError(FinGuardDomainError):
    """Raised fail-closed (HTTP 503) while high-value reversal dual control is unconfigured."""

    def __init__(
        self,
        message: str = (
            "Reversal execution is disabled because the high-value reversal "
            "dual-control threshold and approval workflow are not configured."
        ),
        *,
        reason_code: str = "REVERSAL_DUAL_CONTROL_POLICY_UNCONFIGURED",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class PolicyConfigurationUnavailableError(ConflictError):
    """Raised fail-closed (HTTP 503) when execution policy configuration is missing or invalid.

    Subclasses ``ConflictError`` to preserve backward compatibility with existing
    Stage 4E unit assertions while mapping explicitly to HTTP ``503`` and
    avoiding terminal invalidation of valid approvals/reservations.
    """

    def __init__(
        self,
        message: str = "Policy configuration is unavailable; payment execution fails closed.",
        *,
        reason_code: str = "POLICY_CONFIGURATION_UNAVAILABLE",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
