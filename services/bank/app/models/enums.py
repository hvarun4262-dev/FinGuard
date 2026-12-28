"""Domain constants and constrained string enumerations for FinGuard Bank models.

All values map to explicit VARCHAR/CHAR column values enforced in the database
via CHECK constraints rather than PostgreSQL-specific ENUM types, keeping future
migrations straightforward and unit tests portable across SQLite and PostgreSQL.
"""

from enum import Enum

# Single-currency INR simulation initially (1 INR = 100 paise); integer minor
# units keep financial arithmetic exact and avoid floating-point rounding.
CURRENCY_MINOR_UNITS: dict[str, int] = {"INR": 2}
SUPPORTED_CURRENCIES: tuple[str, ...] = tuple(CURRENCY_MINOR_UNITS.keys())


class AccountType(str, Enum):
    """Supported synthetic account roles within the simulated Bank Service."""

    OPERATING = "operating"
    TREASURY = "treasury"
    CLEARING = "clearing"


class NormalBalance(str, Enum):
    """Accounting normal balance convention for an account."""

    CREDIT = "credit"
    DEBIT = "debit"


ACCOUNT_TYPE_NORMAL_BALANCE: dict[AccountType, NormalBalance] = {
    AccountType.OPERATING: NormalBalance.CREDIT,
    AccountType.TREASURY: NormalBalance.CREDIT,
    AccountType.CLEARING: NormalBalance.DEBIT,
}


class AccountStatus(str, Enum):
    """Operational lifecycle states for synthetic accounts."""

    ACTIVE = "active"
    FROZEN = "frozen"
    CLOSED = "closed"


class BeneficiaryStatus(str, Enum):
    """Operational lifecycle states for synthetic external payees."""

    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"


class InvoiceStatus(str, Enum):
    """Operational lifecycle states for synthetic vendor invoices."""

    OPEN = "open"
    PAID = "paid"
    DISPUTED = "disputed"
    CANCELLED = "cancelled"


class PaymentStatus(str, Enum):
    """Business workflow lifecycle states for simulated payment intentions."""

    PROPOSED = "proposed"
    PENDING_REVIEW = "pending_review"
    GATEWAY_APPROVED = "gateway_approved"
    APPROVED = "approved"
    EXECUTED = "executed"
    REJECTED = "rejected"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REVERSED = "reversed"


class PaymentReservationStatus(str, Enum):
    """Mutable capacity-hold lifecycle states for payment reservations."""

    ACTIVE = "active"
    RELEASED = "released"
    CONSUMED = "consumed"


class TransactionType(str, Enum):
    """Supported simulated financial operation classifications."""

    OPENING_BALANCE = "opening_balance"
    SIMULATED_CREDIT = "simulated_credit"
    INTERNAL_TRANSFER = "internal_transfer"
    SIMULATED_PAYOUT = "simulated_payout"
    REVERSAL = "reversal"


class TransactionStatus(str, Enum):
    """Mutable execution lifecycle states for transactions."""

    PENDING = "pending"
    AUTHORIZED = "authorized"
    EXECUTED = "executed"
    REJECTED = "rejected"
    FAILED = "failed"


class LedgerEntryType(str, Enum):
    """Double-entry leg classification for append-only ledger rows."""

    DEBIT = "debit"
    CREDIT = "credit"


class AuditOutcome(str, Enum):
    """Standard outcome values for append-only security and operation audit logs."""

    ALLOWED = "allowed"
    DENIED = "denied"
    ERROR = "error"
    INFO = "info"


class ApprovalStatus(str, Enum):
    """Mutable lifecycle states for signed, payload-bound human approvals."""

    ACTIVE = "active"
    CONSUMED = "consumed"
    REVOKED = "revoked"
    EXPIRED = "expired"


class ReviewPhase(str, Enum):
    """Distinct independent review phases (Gate A vs. mandatory Gate B)."""

    GATEWAY_EXCEPTION_REVIEW = "gateway_exception_review"
    PRE_EXECUTION_REVIEW = "pre_execution_review"


class ReviewClearanceStatus(str, Enum):
    """Mutable lifecycle states for independent review clearances."""

    CLEARED = "cleared"
    REJECTED = "rejected"
    INVALIDATED = "invalidated"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class PaymentExecutionStatus(str, Enum):
    """Operational execution-attempt states tracked separately from PaymentStatus."""

    IN_PROGRESS = "in_progress"
    SUCCEEDED = "succeeded"
    FAILED_RETRYABLE = "failed_retryable"
    FAILED_TERMINAL = "failed_terminal"
    UNCERTAIN = "uncertain"


class SigningAlgorithm(str, Enum):
    """Approved Stage 4 approval signing algorithms (schema retains agility)."""

    HMAC_SHA256 = "HMAC-SHA256"


class SigningKeyStatus(str, Enum):
    """Trust lifecycle states for server-configured approval signing keys."""

    ACTIVE_SIGNING = "active_signing"
    VERIFY_ONLY = "verify_only"
    RETIRED_UNTRUSTED = "retired_untrusted"
