"""Bank Service SQLAlchemy ORM models and domain enumerations.

Importing this package loads all domain models so their mapped tables attach
to ``app.db.Base.metadata`` without introducing circular imports into ``app.db``.
"""

from app.models.account import Account
from app.models.approval import Approval
from app.models.audit_event import (
    GENESIS_AUDIT_PREV_HASH,
    AuditEvent,
    compute_audit_event_hash,
)
from app.models.beneficiary import Beneficiary
from app.models.enums import (
    ACCOUNT_TYPE_NORMAL_BALANCE,
    CURRENCY_MINOR_UNITS,
    SUPPORTED_CURRENCIES,
    AccountStatus,
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    LedgerEntryType,
    NormalBalance,
    PaymentExecutionStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    SigningAlgorithm,
    SigningKeyStatus,
    TransactionStatus,
    TransactionType,
)
from app.models.invoice import Invoice
from app.models.ledger_entry import LedgerEntry
from app.models.payment import Payment
from app.models.payment_execution import PaymentExecution
from app.models.payment_reservation import PaymentReservation
from app.models.proposal_attempt_window import ProposalAttemptWindow
from app.models.review_clearance import ReviewClearance
from app.models.transaction import Transaction

__all__ = [
    "ACCOUNT_TYPE_NORMAL_BALANCE",
    "CURRENCY_MINOR_UNITS",
    "SUPPORTED_CURRENCIES",
    "Account",
    "AccountStatus",
    "AccountType",
    "Approval",
    "ApprovalStatus",
    "AuditEvent",
    "AuditOutcome",
    "Beneficiary",
    "BeneficiaryStatus",
    "GENESIS_AUDIT_PREV_HASH",
    "Invoice",
    "InvoiceStatus",
    "LedgerEntry",
    "LedgerEntryType",
    "NormalBalance",
    "Payment",
    "PaymentExecution",
    "PaymentExecutionStatus",
    "PaymentReservation",
    "PaymentReservationStatus",
    "PaymentStatus",
    "ProposalAttemptWindow",
    "ReviewClearance",
    "ReviewClearanceStatus",
    "ReviewPhase",
    "SigningAlgorithm",
    "SigningKeyStatus",
    "Transaction",
    "TransactionStatus",
    "TransactionType",
    "compute_audit_event_hash",
]
