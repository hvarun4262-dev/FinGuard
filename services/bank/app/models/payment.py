"""SQLAlchemy ORM model for simulated payment intentions (`payments`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    BigInteger,
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base
from app.models.enums import PaymentStatus

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.approval import Approval
    from app.models.audit_event import AuditEvent
    from app.models.beneficiary import Beneficiary
    from app.models.invoice import Invoice
    from app.models.transaction import Transaction


class Payment(Base):
    """Business-level payment intention and authorization workflow record (`payments`).

    Separates the invoice-bound payout lifecycle from the accounting-level
    ``Transaction`` lifecycle (ADR 0004). Ordinary CHECK constraints and indexes
    defined here enforce valid status values, positive INR minor-unit (paise)
    amounts, non-empty identifiers, timestamp consistency (``executed_at`` and
    ``reversed_at``), foreign-key ``ON DELETE RESTRICT`` protection, and at most
    one active/executed payment per invoice via ``uq_payments_active_invoice``.

    State-Machine Enforcement Boundary:
        - **Valid status values** are enforced by ``ck_payments_status_valid``:
          ``proposed``, ``pending_review``, ``gateway_approved``, ``approved``,
          ``executed``, ``rejected``, ``failed``, ``cancelled``, ``reversed``.
        - **Legal state transitions** (``proposed -> pending_review|gateway_approved|rejected|cancelled``,
          ``pending_review -> gateway_approved|rejected|cancelled``,
          ``gateway_approved -> approved|rejected|cancelled``,
          ``approved -> executed|rejected|failed|cancelled``, ``executed -> reversed``) and
          **terminal states** (``rejected``, ``cancelled``, ``failed``, ``reversed``)
          cannot be enforced by a static ``CHECK`` constraint and are deferred to
          PostgreSQL ``BEFORE UPDATE`` triggers and service-layer validation.
        - **Immutable fields after insert** (``id``, ``payment_reference``,
          ``idempotency_key``, ``invoice_id``, ``beneficiary_id``,
          ``source_account_id``, ``amount_minor``, ``currency``,
          ``proposed_by_type``, ``proposed_by_id``, ``purpose``, ``created_at``)
          are deferred to PostgreSQL column-level ``GRANT UPDATE`` and
          ``BEFORE UPDATE`` immutability triggers.
    """

    __tablename__ = "payments"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount_positive"),
        CheckConstraint("currency = 'INR'", name="currency_inr_only"),
        CheckConstraint(
            "status IN ('proposed', 'pending_review', 'gateway_approved', "
            "'approved', 'executed', 'rejected', 'failed', 'cancelled', 'reversed')",
            name="status_valid",
        ),
        CheckConstraint(
            "(status IN ('executed', 'reversed') AND executed_at IS NOT NULL) "
            "OR (status NOT IN ('executed', 'reversed') AND executed_at IS NULL)",
            name="executed_at_consistency",
        ),
        CheckConstraint(
            "(status = 'reversed' AND reversed_at IS NOT NULL) "
            "OR (status <> 'reversed' AND reversed_at IS NULL)",
            name="reversed_at_consistency",
        ),
        CheckConstraint(
            "length(trim(payment_reference)) > 0",
            name="payment_reference_non_empty",
        ),
        CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name="idempotency_key_non_empty",
        ),
        CheckConstraint(
            "length(trim(proposed_by_type)) > 0",
            name="proposed_by_type_non_empty",
        ),
        CheckConstraint(
            "length(trim(proposed_by_id)) > 0",
            name="proposed_by_id_non_empty",
        ),
        Index(
            "uq_payments_active_invoice",
            "invoice_id",
            unique=True,
            sqlite_where=text(
                "status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')"
            ),
            postgresql_where=text(
                "status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')"
            ),
        ),
        Index(
            "ix_payments_spend_accounting",
            "source_account_id",
            "executed_at",
            sqlite_where=text("status IN ('executed', 'reversed')"),
            postgresql_where=text("status IN ('executed', 'reversed')"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    payment_reference: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )
    idempotency_key: Mapped[str] = mapped_column(
        String(128),
        unique=True,
        nullable=False,
    )
    invoice_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("invoices.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    beneficiary_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("beneficiaries.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    source_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    # Defaulted at the application/model level only; omitting server_default
    # avoids letting raw SQL bypass explicit status values before Stage 2 triggers.
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    proposed_by_type: Mapped[str] = mapped_column(String(32), nullable=False)
    proposed_by_id: Mapped[str] = mapped_column(String(128), nullable=False)
    purpose: Mapped[str | None] = mapped_column(String(255), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    failure_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cancellation_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    gateway_decision_audit_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_events.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    # Stage 4 cryptographic human approval linkage (`approvals` table),
    # 1:1 unique and protected by ON DELETE RESTRICT plus write-once triggers.
    approval_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "approvals.id",
            ondelete="RESTRICT",
            name="fk_payments_approval_id_approvals",
            use_alter=True,
        ),
        nullable=True,
        unique=True,
    )
    transaction_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("transactions.id", ondelete="RESTRICT"),
        nullable=True,
        unique=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        onupdate=lambda: clock.utc_now(),
        server_default=func.now(),
    )
    executed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    reversed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Unidirectional many-to-one relationships avoid modifying existing models
    # while PostgreSQL ON DELETE RESTRICT blocks deletion of referenced records.
    invoice: Mapped["Invoice"] = relationship(
        "Invoice",
        foreign_keys=[invoice_id],
    )
    beneficiary: Mapped["Beneficiary"] = relationship(
        "Beneficiary",
        foreign_keys=[beneficiary_id],
    )
    source_account: Mapped["Account"] = relationship(
        "Account",
        foreign_keys=[source_account_id],
    )
    gateway_decision_audit: Mapped["AuditEvent | None"] = relationship(
        "AuditEvent",
        foreign_keys=[gateway_decision_audit_id],
    )
    approval: Mapped["Approval | None"] = relationship(
        "Approval",
        foreign_keys=[approval_id],
    )
    transaction: Mapped["Transaction | None"] = relationship(
        "Transaction",
        foreign_keys=[transaction_id],
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "status" not in kwargs:
            kwargs["status"] = PaymentStatus.PROPOSED.value
        super().__init__(**kwargs)
