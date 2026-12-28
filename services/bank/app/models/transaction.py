"""SQLAlchemy ORM model for simulated financial transactions (`transactions`)."""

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
from app.models.enums import TransactionStatus

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.audit_event import AuditEvent
    from app.models.ledger_entry import LedgerEntry


class Transaction(Base):
    """Mutable execution lifecycle record for a simulated financial transfer.

    Immutable Business Payload Fields (must never change after insertion;
    database-level immutability and state-transition rules are enforced by
    PostgreSQL triggers in Domain Stage 2 rather than ORM checks alone):
        - ``id``
        - ``reference_code``
        - ``idempotency_key``
        - ``source_account_id``
        - ``destination_account_id``
        - ``reverses_transaction_id``
        - ``transaction_type``
        - ``amount_minor``
        - ``currency``
        - ``description``
        - ``initiated_by``
        - ``request_fingerprint`` (nullable for pre-Stage-4 rows; immutable once inserted)
        - ``created_at``

    Mutable Lifecycle Fields:
        - ``status`` (defaults to ``pending`` at the application/model level)
        - ``current_attempt_id`` (rotates safely on permitted retries)
        - ``executed_at`` (set strictly when transitioning to ``executed``)
    """

    __tablename__ = "transactions"
    __table_args__ = (
        CheckConstraint(
            "transaction_type IN "
            "('opening_balance', 'simulated_credit', 'internal_transfer', "
            "'simulated_payout', 'reversal')",
            name="transaction_type_valid",
        ),
        CheckConstraint(
            "status IN ('pending', 'authorized', 'executed', 'rejected', 'failed')",
            name="status_valid",
        ),
        CheckConstraint("amount_minor > 0", name="amount_positive"),
        CheckConstraint("currency = 'INR'", name="currency_inr_only"),
        CheckConstraint(
            "source_account_id <> destination_account_id",
            name="source_destination_differ",
        ),
        CheckConstraint(
            "(transaction_type = 'reversal' AND reverses_transaction_id IS NOT NULL) "
            "OR (transaction_type <> 'reversal' AND reverses_transaction_id IS NULL)",
            name="reversal_reference_consistency",
        ),
        CheckConstraint(
            "reverses_transaction_id IS NULL OR reverses_transaction_id <> id",
            name="no_self_reversal",
        ),
        CheckConstraint(
            "(status = 'executed' AND executed_at IS NOT NULL) "
            "OR (status <> 'executed' AND executed_at IS NULL)",
            name="executed_at_consistency",
        ),
        CheckConstraint(
            "length(trim(reference_code)) > 0",
            name="reference_code_non_empty",
        ),
        CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name="idempotency_key_non_empty",
        ),
        CheckConstraint(
            "length(trim(initiated_by)) > 0",
            name="initiated_by_non_empty",
        ),
        CheckConstraint(
            "request_fingerprint IS NULL OR length(request_fingerprint) = 64",
            name="request_fingerprint_length",
        ),
        Index(
            "uq_transactions_active_reversal",
            "reverses_transaction_id",
            unique=True,
            sqlite_where=text(
                "reverses_transaction_id IS NOT NULL "
                "AND status IN ('pending', 'authorized', 'executed')"
            ),
            postgresql_where=text(
                "reverses_transaction_id IS NOT NULL "
                "AND status IN ('pending', 'authorized', 'executed')"
            ),
        ),
        Index(
            "uq_transactions_request_fingerprint_active",
            "request_fingerprint",
            unique=True,
            sqlite_where=text(
                "request_fingerprint IS NOT NULL "
                "AND status IN ('pending', 'authorized', 'executed')"
            ),
            postgresql_where=text(
                "request_fingerprint IS NOT NULL "
                "AND status IN ('pending', 'authorized', 'executed')"
            ),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    reference_code: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )
    idempotency_key: Mapped[str] = mapped_column(
        String(128),
        unique=True,
        nullable=False,
    )
    current_attempt_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        default=uuid.uuid4,
    )
    source_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    destination_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    reverses_transaction_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("transactions.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    transaction_type: Mapped[str] = mapped_column(String(32), nullable=False)
    # Defaulted at the application/model level only; omitting server_default
    # avoids letting raw SQL bypass explicit status values before Stage 2 triggers.
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    initiated_by: Mapped[str] = mapped_column(String(64), nullable=False)
    # Nullable for historical pre-Stage-4 rows; immutable after insert (ADR 0012).
    request_fingerprint: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        server_default=func.now(),
    )
    executed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    source_account: Mapped["Account"] = relationship(
        "Account",
        foreign_keys=[source_account_id],
        back_populates="outgoing_transactions",
    )
    destination_account: Mapped["Account"] = relationship(
        "Account",
        foreign_keys=[destination_account_id],
        back_populates="incoming_transactions",
    )
    reversed_transaction: Mapped["Transaction | None"] = relationship(
        "Transaction",
        remote_side=[id],
        foreign_keys=[reverses_transaction_id],
        back_populates="reversal_transaction",
    )
    reversal_transaction: Mapped["Transaction | None"] = relationship(
        "Transaction",
        remote_side=[reverses_transaction_id],
        foreign_keys=[reverses_transaction_id],
        back_populates="reversed_transaction",
        uselist=False,
        passive_deletes="all",
    )
    ledger_entries: Mapped[list["LedgerEntry"]] = relationship(
        "LedgerEntry",
        foreign_keys="[LedgerEntry.transaction_id]",
        back_populates="transaction",
        order_by="LedgerEntry.entry_index",
        passive_deletes="all",
    )
    audit_events: Mapped[list["AuditEvent"]] = relationship(
        "AuditEvent",
        foreign_keys="[AuditEvent.transaction_id]",
        back_populates="transaction",
        passive_deletes="all",
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "current_attempt_id" not in kwargs:
            kwargs["current_attempt_id"] = uuid.uuid4()
        if "status" not in kwargs:
            kwargs["status"] = TransactionStatus.PENDING.value
        super().__init__(**kwargs)
