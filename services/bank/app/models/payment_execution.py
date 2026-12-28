"""SQLAlchemy ORM model for persistent execution attempts (`payment_executions`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base
from app.models.enums import PaymentExecutionStatus

if TYPE_CHECKING:
    from app.models.approval import Approval
    from app.models.audit_event import AuditEvent
    from app.models.payment import Payment
    from app.models.review_clearance import ReviewClearance
    from app.models.transaction import Transaction


class PaymentExecution(Base):
    """Durable execution-attempt and crash-recovery tracking row (`payment_executions`).

    Tracks operational execution states (``in_progress``, ``succeeded``,
    ``failed_retryable``, ``failed_terminal``, ``uncertain``) separately from
    the existing 9-state ``PaymentStatus`` machine (ADR 0012 & ADR 0013).

    Immutable Fields After Insert (enforced by PostgreSQL grants & triggers):
        ``id``, ``payment_id``, ``approval_id``, ``review_clearance_id``,
        ``execution_idempotency_key``, ``attempt_number``,
        ``execution_fingerprint``, ``executor_type``, ``executor_id``,
        ``started_at``.

    Mutable Lifecycle Fields:
        ``status``, ``transaction_id``, ``failure_code``, ``failure_reason``,
        ``updated_at``, ``completed_at``, ``reconciled_at``, ``reconciled_by``,
        ``audit_event_id``.
    """

    __tablename__ = "payment_executions"
    __table_args__ = (
        UniqueConstraint(
            "execution_idempotency_key",
            "attempt_number",
            name="uq_payment_executions_idempotency_key_attempt",
        ),
        CheckConstraint("attempt_number >= 1", name="attempt_number_positive"),
        CheckConstraint(
            "length(trim(execution_idempotency_key)) > 0",
            name="idempotency_key_non_empty",
        ),
        CheckConstraint(
            "length(execution_fingerprint) = 64",
            name="execution_fingerprint_length",
        ),
        CheckConstraint(
            "executor_type IN ('operator', 'admin')",
            name="executor_type_valid",
        ),
        CheckConstraint(
            "length(trim(executor_id)) > 0",
            name="executor_id_non_empty",
        ),
        CheckConstraint(
            "status IN ('in_progress', 'succeeded', 'failed_retryable', 'failed_terminal', 'uncertain')",
            name="status_valid",
        ),
        CheckConstraint(
            "(status IN ('succeeded', 'failed_retryable', 'failed_terminal') AND completed_at IS NOT NULL) "
            "OR (status IN ('in_progress', 'uncertain') AND completed_at IS NULL)",
            name="completed_at_consistency",
        ),
        CheckConstraint(
            "(status = 'succeeded' AND transaction_id IS NOT NULL) "
            "OR (status IN ('in_progress', 'failed_retryable', 'uncertain') AND transaction_id IS NULL) "
            "OR (status = 'failed_terminal')",
            name="transaction_id_consistency",
        ),
        CheckConstraint(
            "failure_code IS NULL OR length(trim(failure_code)) > 0",
            name="failure_code_non_empty",
        ),
        CheckConstraint(
            "failure_reason IS NULL OR length(trim(failure_reason)) > 0",
            name="failure_reason_non_empty",
        ),
        CheckConstraint(
            "reconciled_by IS NULL OR length(trim(reconciled_by)) > 0",
            name="reconciled_by_non_empty",
        ),
        Index(
            "uq_payment_executions_active_payment",
            "payment_id",
            unique=True,
            sqlite_where=text("status IN ('in_progress', 'succeeded', 'uncertain')"),
            postgresql_where=text("status IN ('in_progress', 'succeeded', 'uncertain')"),
        ),
        Index(
            "uq_payment_executions_active_fingerprint",
            "execution_fingerprint",
            unique=True,
            sqlite_where=text("status IN ('in_progress', 'succeeded', 'uncertain')"),
            postgresql_where=text("status IN ('in_progress', 'succeeded', 'uncertain')"),
        ),
        Index(
            "uq_payment_executions_active_idempotency_key",
            "payment_id",
            "execution_idempotency_key",
            unique=True,
            sqlite_where=text("status IN ('in_progress', 'succeeded', 'uncertain')"),
            postgresql_where=text("status IN ('in_progress', 'succeeded', 'uncertain')"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    payment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("payments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    approval_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("approvals.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    review_clearance_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("review_clearances.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    execution_idempotency_key: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    execution_fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    transaction_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("transactions.id", ondelete="RESTRICT"),
        nullable=True,
        unique=True,
    )
    executor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    executor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # Defaulted at the application/model level only; omitting server_default
    # avoids letting raw SQL bypass explicit status values in non-trigger dialects.
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    failure_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        onupdate=lambda: clock.utc_now(),
        server_default=func.now(),
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    reconciled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    reconciled_by: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )
    audit_event_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_events.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    payment: Mapped["Payment"] = relationship(
        "Payment",
        foreign_keys=[payment_id],
    )
    approval: Mapped["Approval"] = relationship(
        "Approval",
        foreign_keys=[approval_id],
    )
    review_clearance: Mapped["ReviewClearance"] = relationship(
        "ReviewClearance",
        foreign_keys=[review_clearance_id],
    )
    transaction: Mapped["Transaction | None"] = relationship(
        "Transaction",
        foreign_keys=[transaction_id],
    )
    audit_event: Mapped["AuditEvent | None"] = relationship(
        "AuditEvent",
        foreign_keys=[audit_event_id],
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "status" not in kwargs:
            kwargs["status"] = PaymentExecutionStatus.IN_PROGRESS.value
        super().__init__(**kwargs)
