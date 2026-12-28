"""SQLAlchemy ORM model for independent Gate A / Gate B reviews (`review_clearances`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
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

if TYPE_CHECKING:
    from app.models.approval import Approval
    from app.models.audit_event import AuditEvent
    from app.models.payment import Payment


class ReviewClearance(Base):
    """Independent review record separating Gate A exceptions and mandatory Gate B checks.

    - **Gate A** (``review_phase = 'gateway_exception_review'``): independent
      review of Stage 3 Gateway ``REVIEW`` (``pending_review``) payments;
      ``approval_id`` must be ``NULL`` and Gate A can never be ``consumed`` at
      execution or substitute for Gate B.
    - **Gate B** (``review_phase = 'pre_execution_review'``): **mandatory**
      independent pre-execution review of every ``approved`` payment;
      ``approval_id`` must be non-null and ``bound_payload_hash`` must match
      the bound ``Approval.payload_hash``.

    Both phases require ``reviewer_type = 'approver'`` (``payments:review``,
    ADR 0006 Amendment & ADR 0011).

    Immutable Fields After Insert (enforced by PostgreSQL grants & triggers):
        ``id``, ``payment_id``, ``review_phase``, ``approval_id``,
        ``gateway_decision_audit_id``, ``bound_payload_hash``,
        ``reviewer_type``, ``reviewer_id``, ``decision_reason``,
        ``reviewed_at``, ``expires_at``, ``audit_event_id``.

    Mutable Lifecycle Fields:
        ``status`` (``cleared -> consumed | invalidated | expired``;
        ``consumed`` permitted strictly for ``pre_execution_review``),
        ``invalidated_at``, ``invalidation_reason``, ``consumed_at``,
        ``updated_at``.
    """

    __tablename__ = "review_clearances"
    __table_args__ = (
        CheckConstraint(
            "review_phase IN ('gateway_exception_review', 'pre_execution_review')",
            name="review_phase_valid",
        ),
        CheckConstraint(
            "(review_phase = 'pre_execution_review' AND approval_id IS NOT NULL) "
            "OR (review_phase = 'gateway_exception_review' AND approval_id IS NULL)",
            name="phase_approval_consistency",
        ),
        CheckConstraint(
            "status IN ('cleared', 'rejected', 'invalidated', 'expired', 'consumed')",
            name="status_valid",
        ),
        CheckConstraint(
            "reviewer_type = 'approver'",
            name="reviewer_type_valid",
        ),
        CheckConstraint(
            "length(trim(reviewer_id)) > 0",
            name="reviewer_id_non_empty",
        ),
        CheckConstraint(
            "length(bound_payload_hash) = 64",
            name="bound_payload_hash_length",
        ),
        CheckConstraint(
            "length(trim(decision_reason)) > 0",
            name="decision_reason_non_empty",
        ),
        CheckConstraint(
            "expires_at > reviewed_at",
            name="expires_after_reviewed",
        ),
        CheckConstraint(
            "(status = 'consumed' AND consumed_at IS NOT NULL) "
            "OR (status <> 'consumed' AND consumed_at IS NULL)",
            name="consumed_at_consistency",
        ),
        CheckConstraint(
            "NOT (status = 'consumed' AND review_phase <> 'pre_execution_review')",
            name="consumed_phase_gate_b_only",
        ),
        CheckConstraint(
            "(status = 'invalidated' AND invalidated_at IS NOT NULL "
            "AND invalidation_reason IS NOT NULL AND length(trim(invalidation_reason)) > 0) "
            "OR (status <> 'invalidated' AND invalidated_at IS NULL AND invalidation_reason IS NULL)",
            name="invalidated_consistency",
        ),
        Index(
            "uq_review_clearances_active_phase",
            "payment_id",
            "review_phase",
            unique=True,
            sqlite_where=text("status IN ('cleared', 'consumed')"),
            postgresql_where=text("status IN ('cleared', 'consumed')"),
        ),
        Index("ix_review_clearances_status", "status"),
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
    review_phase: Mapped[str] = mapped_column(String(32), nullable=False)
    approval_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("approvals.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    gateway_decision_audit_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    bound_payload_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    reviewer_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reviewer_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # No silent default: callers must explicitly record 'cleared' or 'rejected'.
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    decision_reason: Mapped[str] = mapped_column(String(255), nullable=False)
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    invalidated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    invalidation_reason: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    audit_event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        onupdate=lambda: clock.utc_now(),
        server_default=func.now(),
    )

    payment: Mapped["Payment"] = relationship(
        "Payment",
        foreign_keys=[payment_id],
    )
    approval: Mapped["Approval | None"] = relationship(
        "Approval",
        foreign_keys=[approval_id],
    )
    gateway_decision_audit: Mapped["AuditEvent"] = relationship(
        "AuditEvent",
        foreign_keys=[gateway_decision_audit_id],
    )
    audit_event: Mapped["AuditEvent"] = relationship(
        "AuditEvent",
        foreign_keys=[audit_event_id],
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        super().__init__(**kwargs)
