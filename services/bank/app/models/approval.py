"""SQLAlchemy ORM model for signed, payload-bound human approvals (`approvals`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    JSON,
    String,
    Uuid,
    func,
    null,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base
from app.models.enums import ApprovalStatus

if TYPE_CHECKING:
    from app.models.audit_event import AuditEvent
    from app.models.payment import Payment


class Approval(Base):
    """Immutable cryptographic human approval bound to an exact payment payload.

    Uses ``HMAC-SHA256`` (Python stdlib ``hmac`` + ``hashlib``) under the
    trusted Bank Service boundary per ADR 0010. Note: HMAC provides
    authenticity and integrity within the Bank Service trust boundary rather
    than individual human cryptographic non-repudiation; authenticated human
    identity is established via the server-verified ``Principal`` and the
    append-only hash-chained ``audit_events`` trail. ``signing_algorithm`` and
    ``key_id`` retain schema-level agility for any future owner-approved
    Ed25519 upgrade.

    Immutable Fields After Insert (enforced by PostgreSQL grants & triggers):
        ``id``, ``payment_id``, ``gateway_decision_audit_id``,
        ``canonical_version``, ``canonical_payload_json``, ``payload_hash``,
        ``signing_algorithm``, ``key_id``, ``signature``, ``approver_type``,
        ``approver_id``, ``issued_at``, ``expires_at``, ``audit_event_id``.

    Mutable Lifecycle Fields:
        ``status`` (``active -> consumed | revoked | expired``), ``consumed_at``,
        ``revoked_at``, ``revocation_reason``, ``updated_at``.
    """

    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'consumed', 'revoked', 'expired')",
            name="status_valid",
        ),
        CheckConstraint(
            "length(trim(canonical_version)) > 0",
            name="canonical_version_non_empty",
        ),
        CheckConstraint(
            "length(payload_hash) = 64",
            name="payload_hash_length",
        ),
        CheckConstraint(
            "length(trim(signing_algorithm)) > 0",
            name="signing_algorithm_non_empty",
        ),
        CheckConstraint(
            "length(trim(key_id)) > 0",
            name="key_id_non_empty",
        ),
        CheckConstraint(
            "length(trim(signature)) > 0 AND length(signature) <= 128",
            name="signature_length_valid",
        ),
        CheckConstraint(
            "approver_type = 'approver'",
            name="approver_type_valid",
        ),
        CheckConstraint(
            "length(trim(approver_id)) > 0",
            name="approver_id_non_empty",
        ),
        CheckConstraint(
            "expires_at > issued_at",
            name="expires_after_issued",
        ),
        CheckConstraint(
            "(status = 'consumed' AND consumed_at IS NOT NULL) "
            "OR (status <> 'consumed' AND consumed_at IS NULL)",
            name="consumed_at_consistency",
        ),
        CheckConstraint(
            "(status = 'revoked' AND revoked_at IS NOT NULL "
            "AND revocation_reason IS NOT NULL AND length(trim(revocation_reason)) > 0) "
            "OR (status <> 'revoked' AND revoked_at IS NULL AND revocation_reason IS NULL)",
            name="revoked_consistency",
        ),
        Index(
            "uq_approvals_active_or_consumed_payment",
            "payment_id",
            unique=True,
            sqlite_where=text("status IN ('active', 'consumed')"),
            postgresql_where=text("status IN ('active', 'consumed')"),
        ),
        Index("ix_approvals_status", "status"),
        Index("ix_approvals_key_id", "key_id"),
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
    gateway_decision_audit_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    canonical_version: Mapped[str] = mapped_column(String(32), nullable=False)
    canonical_payload_json: Mapped[dict[str, Any]] = mapped_column(
        JSON(none_as_null=True).with_variant(
            JSONB(none_as_null=True),
            "postgresql",
        ),
        nullable=False,
    )
    payload_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    signing_algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(128), nullable=False)
    approver_type: Mapped[str] = mapped_column(String(32), nullable=False)
    approver_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # Defaulted at the application/model level only; omitting server_default
    # avoids letting raw SQL bypass explicit status values in non-trigger dialects.
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    revocation_reason: Mapped[str | None] = mapped_column(
        String(255),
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
        if "status" not in kwargs:
            kwargs["status"] = ApprovalStatus.ACTIVE.value
        if "canonical_payload_json" in kwargs and kwargs["canonical_payload_json"] is None:
            # Explicit None must bind as SQL NULL instead of JSON 'null'.
            kwargs["canonical_payload_json"] = null()
        super().__init__(**kwargs)
