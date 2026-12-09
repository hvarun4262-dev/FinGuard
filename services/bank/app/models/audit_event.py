"""SQLAlchemy ORM model for security and financial audit events (`audit_events`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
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

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.transaction import Transaction


class AuditEvent(Base):
    """Structured security and financial event log row (`audit_events`).

    Uses ``JSONB`` on PostgreSQL with a portable ``JSON`` fallback so SQLite
    unit tests run without PostgreSQL extensions. Append-only triggers and
    audit logging services are intentionally deferred to later domain stages.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('allowed', 'denied', 'error', 'info')",
            name="outcome_valid",
        ),
        CheckConstraint(
            "length(trim(event_type)) > 0",
            name="event_type_non_empty",
        ),
        CheckConstraint(
            "length(trim(actor_type)) > 0",
            name="actor_type_non_empty",
        ),
        CheckConstraint(
            "length(trim(actor_id)) > 0",
            name="actor_id_non_empty",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    account_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    transaction_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("transactions.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    attempt_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
    )
    details: Mapped[dict[str, Any]] = mapped_column(
        # Map Python None to SQL NULL rather than JSON 'null' so NOT NULL rejects it.
        JSON(none_as_null=True).with_variant(
            JSONB(none_as_null=True),
            "postgresql",
        ),
        nullable=False,
        default=dict,
        server_default=text("'{}'"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        server_default=func.now(),
    )

    account: Mapped["Account | None"] = relationship(
        "Account",
        foreign_keys=[account_id],
        back_populates="audit_events",
    )
    transaction: Mapped["Transaction | None"] = relationship(
        "Transaction",
        foreign_keys=[transaction_id],
        back_populates="audit_events",
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "details" not in kwargs:
            kwargs["details"] = {}
        elif kwargs["details"] is None:
            # Explicit None must bind as SQL NULL instead of triggering column defaults.
            kwargs["details"] = null()
        super().__init__(**kwargs)
