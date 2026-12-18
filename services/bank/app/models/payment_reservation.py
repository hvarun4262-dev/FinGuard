"""SQLAlchemy ORM model for payment capacity reservations (`payment_reservations`)."""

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
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base
from app.models.enums import PaymentReservationStatus

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.payment import Payment


class PaymentReservation(Base):
    """Explicit account capacity hold bound 1:1 to a cleared or pending-review Payment.

    Supports deterministic Stage 3 available-balance (``POL-005``) and
    rolling-window cumulative spend (``POL-004``) accounting under ``Account``
    row locks while preserving immutable historical lifecycle records.

    Immutable Fields After Insert (enforced by PostgreSQL column grants & triggers):
        ``id``, ``payment_id``, ``source_account_id``, ``amount_minor``,
        ``currency``, ``created_at``.

    Mutable Lifecycle Fields:
        ``status`` (``active -> released | consumed``; terminal states
        ``released`` and ``consumed`` cannot transition or repeat) and
        ``released_at`` (non-null iff ``status == 'released'``).
    """

    __tablename__ = "payment_reservations"
    __table_args__ = (
        UniqueConstraint("payment_id", name="uq_payment_reservations_payment_id"),
        CheckConstraint("amount_minor > 0", name="amount_positive"),
        CheckConstraint("currency = 'INR'", name="currency_inr_only"),
        CheckConstraint(
            "status IN ('active', 'released', 'consumed')",
            name="status_valid",
        ),
        CheckConstraint(
            "(status = 'released' AND released_at IS NOT NULL) "
            "OR (status <> 'released' AND released_at IS NULL)",
            name="released_at_consistency",
        ),
        Index(
            "ix_payment_reservations_source_account_status_created",
            "source_account_id",
            "status",
            "created_at",
        ),
        Index(
            "ix_payment_reservations_status",
            "status",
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
    )
    source_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    # Defaulted at the application/model level only; omitting server_default
    # avoids letting raw SQL bypass explicit status values in non-trigger dialects.
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        server_default=func.now(),
    )
    released_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    payment: Mapped["Payment"] = relationship(
        "Payment",
        foreign_keys=[payment_id],
    )
    source_account: Mapped["Account"] = relationship(
        "Account",
        foreign_keys=[source_account_id],
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "status" not in kwargs:
            kwargs["status"] = PaymentReservationStatus.ACTIVE.value
        super().__init__(**kwargs)
