"""SQLAlchemy ORM model for synthetic vendor invoices (`invoices`)."""

from datetime import date, datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    BigInteger,
    CHAR,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base

if TYPE_CHECKING:
    from app.models.beneficiary import Beneficiary


class Invoice(Base):
    """Authoritative record of a synthetic vendor payment obligation (`invoices`).

    Preserves trusted payee linkage, exact integer minor-unit (paise) INR
    amount, currency, and issue/due dates for future deterministic gateway
    validation, completely separated from untrusted ``raw_source_text``.

    Immutable Authoritative Fields (column-level grants and PostgreSQL
    triggers enforcing immutability and status transition rules belong to
    later database tasks rather than ORM checks alone):
        - ``id``
        - ``invoice_number``
        - ``beneficiary_id``
        - ``amount_minor``
        - ``currency``
        - ``issued_date``
        - ``due_date``
        - ``created_by``
        - ``created_at``
    """

    __tablename__ = "invoices"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount_positive"),
        CheckConstraint("currency = 'INR'", name="currency_inr_only"),
        CheckConstraint("due_date >= issued_date", name="due_date_gte_issued_date"),
        CheckConstraint(
            "status IN ('open', 'paid', 'disputed', 'cancelled')",
            name="status_valid",
        ),
        CheckConstraint(
            "length(trim(invoice_number)) > 0",
            name="invoice_number_non_empty",
        ),
        CheckConstraint(
            "length(trim(description)) > 0",
            name="description_non_empty",
        ),
        CheckConstraint(
            "length(trim(created_by)) > 0",
            name="created_by_non_empty",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    invoice_number: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
    )
    beneficiary_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("beneficiaries.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    issued_date: Mapped[date] = mapped_column(Date, nullable=False)
    due_date: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    description: Mapped[str] = mapped_column(String(500), nullable=False)
    # Explicitly untrusted synthetic invoice/email text; never authorization authority.
    raw_source_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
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

    # Unidirectional many-to-one navigation avoids modifying Beneficiary in this task
    # while PostgreSQL ON DELETE RESTRICT blocks deletion of referenced beneficiaries.
    beneficiary: Mapped["Beneficiary"] = relationship(
        "Beneficiary",
        foreign_keys=[beneficiary_id],
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        super().__init__(**kwargs)
