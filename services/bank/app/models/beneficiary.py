"""SQLAlchemy ORM model for synthetic external beneficiaries (`beneficiaries`)."""

from datetime import datetime
from typing import Any
import uuid

from sqlalchemy import (
    Boolean,
    CHAR,
    CheckConstraint,
    DateTime,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app import clock
from app.db import Base


class Beneficiary(Base):
    """Authoritative directory of synthetic external payees and bank coordinates.

    Ordinary database constraints enforce non-empty identity and synthetic
    bank-detail fields, INR-only currency, valid operational states, explicit
    allowlist booleans, unique ``beneficiary_code``, and unique
    ``(bank_account_number, routing_code)`` pairs. Database-level column
    immutability (blocking updates to ``beneficiary_code``, ``bank_name``,
    ``bank_account_number``, ``routing_code``, ``currency``, and creation
    metadata) and lifecycle transition enforcement belong to later PostgreSQL
    migrations, column grants, and triggers rather than ORM checks alone.
    """

    __tablename__ = "beneficiaries"
    __table_args__ = (
        UniqueConstraint(
            "bank_account_number",
            "routing_code",
            name="uq_beneficiaries_bank_account_number_routing_code",
        ),
        CheckConstraint("currency = 'INR'", name="currency_inr_only"),
        CheckConstraint(
            "status IN ('active', 'suspended', 'archived')",
            name="status_valid",
        ),
        CheckConstraint(
            "length(trim(beneficiary_code)) > 0",
            name="beneficiary_code_non_empty",
        ),
        CheckConstraint(
            "length(trim(legal_name)) > 0",
            name="legal_name_non_empty",
        ),
        CheckConstraint(
            "length(trim(display_name)) > 0",
            name="display_name_non_empty",
        ),
        CheckConstraint(
            "length(trim(bank_name)) > 0",
            name="bank_name_non_empty",
        ),
        CheckConstraint(
            "length(trim(bank_account_number)) > 0",
            name="bank_account_number_non_empty",
        ),
        CheckConstraint(
            "length(trim(routing_code)) > 0",
            name="routing_code_non_empty",
        ),
        CheckConstraint(
            "length(trim(created_by)) > 0",
            name="created_by_non_empty",
        ),
        CheckConstraint(
            "(is_allowlisted = true AND allowlisted_at IS NOT NULL) "
            "OR (is_allowlisted = false AND allowlisted_at IS NULL)",
            name="allowlisted_at_consistency",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    beneficiary_code: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        nullable=False,
    )
    legal_name: Mapped[str] = mapped_column(String(160), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    bank_name: Mapped[str] = mapped_column(String(120), nullable=False)
    bank_account_number: Mapped[str] = mapped_column(String(34), nullable=False)
    routing_code: Mapped[str] = mapped_column(String(32), nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    is_allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    allowlisted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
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

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "allowlisted_at" not in kwargs and kwargs.get("is_allowlisted") is True:
            kwargs["allowlisted_at"] = clock.utc_now()
        super().__init__(**kwargs)
