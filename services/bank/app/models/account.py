"""SQLAlchemy ORM model for simulated bank accounts (`accounts`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    BigInteger,
    CHAR,
    CheckConstraint,
    DateTime,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base

if TYPE_CHECKING:
    from app.models.audit_event import AuditEvent
    from app.models.ledger_entry import LedgerEntry
    from app.models.transaction import Transaction


class Account(Base):
    """Simulated bank account holding cached INR minor-unit (paise) balances.

    Ordinary database CHECK constraints protect account classification, the
    exact account_type -> normal_balance mapping, INR-only currency, valid
    operational states, non-empty identity fields, and non-negative balances.
    Triggers preventing unauthorized mutation or enforcing ledger-derived
    balances belong to later database stages.
    """

    __tablename__ = "accounts"
    __table_args__ = (
        CheckConstraint(
            "account_type IN ('operating', 'treasury', 'clearing')",
            name="account_type_valid",
        ),
        CheckConstraint(
            "normal_balance IN ('credit', 'debit')",
            name="normal_balance_valid",
        ),
        CheckConstraint(
            "(account_type IN ('operating', 'treasury') AND normal_balance = 'credit') "
            "OR (account_type = 'clearing' AND normal_balance = 'debit')",
            name="account_type_normal_balance_match",
        ),
        CheckConstraint("currency = 'INR'", name="currency_inr_only"),
        CheckConstraint("balance_minor >= 0", name="balance_non_negative"),
        CheckConstraint(
            "status IN ('active', 'frozen', 'closed')",
            name="status_valid",
        ),
        CheckConstraint(
            "length(trim(account_number)) > 0",
            name="account_number_non_empty",
        ),
        CheckConstraint(
            "length(trim(owner_name)) > 0",
            name="owner_name_non_empty",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    account_number: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        nullable=False,
    )
    owner_name: Mapped[str] = mapped_column(String(120), nullable=False)
    account_type: Mapped[str] = mapped_column(String(32), nullable=False)
    normal_balance: Mapped[str] = mapped_column(String(10), nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    balance_minor: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False)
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

    outgoing_transactions: Mapped[list["Transaction"]] = relationship(
        "Transaction",
        foreign_keys="[Transaction.source_account_id]",
        back_populates="source_account",
        passive_deletes="all",
    )
    incoming_transactions: Mapped[list["Transaction"]] = relationship(
        "Transaction",
        foreign_keys="[Transaction.destination_account_id]",
        back_populates="destination_account",
        passive_deletes="all",
    )
    ledger_entries: Mapped[list["LedgerEntry"]] = relationship(
        "LedgerEntry",
        foreign_keys="[LedgerEntry.account_id]",
        back_populates="account",
        passive_deletes="all",
    )
    audit_events: Mapped[list["AuditEvent"]] = relationship(
        "AuditEvent",
        foreign_keys="[AuditEvent.account_id]",
        back_populates="account",
        passive_deletes="all",
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        if "balance_minor" not in kwargs:
            kwargs["balance_minor"] = 0
        super().__init__(**kwargs)
