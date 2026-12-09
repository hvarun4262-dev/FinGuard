"""SQLAlchemy ORM model for immutable double-entry ledger legs (`ledger_entries`)."""

from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    BigInteger,
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    SmallInteger,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app import clock
from app.db import Base

if TYPE_CHECKING:
    from app.models.account import Account
    from app.models.transaction import Transaction


class LedgerEntry(Base):
    """Double-entry accounting posting row for an executed simulated transaction.

    Each executed transaction posts two balanced entries (``entry_index`` 1
    and 2). Ordinary constraints defined here guard shape, currency, positive
    amounts, and per-transaction uniqueness; append-only PostgreSQL triggers and
    posting logic belong to subsequent domain stages.
    """

    __tablename__ = "ledger_entries"
    __table_args__ = (
        UniqueConstraint(
            "transaction_id",
            "entry_index",
            name="uq_ledger_entries_transaction_id_entry_index",
        ),
        CheckConstraint("entry_index IN (1, 2)", name="entry_index_valid"),
        CheckConstraint("entry_type IN ('debit', 'credit')", name="entry_type_valid"),
        CheckConstraint("amount_minor > 0", name="amount_positive"),
        CheckConstraint("currency = 'USD'", name="currency_usd_only"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    transaction_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("transactions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    entry_index: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    entry_type: Mapped[str] = mapped_column(String(10), nullable=False)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    currency: Mapped[str] = mapped_column(CHAR(3), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: clock.utc_now(),
        server_default=func.now(),
    )

    transaction: Mapped["Transaction"] = relationship(
        "Transaction",
        foreign_keys=[transaction_id],
        back_populates="ledger_entries",
    )
    account: Mapped["Account"] = relationship(
        "Account",
        foreign_keys=[account_id],
        back_populates="ledger_entries",
    )

    def __init__(self, **kwargs: Any) -> None:
        if "id" not in kwargs:
            kwargs["id"] = uuid.uuid4()
        super().__init__(**kwargs)
