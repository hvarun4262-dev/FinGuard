"""SQLAlchemy ORM model for bounded per-principal proposal-attempt tracking."""

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Integer,
    PrimaryKeyConstraint,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class ProposalAttemptWindow(Base):
    """Fixed-cardinality (one row per principal) sliding-window proposal counter.

    Tracks payment proposal attempts—including pre-gateway and gateway
    rejections—across multiple Bank Service workers without Redis or unbounded
    table growth. ``last_rate_limit_audit_at`` bounds rate-limit audit emission
    to at most one ``payment.proposal.rate_limited`` event per principal window.

    Database Privileges (``finguard_bank_runtime``):
        ``SELECT``, ``INSERT``, and column-level ``UPDATE`` strictly on
        ``(window_started_at, current_count, previous_count,
        last_rate_limit_audit_at, updated_at)``. Primary key columns
        ``(principal_type, principal_id)`` are immutable; zero ``DELETE`` or
        ``TRUNCATE``.
    """

    __tablename__ = "proposal_attempt_windows"
    __table_args__ = (
        PrimaryKeyConstraint(
            "principal_type",
            "principal_id",
            name="pk_proposal_attempt_windows",
        ),
        CheckConstraint("current_count >= 0", name="current_count_non_negative"),
        CheckConstraint("previous_count >= 0", name="previous_count_non_negative"),
        CheckConstraint(
            "length(trim(principal_type)) > 0",
            name="principal_type_non_empty",
        ),
        CheckConstraint(
            "length(trim(principal_id)) > 0",
            name="principal_id_non_empty",
        ),
    )

    principal_type: Mapped[str] = mapped_column(String(32), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(128), nullable=False)
    window_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    current_count: Mapped[int] = mapped_column(Integer, nullable=False)
    previous_count: Mapped[int] = mapped_column(Integer, nullable=False)
    last_rate_limit_audit_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
