"""SQLAlchemy ORM model for security and financial audit events (`audit_events`)."""

from datetime import datetime, timezone
import hashlib
import json
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import (
    BigInteger,
    CHAR,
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
    from app.models.payment import Payment
    from app.models.transaction import Transaction


GENESIS_AUDIT_PREV_HASH: str = "0" * 64


def compute_audit_event_hash(
    *,
    seq: int,
    prev_hash: str,
    event_type: str,
    outcome: str,
    actor_type: str,
    actor_id: str,
    correlation_id: str | None,
    account_id: uuid.UUID | None,
    transaction_id: uuid.UUID | None,
    attempt_id: uuid.UUID | None,
    details: dict[str, Any],
    created_at: datetime,
    payment_id: uuid.UUID | None = None,
) -> str:
    """Compute a deterministic SHA-256 hex digest over immutable audit fields."""
    if seq < 1:
        raise ValueError("Audit sequence number must be >= 1.")
    if len(prev_hash) != 64 or not all(ch in "0123456789abcdef" for ch in prev_hash):
        raise ValueError("prev_hash must be a 64-character lowercase hex string.")
    if created_at.tzinfo is None:
        raise ValueError("created_at must be timezone-aware for canonical hashing.")

    payload = {
        "seq": seq,
        "prev_hash": prev_hash,
        "event_type": event_type,
        "outcome": outcome,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "correlation_id": correlation_id,
        "account_id": str(account_id) if account_id is not None else None,
        "transaction_id": str(transaction_id) if transaction_id is not None else None,
        "payment_id": str(payment_id) if payment_id is not None else None,
        "attempt_id": str(attempt_id) if attempt_id is not None else None,
        "details": details,
        "created_at": created_at.astimezone(timezone.utc).isoformat(),
    }
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


class AuditEvent(Base):
    """Structured security and financial event log row (`audit_events`).

    Uses ``JSONB`` on PostgreSQL with a portable ``JSON`` fallback so SQLite
    unit tests run without PostgreSQL extensions. Append-only triggers and the
    audit append service are intentionally deferred to later domain stages.

    Hash-Chain & Concurrency Protocol:
        - ``seq`` is a strictly positive monotonic sequence number.
        - ``prev_hash`` links to the prior event's ``event_hash`` (or
          ``GENESIS_AUDIT_PREV_HASH`` for ``seq = 1``).
        - ``event_hash`` stores the SHA-256 digest from
          ``compute_audit_event_hash``.
        - Concurrent writers in PostgreSQL serialize chain appends inside the
          database transaction using ``pg_advisory_xact_lock(...)``:
          (1) acquire chain lock, (2) read latest ``seq`` and ``event_hash``,
          (3) construct next event, (4) compute ``event_hash``, (5) insert row,
          (6) commit atomically with the business operation.
        - Hash chaining provides tamper evidence upon independent verification;
          it does not prevent a PostgreSQL superuser or table owner from
          rewriting history.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint("seq >= 1", name="seq_positive"),
        CheckConstraint("length(prev_hash) = 64", name="prev_hash_length"),
        CheckConstraint("length(event_hash) = 64", name="event_hash_length"),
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
    seq: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    prev_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(CHAR(64), unique=True, nullable=False)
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
    payment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "payments.id",
            ondelete="RESTRICT",
            name="fk_audit_events_payment_id_payments",
            use_alter=True,
        ),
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
    payment: Mapped["Payment | None"] = relationship(
        "Payment",
        foreign_keys=[payment_id],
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
