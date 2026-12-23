"""Append-only hash-chained audit event service."""

from datetime import timezone
import uuid

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import clock
from app.exceptions import NotFoundError
from app.models import GENESIS_AUDIT_PREV_HASH, AuditEvent, compute_audit_event_hash
from app.schemas.audit import (
    AuditChainVerificationResult,
    AuditEventCreate,
    AuditEventFilter,
)
from app.services._db_utils import commit_session, flush_session, map_sqlalchemy_error

_AUDIT_CHAIN_LOCK_KEY = "finguard.audit_events.hash_chain"
DEFAULT_VERIFY_BATCH_SIZE = 500


class AuditService:
    """Domain service for append-only hash-chained audit logging and verification."""

    @staticmethod
    def append_event(session: Session, event_in: AuditEventCreate) -> AuditEvent:
        """Append a hash-chained AuditEvent inside the caller's active transaction.

        Does NOT commit so the caller commits business state and audit history
        together atomically. Acquires PostgreSQL advisory transaction lock
        matching ``0007_audit_hash_chain`` to serialize concurrent writers.
        """
        bind = session.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            session.execute(
                text(
                    "SELECT pg_catalog.pg_advisory_xact_lock("
                    "pg_catalog.hashtextextended(:lock_key, 0))"
                ),
                {"lock_key": _AUDIT_CHAIN_LOCK_KEY},
            )

        latest = session.execute(
            select(AuditEvent.seq, AuditEvent.event_hash)
            .order_by(AuditEvent.seq.desc())
            .limit(1)
        ).first()

        if latest is None:
            next_seq = 1
            prev_hash = GENESIS_AUDIT_PREV_HASH
        else:
            next_seq = int(latest.seq) + 1
            prev_hash = str(latest.event_hash)

        created_at = clock.utc_now()
        event_hash = compute_audit_event_hash(
            seq=next_seq,
            prev_hash=prev_hash,
            event_type=event_in.event_type,
            outcome=event_in.outcome.value,
            actor_type=event_in.actor_type,
            actor_id=event_in.actor_id,
            correlation_id=event_in.correlation_id,
            account_id=event_in.account_id,
            transaction_id=event_in.transaction_id,
            payment_id=event_in.payment_id,
            attempt_id=event_in.attempt_id,
            details=event_in.details,
            created_at=created_at,
        )

        audit_event = AuditEvent(
            seq=next_seq,
            prev_hash=prev_hash,
            event_hash=event_hash,
            event_type=event_in.event_type,
            outcome=event_in.outcome.value,
            actor_type=event_in.actor_type,
            actor_id=event_in.actor_id,
            correlation_id=event_in.correlation_id,
            account_id=event_in.account_id,
            transaction_id=event_in.transaction_id,
            payment_id=event_in.payment_id,
            attempt_id=event_in.attempt_id,
            details=event_in.details,
            created_at=created_at,
        )
        session.add(audit_event)
        flush_session(
            session,
            conflict_message="Audit event sequence or hash conflict.",
            validation_message="Audit event violates integrity constraints.",
        )
        return audit_event

    @classmethod
    def record_event(cls, session: Session, event_in: AuditEventCreate) -> AuditEvent:
        """Append and atomically commit a standalone AuditEvent."""
        audit_event = cls.append_event(session, event_in)
        commit_session(
            session,
            conflict_message="Audit event sequence or hash conflict.",
            validation_message="Audit event violates integrity constraints.",
        )
        return audit_event

    @staticmethod
    def get_event(session: Session, audit_event_id: uuid.UUID) -> AuditEvent:
        """Fetch a single AuditEvent by ID or raise NotFoundError."""
        event = session.get(AuditEvent, audit_event_id)
        if event is None:
            raise NotFoundError(f"Audit event {audit_event_id} was not found.")
        return event

    @staticmethod
    def list_events(session: Session, filters: AuditEventFilter) -> list[AuditEvent]:
        """List AuditEvents ordered monotonically by ``seq`` using relational filters."""
        stmt = select(AuditEvent)
        if filters.payment_id is not None:
            stmt = stmt.where(AuditEvent.payment_id == filters.payment_id)
        if filters.transaction_id is not None:
            stmt = stmt.where(AuditEvent.transaction_id == filters.transaction_id)
        if filters.account_id is not None:
            stmt = stmt.where(AuditEvent.account_id == filters.account_id)
        if filters.event_type is not None:
            stmt = stmt.where(AuditEvent.event_type == filters.event_type)
        if filters.outcome is not None:
            stmt = stmt.where(AuditEvent.outcome == filters.outcome.value)
        if filters.actor_type is not None:
            stmt = stmt.where(AuditEvent.actor_type == filters.actor_type)
        if filters.actor_id is not None:
            stmt = stmt.where(AuditEvent.actor_id == filters.actor_id)
        if filters.correlation_id is not None:
            stmt = stmt.where(AuditEvent.correlation_id == filters.correlation_id)

        stmt = (
            stmt.order_by(AuditEvent.seq.asc())
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())

    @staticmethod
    def verify_chain(
        session: Session,
        *,
        batch_size: int = DEFAULT_VERIFY_BATCH_SIZE,
    ) -> AuditChainVerificationResult:
        """Verify full hash-chain sequence continuity and SHA-256 digests in bounded memory.

        Uses keyset pagination (``WHERE seq > :last_seq ORDER BY seq ASC LIMIT
        :batch_size``) selecting scalar columns only so peak memory is strictly
        O(``batch_size``) without populating the ORM identity map or detaching
        caller-owned session objects.
        """
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size < 1:
            raise ValueError("batch_size must be a positive integer.")

        expected_seq = 1
        expected_prev_hash = GENESIS_AUDIT_PREV_HASH
        checked = 0
        last_seen_seq: int | None = None
        last_verified_seq: int | None = None
        last_verified_hash: str | None = None

        while True:
            batch_stmt = select(
                AuditEvent.seq,
                AuditEvent.prev_hash,
                AuditEvent.event_hash,
                AuditEvent.event_type,
                AuditEvent.outcome,
                AuditEvent.actor_type,
                AuditEvent.actor_id,
                AuditEvent.correlation_id,
                AuditEvent.account_id,
                AuditEvent.transaction_id,
                AuditEvent.payment_id,
                AuditEvent.attempt_id,
                AuditEvent.details,
                AuditEvent.created_at,
            )
            if last_seen_seq is not None:
                batch_stmt = batch_stmt.where(AuditEvent.seq > last_seen_seq)
            batch_stmt = batch_stmt.order_by(AuditEvent.seq.asc()).limit(batch_size)
            try:
                rows = session.execute(batch_stmt).all()
            except SQLAlchemyError as exc:
                raise map_sqlalchemy_error(exc) from None

            if not rows:
                break

            for row in rows:
                seq = int(row.seq)
                prev_hash = row.prev_hash
                event_hash = row.event_hash

                if seq != expected_seq:
                    return AuditChainVerificationResult(
                        is_valid=False,
                        checked_events=checked,
                        latest_seq=last_verified_seq,
                        latest_event_hash=last_verified_hash,
                        error_message=(
                            f"Sequence gap or invalid start: expected seq {expected_seq}, "
                            f"found {seq}."
                        ),
                    )
                if prev_hash != expected_prev_hash:
                    return AuditChainVerificationResult(
                        is_valid=False,
                        checked_events=checked,
                        latest_seq=last_verified_seq,
                        latest_event_hash=last_verified_hash,
                        error_message=(
                            f"Hash-chain linkage mismatch at seq {seq}."
                        ),
                    )

                created_at = row.created_at
                if created_at.tzinfo is None:
                    # SQLite strips tzinfo on round-trip; canonical UTC matches storage.
                    created_at = created_at.replace(tzinfo=timezone.utc)

                details = row.details if isinstance(row.details, dict) else {}
                try:
                    expected_hash = compute_audit_event_hash(
                        seq=seq,
                        prev_hash=prev_hash,
                        event_type=row.event_type,
                        outcome=row.outcome,
                        actor_type=row.actor_type,
                        actor_id=row.actor_id,
                        correlation_id=row.correlation_id,
                        account_id=row.account_id,
                        transaction_id=row.transaction_id,
                        payment_id=row.payment_id,
                        attempt_id=row.attempt_id,
                        details=details,
                        created_at=created_at,
                    )
                except (ValueError, TypeError):
                    return AuditChainVerificationResult(
                        is_valid=False,
                        checked_events=checked,
                        latest_seq=last_verified_seq,
                        latest_event_hash=last_verified_hash,
                        error_message=(
                            f"Audit event integrity error at seq {seq}."
                        ),
                    )
                if event_hash != expected_hash:
                    return AuditChainVerificationResult(
                        is_valid=False,
                        checked_events=checked,
                        latest_seq=last_verified_seq,
                        latest_event_hash=last_verified_hash,
                        error_message=(
                            f"Event digest mismatch at seq {seq}."
                        ),
                    )

                checked += 1
                last_seen_seq = seq
                last_verified_seq = seq
                last_verified_hash = str(event_hash)
                expected_seq += 1
                expected_prev_hash = str(event_hash)

            if len(rows) < batch_size:
                break

        return AuditChainVerificationResult(
            is_valid=True,
            checked_events=checked,
            latest_seq=last_verified_seq,
            latest_event_hash=last_verified_hash,
            error_message=None,
        )
