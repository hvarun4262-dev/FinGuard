"""Database-backed per-principal payment proposal-attempt volume limiter.

Uses a single fixed-cardinality row per ``(principal_type, principal_id)`` in
``proposal_attempt_windows`` (zero Redis, zero unbounded table growth) with an
exact-integer sliding-window counter approximation and bounded audit emission
(at most one ``payment.proposal.rate_limited`` event per principal per window).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
from typing import TYPE_CHECKING

from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.exceptions import ProposalRateLimitUnavailableError, RateLimitExceededError
from app.models.enums import AuditOutcome
from app.models.proposal_attempt_window import ProposalAttemptWindow
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.services.audit_service import AuditService

if TYPE_CHECKING:
    from app.config import Settings

logger = logging.getLogger(__name__)

_RATE_LIMIT_LOCK_PREFIX = "finguard.proposal_rate_limit:"
_MICROS_PER_SECOND = 1_000_000


def _to_utc(value: datetime) -> datetime:
    """Normalize a datetime to UTC (handling SQLite naive round-trips)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _timedelta_to_micros(delta: timedelta) -> int:
    """Convert a timedelta to exact integer microseconds without floats."""
    return (delta.days * 86_400 + delta.seconds) * _MICROS_PER_SECOND + delta.microseconds


def _is_exact_positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


@dataclass(frozen=True, slots=True)
class ProposalRateLimitConfig:
    """Immutable per-principal proposal-attempt limit configuration."""

    max_attempts: int
    window_seconds: int

    def __post_init__(self) -> None:
        if not _is_exact_positive_int(self.max_attempts):
            raise ValueError("max_attempts must be a positive integer.")
        if not _is_exact_positive_int(self.window_seconds):
            raise ValueError("window_seconds must be a positive integer.")

    @classmethod
    def from_settings(cls, settings: "Settings") -> "ProposalRateLimitConfig | None":
        """Build config from Settings without inventing unapproved thresholds."""
        limit = getattr(settings, "proposal_attempt_limit", None)
        window = getattr(settings, "proposal_attempt_window_seconds", None)
        if limit is None or window is None:
            return None
        return cls(max_attempts=limit, window_seconds=window)


class ProposalRateLimitService:
    """Atomic, multi-worker-safe per-principal proposal-attempt rate limiter."""

    @staticmethod
    def consume_attempt(
        session: Session,
        *,
        actor: ActorContext,
        config: ProposalRateLimitConfig | None,
    ) -> None:
        """Consume one proposal attempt in an isolated committed transaction.

        Fails closed with ``ProposalRateLimitUnavailableError`` if ``config`` is
        missing/invalid, system clock regresses, or database state cannot be
        evaluated safely. Raises ``RateLimitExceededError`` (HTTP 429) when the
        sliding-window counter exceeds ``config.max_attempts``, emitting at most
        one ``payment.proposal.rate_limited`` audit event per window.
        """
        if not isinstance(config, ProposalRateLimitConfig):
            raise ProposalRateLimitUnavailableError(
                "Proposal attempt rate limit is unavailable."
            )

        bind = session.get_bind()
        if bind is None:
            raise ProposalRateLimitUnavailableError(
                "Proposal attempt rate limit is unavailable."
            )

        if session.in_transaction():
            session.rollback()

        window_delta = timedelta(seconds=config.window_seconds)
        window_us = config.window_seconds * _MICROS_PER_SECOND
        rate_limit_factory = sessionmaker(
            bind=bind,
            autoflush=False,
            expire_on_commit=False,
        )

        exceeded = False
        retry_after_seconds = 1
        audit_emitted = False
        observed_projected = 0

        try:
            with rate_limit_factory() as rl_session:
                if bind.dialect.name == "postgresql":
                    lock_key = (
                        f"{_RATE_LIMIT_LOCK_PREFIX}"
                        f"{actor.actor_type.value}:{actor.actor_id}"
                    )
                    rl_session.execute(
                        text(
                            "SELECT pg_catalog.pg_advisory_xact_lock("
                            "pg_catalog.hashtextextended(:lock_key, 0))"
                        ),
                        {"lock_key": lock_key},
                    )

                row = rl_session.scalar(
                    select(ProposalAttemptWindow)
                    .where(
                        ProposalAttemptWindow.principal_type == actor.actor_type.value,
                        ProposalAttemptWindow.principal_id == actor.actor_id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )

                # Sample wall-clock time AFTER acquiring the per-principal lock so
                # concurrent threads cannot observe an earlier pre-lock timestamp
                # than a lock winner that committed a slightly later window_started_at.
                now = _to_utc(clock.utc_now())

                if row is None:
                    row = ProposalAttemptWindow(
                        principal_type=actor.actor_type.value,
                        principal_id=actor.actor_id,
                        window_started_at=now,
                        current_count=1,
                        previous_count=0,
                        last_rate_limit_audit_at=None,
                        updated_at=now,
                    )
                    rl_session.add(row)
                    rl_session.commit()
                    return

                window_started_at = _to_utc(row.window_started_at)
                elapsed_us = _timedelta_to_micros(now - window_started_at)
                if elapsed_us < 0:
                    rl_session.rollback()
                    raise ProposalRateLimitUnavailableError(
                        "Proposal attempt rate limit is unavailable."
                    )

                if elapsed_us < window_us:
                    new_window_start = window_started_at
                    new_prev = int(row.previous_count)
                    base_curr = int(row.current_count)
                    remaining_us = window_us - elapsed_us
                elif elapsed_us < 2 * window_us:
                    new_window_start = window_started_at + window_delta
                    new_prev = int(row.current_count)
                    base_curr = 0
                    elapsed_in_new_us = elapsed_us - window_us
                    remaining_us = window_us - elapsed_in_new_us
                else:
                    new_window_start = now
                    new_prev = 0
                    base_curr = 0
                    remaining_us = window_us

                weighted_prev = (new_prev * remaining_us) // window_us
                projected = weighted_prev + base_curr + 1
                observed_projected = projected

                row.window_started_at = new_window_start
                row.previous_count = new_prev
                row.updated_at = now

                if projected > config.max_attempts:
                    exceeded = True
                    row.current_count = base_curr
                    retry_after_seconds = max(
                        1,
                        (remaining_us + _MICROS_PER_SECOND - 1) // _MICROS_PER_SECOND,
                    )

                    last_audit = (
                        _to_utc(row.last_rate_limit_audit_at)
                        if row.last_rate_limit_audit_at is not None
                        else None
                    )
                    should_audit = last_audit is None or (
                        _timedelta_to_micros(now - last_audit) >= window_us
                    )
                    if should_audit:
                        row.last_rate_limit_audit_at = now
                        AuditService.append_event(
                            rl_session,
                            AuditEventCreate(
                                event_type="payment.proposal.rate_limited",
                                outcome=AuditOutcome.DENIED,
                                actor_type=actor.actor_type.value,
                                actor_id=actor.actor_id,
                                correlation_id=actor.correlation_id,
                                account_id=None,
                                payment_id=None,
                                details={
                                    "stage": "pre_gateway",
                                    "reason_code": "PROPOSAL_ATTEMPT_LIMIT_EXCEEDED",
                                    "limit": config.max_attempts,
                                    "window_seconds": config.window_seconds,
                                    "projected_count": observed_projected,
                                    "retry_after_seconds": retry_after_seconds,
                                    "audit_bounded_per_window": True,
                                },
                            ),
                        )
                        audit_emitted = True
                else:
                    row.current_count = base_curr + 1

                rl_session.commit()
        except (RateLimitExceededError, ProposalRateLimitUnavailableError):
            raise
        except SQLAlchemyError as exc:
            logger.error(
                "Proposal rate-limit evaluation failed; failing closed.",
                extra={
                    "error_type": type(exc).__name__,
                    "correlation_id": actor.correlation_id,
                },
            )
            raise ProposalRateLimitUnavailableError(
                "Proposal attempt rate limit is unavailable."
            ) from None

        if exceeded:
            logger.warning(
                "Payment proposal rate limit exceeded.",
                extra={
                    "actor_type": actor.actor_type.value,
                    "actor_id": actor.actor_id,
                    "correlation_id": actor.correlation_id,
                    "audit_emitted": audit_emitted,
                },
            )
            raise RateLimitExceededError(
                "Proposal attempt limit exceeded. Retry later.",
                retry_after_seconds=retry_after_seconds,
            )
