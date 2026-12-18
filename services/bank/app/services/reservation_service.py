"""Internal database-facing service for payment capacity reservations."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app import clock
from app.auth import PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    ValidationDomainError,
)
from app.models import Account, Payment, PaymentReservation
from app.models.enums import (
    AccountStatus,
    AccountType,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.money import INT64_MAX, Money
from app.schemas.common import ActorContext
from app.schemas.reservation import AccountSpendUsageSummary
from app.services._db_utils import flush_session

_RESERVABLE_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {
        PaymentStatus.PENDING_REVIEW.value,
        PaymentStatus.GATEWAY_APPROVED.value,
        PaymentStatus.APPROVED.value,
    }
)


def _require_system_actor(actor: ActorContext) -> None:
    """Restrict reservation lifecycle mutations to internal system actors."""
    if actor.actor_type != PrincipalType.SYSTEM:
        raise AuthorizationRequiredError(
            "Reservation lifecycle operations are restricted to internal system actors."
        )


def _validate_utc_window(
    window_start: datetime,
    window_end: datetime,
) -> tuple[datetime, datetime]:
    """Validate and normalize timezone-aware UTC accounting window bounds."""
    if window_start.tzinfo is None or window_end.tzinfo is None:
        raise ValidationDomainError(
            "Accounting window bounds must be timezone-aware UTC datetimes."
        )
    utc_start = window_start.astimezone(timezone.utc)
    utc_end = window_end.astimezone(timezone.utc)
    if utc_start > utc_end:
        raise ValidationDomainError(
            "Accounting window_start must be less than or equal to window_end."
        )
    return utc_start, utc_end


def _validate_minor_bound(
    value: object,
    *,
    label: str,
    allow_zero: bool,
) -> int:
    """Validate an exact int64 minor-unit boundary without inventing defaults."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationDomainError(
            f"{label} must be an exact integer minor-unit amount."
        )
    if value > INT64_MAX or (value < 0 if allow_zero else value <= 0):
        comparator = ">= 0" if allow_zero else "> 0"
        raise ValidationDomainError(
            f"{label} must satisfy {comparator} within 64-bit signed bounds."
        )
    return value


class ReservationService:
    """Narrow, deterministic internal service for payment reservation persistence.

    Operates inside the caller's active database transaction (flushing rather
    than committing) so ``Payment`` status transitions, ``PaymentReservation``
    writes, and audit/ledger entries commit or roll back atomically.

    Does NOT implement Stage 3 policy evaluation or Stage 4 approval/execution
    authorization; any capacity or spend thresholds used by tests or callers must
    be supplied explicitly rather than hardcoded here.
    """

    @staticmethod
    def get_reservation(
        session: Session,
        reservation_id: uuid.UUID,
    ) -> PaymentReservation:
        """Fetch a reservation by primary key or raise NotFoundError."""
        reservation = session.get(PaymentReservation, reservation_id)
        if reservation is None:
            raise NotFoundError(f"Payment reservation {reservation_id} was not found.")
        return reservation

    @staticmethod
    def get_by_payment_id(
        session: Session,
        payment_id: uuid.UUID,
    ) -> PaymentReservation | None:
        """Fetch the reservation bound to ``payment_id``, if any."""
        return session.scalar(
            select(PaymentReservation).where(
                PaymentReservation.payment_id == payment_id
            )
        )

    @staticmethod
    def get_active_reserved_minor(
        session: Session,
        source_account_id: uuid.UUID,
    ) -> int:
        """Return total active reserved minor units for ``source_account_id``."""
        account = session.get(Account, source_account_id)
        if account is None:
            raise NotFoundError(f"Account {source_account_id} was not found.")

        reserved_sum = session.scalar(
            select(func.coalesce(func.sum(PaymentReservation.amount_minor), 0)).where(
                PaymentReservation.source_account_id == source_account_id,
                PaymentReservation.status == PaymentReservationStatus.ACTIVE.value,
            )
        )
        return int(reserved_sum or 0)

    @staticmethod
    def get_account_usage_summary(
        session: Session,
        source_account_id: uuid.UUID,
        *,
        window_start: datetime,
        window_end: datetime,
    ) -> AccountSpendUsageSummary:
        """Compute POL-004 rolling-window gross spend without double counting.

        Counts ``executed`` and ``reversed`` payments whose ``executed_at``
        falls inside ``[window_start, window_end]``, plus every ``active``
        reservation with ``created_at <= window_end`` (even if created before
        ``window_start``, because an active hold represents ongoing committed
        spend exposure until released or consumed). ``released`` and
        ``consumed`` reservations are excluded so execution never
        double-counts and reversals do not shrink cumulative gross usage.
        """
        utc_start, utc_end = _validate_utc_window(window_start, window_end)
        account = session.get(Account, source_account_id)
        if account is None:
            raise NotFoundError(f"Account {source_account_id} was not found.")
        if account.account_type != AccountType.OPERATING.value:
            raise ValidationDomainError(
                "Cumulative spend accounting is defined only for operating accounts."
            )

        executed_sum, reversed_sum = session.execute(
            select(
                func.coalesce(
                    func.sum(
                        case(
                            (
                                Payment.status == PaymentStatus.EXECUTED.value,
                                Payment.amount_minor,
                            ),
                            else_=0,
                        )
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case(
                            (
                                Payment.status == PaymentStatus.REVERSED.value,
                                Payment.amount_minor,
                            ),
                            else_=0,
                        )
                    ),
                    0,
                ),
            ).where(
                Payment.source_account_id == source_account_id,
                Payment.status.in_(
                    (
                        PaymentStatus.EXECUTED.value,
                        PaymentStatus.REVERSED.value,
                    )
                ),
                Payment.executed_at.is_not(None),
                Payment.executed_at >= utc_start,
                Payment.executed_at <= utc_end,
            )
        ).one()

        active_reserved_sum = session.scalar(
            select(func.coalesce(func.sum(PaymentReservation.amount_minor), 0)).where(
                PaymentReservation.source_account_id == source_account_id,
                PaymentReservation.status == PaymentReservationStatus.ACTIVE.value,
                PaymentReservation.created_at <= utc_end,
            )
        )

        executed_minor = int(executed_sum or 0)
        reversed_minor = int(reversed_sum or 0)
        active_reserved_minor = int(active_reserved_sum or 0)

        total_money = (
            Money(executed_minor, account.currency)
            + Money(reversed_minor, account.currency)
            + Money(active_reserved_minor, account.currency)
        )

        return AccountSpendUsageSummary(
            source_account_id=account.id,
            currency=account.currency,
            window_start=utc_start,
            window_end=utc_end,
            executed_minor=executed_minor,
            reversed_minor=reversed_minor,
            active_reserved_minor=active_reserved_minor,
            total_usage_minor=total_money.amount_minor,
        )

    @classmethod
    def get_cumulative_usage_minor(
        cls,
        session: Session,
        source_account_id: uuid.UUID,
        *,
        window_start: datetime,
        window_end: datetime,
    ) -> int:
        """Return total POL-004 rolling-window cumulative usage minor units."""
        return cls.get_account_usage_summary(
            session,
            source_account_id,
            window_start=window_start,
            window_end=window_end,
        ).total_usage_minor

    @classmethod
    def create_reservation(
        cls,
        session: Session,
        *,
        payment_id: uuid.UUID,
        actor: ActorContext,
        min_remaining_balance_minor: int = 0,
        period_spend_limit_minor: int | None = None,
        window_start: datetime | None = None,
        window_end: datetime | None = None,
    ) -> PaymentReservation:
        """Create an ``active`` reservation under canonical Account -> Payment locking.

        Acquires ``SELECT ... FOR UPDATE`` on the source ``Account`` first and
        then on ``Payment``, checks available balance and optional caller-supplied
        cumulative spend limit, and flushes the new ``active`` row without
        committing so the caller controls atomic transaction commit/rollback.
        """
        _require_system_actor(actor)
        min_floor = _validate_minor_bound(
            min_remaining_balance_minor,
            label="min_remaining_balance_minor",
            allow_zero=True,
        )
        validated_spend_limit: int | None = None
        if period_spend_limit_minor is not None:
            validated_spend_limit = _validate_minor_bound(
                period_spend_limit_minor,
                label="period_spend_limit_minor",
                allow_zero=False,
            )
            if window_start is None or window_end is None:
                raise ValidationDomainError(
                    "window_start and window_end are required when period_spend_limit_minor is set."
                )
            _validate_utc_window(window_start, window_end)

        source_account_id = session.scalar(
            select(Payment.source_account_id).where(Payment.id == payment_id)
        )
        if source_account_id is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")

        # Canonical lock ordering: Account -> Payment (matches ADR 0008 §5.4).
        account = session.scalar(
            select(Account)
            .where(Account.id == source_account_id)
            .with_for_update()
        )
        if account is None:
            raise NotFoundError(f"Source account {source_account_id} was not found.")

        payment = session.scalar(
            select(Payment)
            .where(Payment.id == payment_id)
            .with_for_update()
        )
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")

        if account.account_type != AccountType.OPERATING.value:
            raise ValidationDomainError(
                "Payment reservations require an 'operating' source account."
            )
        if account.status != AccountStatus.ACTIVE.value:
            raise ValidationDomainError(
                "Payment reservations require an 'active' source account."
            )
        if account.currency != payment.currency:
            raise ValidationDomainError(
                "Reservation currency must match source account currency."
            )
        if payment.status not in _RESERVABLE_PAYMENT_STATUSES:
            raise InvalidStateTransitionError(
                f"Cannot create reservation for payment in status {payment.status!r}."
            )

        existing_reservation_id = session.scalar(
            select(PaymentReservation.id).where(
                PaymentReservation.payment_id == payment.id
            )
        )
        if existing_reservation_id is not None:
            raise ConflictError(
                f"Payment {payment.id} already has an existing reservation."
            )

        active_reserved_minor = cls.get_active_reserved_minor(session, account.id)
        available_after = (
            Money(account.balance_minor, account.currency)
            - Money(active_reserved_minor, account.currency)
            - Money(payment.amount_minor, payment.currency)
        )
        if available_after < Money(min_floor, account.currency):
            raise ConflictError(
                "Insufficient available account balance after active reservations."
            )

        if validated_spend_limit is not None:
            assert window_start is not None and window_end is not None
            current_usage = cls.get_cumulative_usage_minor(
                session,
                account.id,
                window_start=window_start,
                window_end=window_end,
            )
            projected_usage = Money(current_usage, account.currency) + Money(
                payment.amount_minor, account.currency
            )
            if projected_usage > Money(validated_spend_limit, account.currency):
                raise ConflictError(
                    "Projected cumulative spend exceeds the specified accounting boundary."
                )

        reservation = PaymentReservation(
            payment_id=payment.id,
            source_account_id=account.id,
            amount_minor=payment.amount_minor,
            currency=payment.currency,
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=clock.utc_now(),
            released_at=None,
        )
        session.add(reservation)
        flush_session(
            session,
            conflict_message="Payment already has a reservation.",
            validation_message="Payment reservation violates domain constraints.",
        )
        return reservation

    @staticmethod
    def release_reservation(
        session: Session,
        *,
        payment_id: uuid.UUID,
        actor: ActorContext,
    ) -> PaymentReservation:
        """Transition an ``active`` reservation to terminal ``released`` status."""
        _require_system_actor(actor)
        reservation = session.scalar(
            select(PaymentReservation)
            .where(PaymentReservation.payment_id == payment_id)
            .with_for_update()
        )
        if reservation is None:
            raise NotFoundError(
                f"Payment reservation for payment {payment_id} was not found."
            )
        if reservation.status != PaymentReservationStatus.ACTIVE.value:
            raise InvalidStateTransitionError(
                f"Cannot release reservation in terminal status {reservation.status!r}."
            )

        reservation.status = PaymentReservationStatus.RELEASED.value
        reservation.released_at = clock.utc_now()
        flush_session(
            session,
            validation_message="Payment reservation release violates domain constraints.",
        )
        return reservation

    @staticmethod
    def consume_reservation(
        session: Session,
        *,
        payment_id: uuid.UUID,
        actor: ActorContext,
    ) -> PaymentReservation:
        """Transition an ``active`` reservation to terminal ``consumed`` status."""
        _require_system_actor(actor)
        reservation = session.scalar(
            select(PaymentReservation)
            .where(PaymentReservation.payment_id == payment_id)
            .with_for_update()
        )
        if reservation is None:
            raise NotFoundError(
                f"Payment reservation for payment {payment_id} was not found."
            )
        if reservation.status != PaymentReservationStatus.ACTIVE.value:
            raise InvalidStateTransitionError(
                f"Cannot consume reservation in terminal status {reservation.status!r}."
            )

        reservation.status = PaymentReservationStatus.CONSUMED.value
        reservation.released_at = None
        flush_session(
            session,
            validation_message="Payment reservation consumption violates domain constraints.",
        )
        return reservation
