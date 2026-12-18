"""Domain service for simulated payment proposals and Stage 2 lifecycle (`payments`)."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import clock
from app.auth import PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    ValidationDomainError,
)
from app.models import Account, Beneficiary, Invoice, Payment
from app.models.enums import AccountType, AuditOutcome, PaymentStatus
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentCancel, PaymentFilter, PaymentPropose
from app.services._db_utils import commit_session, flush_session
from app.services.audit_service import AuditService

_PROPOSE_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.AGENT_SERVICE, PrincipalType.OPERATOR}
)
_CANCEL_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.OPERATOR, PrincipalType.ADMIN}
)
_ACTIVE_PAYMENT_STATUSES: tuple[str, ...] = (
    PaymentStatus.PROPOSED.value,
    PaymentStatus.PENDING_REVIEW.value,
    PaymentStatus.GATEWAY_APPROVED.value,
    PaymentStatus.APPROVED.value,
    PaymentStatus.EXECUTED.value,
)


def _generate_payment_reference() -> str:
    """Generate a unique synthetic payment reference identifier."""
    return f"PAY-{uuid.uuid4().hex[:12].upper()}"


class PaymentService:
    """Stage 2 business operations for payment proposals and unexecuted cancellation.

    Enforces ``docs/PAYMENT_STATE_MACHINE.md`` §8: in Stage 2, payments may only
    be created in ``proposed`` status and cancelled from ``proposed -> cancelled``.
    Stage 3 Security Gateway evaluation and Stage 4 human approval, execution,
    and reversal remain intentionally unavailable until those stages are built.
    """

    @staticmethod
    def propose_payment(
        session: Session,
        data: PaymentPropose,
        actor: ActorContext,
    ) -> Payment:
        """Submit a new payment intention in ``proposed`` status (idempotent by key)."""
        if actor.actor_type not in _PROPOSE_ACTORS:
            raise AuthorizationRequiredError(
                "Only agent_service or operator actors may propose payments."
            )

        existing_by_key = session.scalar(
            select(Payment).where(Payment.idempotency_key == data.idempotency_key)
        )
        if existing_by_key is not None:
            matches = (
                existing_by_key.invoice_id == data.invoice_id
                and existing_by_key.beneficiary_id == data.beneficiary_id
                and existing_by_key.source_account_id == data.source_account_id
                and existing_by_key.amount_minor == data.amount_minor
                and existing_by_key.currency == data.currency
                and existing_by_key.purpose == data.purpose
                and existing_by_key.proposed_by_type == actor.actor_type.value
                and existing_by_key.proposed_by_id == actor.actor_id
            )
            if matches:
                return existing_by_key
            raise IdempotencyConflictError(
                "Idempotency key has already been used for a different payment proposal."
            )

        invoice = session.get(Invoice, data.invoice_id)
        if invoice is None:
            raise NotFoundError(f"Invoice {data.invoice_id} was not found.")

        beneficiary = session.get(Beneficiary, data.beneficiary_id)
        if beneficiary is None:
            raise NotFoundError(f"Beneficiary {data.beneficiary_id} was not found.")

        source_account = session.get(Account, data.source_account_id)
        if source_account is None:
            raise NotFoundError(f"Source account {data.source_account_id} was not found.")

        if source_account.account_type != AccountType.OPERATING.value:
            raise ValidationDomainError(
                "Payment source account must have account_type 'operating'."
            )
        if source_account.currency != data.currency:
            raise ValidationDomainError(
                "Payment currency must match source account currency."
            )

        active_for_invoice = session.scalar(
            select(Payment.id).where(
                Payment.invoice_id == data.invoice_id,
                Payment.status.in_(_ACTIVE_PAYMENT_STATUSES),
            )
        )
        if active_for_invoice is not None:
            raise ConflictError(
                f"An active or executed payment already exists for invoice {data.invoice_id}."
            )

        now = clock.utc_now()
        payment = Payment(
            payment_reference=_generate_payment_reference(),
            idempotency_key=data.idempotency_key,
            invoice_id=data.invoice_id,
            beneficiary_id=data.beneficiary_id,
            source_account_id=data.source_account_id,
            amount_minor=data.amount_minor,
            currency=data.currency,
            status=PaymentStatus.PROPOSED.value,
            proposed_by_type=actor.actor_type.value,
            proposed_by_id=actor.actor_id,
            purpose=data.purpose,
            created_at=now,
            updated_at=now,
        )
        session.add(payment)
        flush_session(
            session,
            conflict_message="Payment conflicts with an existing idempotency key or active invoice payment.",
            validation_message="Payment proposal violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.proposed",
                outcome=AuditOutcome.INFO,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                account_id=payment.source_account_id,
                payment_id=payment.id,
                details={
                    "payment_reference": payment.payment_reference,
                    "idempotency_key": payment.idempotency_key,
                    "invoice_id": payment.invoice_id,
                    "beneficiary_id": payment.beneficiary_id,
                    "amount_minor": payment.amount_minor,
                    "currency": payment.currency,
                },
            ),
        )
        commit_session(
            session,
            conflict_message="Payment conflicts with an existing idempotency key or active invoice payment.",
            validation_message="Payment proposal violates domain constraints.",
        )
        return payment

    @staticmethod
    def cancel_payment(
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentCancel,
        actor: ActorContext,
    ) -> Payment:
        """Cancel an unexecuted ``proposed`` payment (``proposed -> cancelled``).

        Per ``docs/PAYMENT_STATE_MACHINE.md`` §8, attempting to cancel any
        non-``proposed`` payment in Stage 2 records a denied audit event and
        raises ``InvalidStateTransitionError``.
        """
        if actor.actor_type not in _CANCEL_ACTORS:
            raise AuthorizationRequiredError(
                "Only operator or admin actors may cancel payments."
            )

        payment = session.scalar(
            select(Payment).where(Payment.id == payment_id).with_for_update()
        )
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")

        if payment.status != PaymentStatus.PROPOSED.value:
            current_status = payment.status
            AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.cancel.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=actor.actor_type.value,
                    actor_id=actor.actor_id,
                    correlation_id=actor.correlation_id,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "payment_reference": payment.payment_reference,
                        "current_status": current_status,
                        "reason": "Only proposed payments can be cancelled in Stage 2.",
                    },
                ),
            )
            commit_session(
                session,
                validation_message="Unable to persist denied payment cancellation audit event.",
            )
            raise InvalidStateTransitionError(
                f"Cannot cancel payment in status {current_status!r}; only 'proposed' payments can be cancelled."
            )

        payment.status = PaymentStatus.CANCELLED.value
        payment.cancellation_reason = data.cancellation_reason
        payment.updated_at = clock.utc_now()
        flush_session(
            session,
            validation_message="Payment cancellation violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.cancelled",
                outcome=AuditOutcome.INFO,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                account_id=payment.source_account_id,
                payment_id=payment.id,
                details={
                    "payment_reference": payment.payment_reference,
                    "from_status": PaymentStatus.PROPOSED.value,
                    "to_status": PaymentStatus.CANCELLED.value,
                    "cancellation_reason": payment.cancellation_reason,
                },
            ),
        )
        commit_session(
            session,
            validation_message="Payment cancellation violates domain constraints.",
        )
        return payment

    @staticmethod
    def get_payment(session: Session, payment_id: uuid.UUID) -> Payment:
        """Return a Payment by ID or raise NotFoundError."""
        payment = session.get(Payment, payment_id)
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")
        return payment

    @staticmethod
    def list_payments(session: Session, filters: PaymentFilter) -> list[Payment]:
        """List payment proposals with optional filters and pagination."""
        stmt = select(Payment)
        if filters.status is not None:
            stmt = stmt.where(Payment.status == filters.status.value)
        if filters.invoice_id is not None:
            stmt = stmt.where(Payment.invoice_id == filters.invoice_id)
        if filters.beneficiary_id is not None:
            stmt = stmt.where(Payment.beneficiary_id == filters.beneficiary_id)
        if filters.source_account_id is not None:
            stmt = stmt.where(Payment.source_account_id == filters.source_account_id)
        if filters.payment_reference is not None:
            stmt = stmt.where(Payment.payment_reference == filters.payment_reference)
        if filters.proposed_by_type is not None:
            stmt = stmt.where(Payment.proposed_by_type == filters.proposed_by_type)

        stmt = (
            stmt.order_by(Payment.created_at.asc(), Payment.id.asc())
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())
