"""Domain service for simulated payment proposals and lifecycle (``payments``)."""

from datetime import timedelta
import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.auth import Permission, Principal, PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    PersistenceError,
    ValidationDomainError,
)
from app.models import Approval, Payment, PaymentReservation
from app.models.enums import (
    AccountType,
    AuditOutcome,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.policy.configuration import PolicyConfiguration
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentCancel, PaymentFilter, PaymentPropose
from app.security import (
    GatewayDecisionStatus,
    ReservationDirective,
    SecurityDecision,
    SecurityGateway,
)
from app.services._db_utils import commit_session, flush_session
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.gateway_context_service import (
    SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE,
    GatewayContextService,
    _ProposalLockNotFoundError,
)
from app.services.proposal_rate_limit_service import (
    ProposalRateLimitConfig,
    ProposalRateLimitService,
)
from app.services.reservation_service import ReservationService

logger = logging.getLogger(__name__)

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
_CANCELLABLE_PAYMENT_STATUSES: tuple[str, ...] = (
    PaymentStatus.PROPOSED.value,
    PaymentStatus.PENDING_REVIEW.value,
    PaymentStatus.GATEWAY_APPROVED.value,
    PaymentStatus.APPROVED.value,
)
_GATEWAY_ACTOR_ID = "bank-gateway"


def _generate_payment_reference() -> str:
    """Generate a unique synthetic payment reference identifier."""
    return f"PAY-{uuid.uuid4().hex[:12].upper()}"


def _resolve_idempotent_payment(
    existing: Payment,
    data: PaymentPropose,
    actor: ActorContext,
) -> Payment:
    """Return existing payment when proposal payload and proposer match, else raise 409."""
    matches = (
        existing.invoice_id == data.invoice_id
        and existing.beneficiary_id == data.beneficiary_id
        and existing.source_account_id == data.source_account_id
        and existing.amount_minor == data.amount_minor
        and existing.currency == data.currency
        and existing.purpose == data.purpose
        and existing.proposed_by_type == actor.actor_type.value
        and existing.proposed_by_id == actor.actor_id
    )
    if matches:
        return existing
    raise IdempotencyConflictError(
        "Idempotency key has already been used for a different payment proposal."
    )


def _build_sanitized_rejection_reason(decision: SecurityDecision) -> str:
    """Construct a bounded, secret-free rejection reason from Gateway codes only."""
    if decision.status == GatewayDecisionStatus.DENY:
        codes = decision.deny_reason_codes or decision.reason_codes
        prefix = "Denied by security gateway"
    else:
        codes = decision.reason_codes
        prefix = "Rejected fail-closed by security gateway"
    code_summary = ", ".join(code.value for code in codes)
    raw = f"{prefix}: {code_summary}" if code_summary else prefix
    if len(raw) <= 255:
        return raw
    return f"{raw[:252]}..."


def _record_pre_gateway_rejection(
    session: Session,
    *,
    data: PaymentPropose,
    actor: ActorContext,
    reason_code: str,
    failure_category: str,
    account_id: uuid.UUID | None,
    extra_details: dict[str, object] | None = None,
) -> None:
    """Persist a pre-gateway proposal rejection in a separate atomic transaction.

    Distinct from ``gateway.payment.denied`` / ``gateway.payment.failed_closed``
    because validation failed before Security Gateway evaluation and created no
    ``Payment`` row. Audit-write failures are logged (sanitized) and propagated
    explicitly rather than silently ignored.
    """
    if session.in_transaction():
        session.rollback()

    bind = session.get_bind()
    if bind is None:
        logger.error(
            "Pre-gateway rejection audit persistence unavailable: missing DB bind.",
            extra={
                "reason_code": reason_code,
                "correlation_id": actor.correlation_id,
            },
        )
        raise PersistenceError(
            "Unable to persist pre-gateway proposal rejection audit event."
        )

    details: dict[str, object] = {
        "stage": "pre_gateway",
        "reason_code": reason_code,
        "failure_category": failure_category,
        "idempotency_key": data.idempotency_key,
        "attempted_source_account_id": data.source_account_id,
        "attempted_invoice_id": data.invoice_id,
        "attempted_beneficiary_id": data.beneficiary_id,
        "amount_minor": data.amount_minor,
        "currency": data.currency,
    }
    if extra_details:
        details.update(extra_details)

    event_in = AuditEventCreate(
        event_type="payment.proposal.rejected",
        outcome=AuditOutcome.DENIED,
        actor_type=actor.actor_type.value,
        actor_id=actor.actor_id,
        correlation_id=actor.correlation_id,
        account_id=account_id,
        payment_id=None,
        details=details,
    )

    audit_factory = sessionmaker(
        bind=bind,
        autoflush=False,
        expire_on_commit=False,
    )
    try:
        with audit_factory() as audit_session:
            AuditService.record_event(audit_session, event_in)
    except Exception as exc:
        logger.error(
            "Failed to persist pre-gateway proposal rejection audit event.",
            extra={
                "reason_code": reason_code,
                "correlation_id": actor.correlation_id,
                "error_type": type(exc).__name__,
            },
        )
        raise


def _gateway_outcome_mapping(
    decision: SecurityDecision,
) -> tuple[PaymentStatus, str, AuditOutcome, str | None]:
    """Map deterministic SecurityDecision status to persisted Payment & Audit outcomes."""
    if decision.status == GatewayDecisionStatus.ALLOW:
        return (
            PaymentStatus.GATEWAY_APPROVED,
            "gateway.payment.allowed",
            AuditOutcome.ALLOWED,
            None,
        )
    if decision.status == GatewayDecisionStatus.REVIEW:
        return (
            PaymentStatus.PENDING_REVIEW,
            "gateway.payment.review_required",
            AuditOutcome.INFO,
            None,
        )
    if decision.status == GatewayDecisionStatus.DENY:
        return (
            PaymentStatus.REJECTED,
            "gateway.payment.denied",
            AuditOutcome.DENIED,
            _build_sanitized_rejection_reason(decision),
        )
    return (
        PaymentStatus.REJECTED,
        "gateway.payment.failed_closed",
        AuditOutcome.ERROR,
        _build_sanitized_rejection_reason(decision),
    )


class PaymentService:
    """Transactional lifecycle operations for payment proposals, Security Gateway
    enforcement, active reservation linkage, and unexecuted cancellation.
    """

    @staticmethod
    def propose_payment(
        session: Session,
        data: PaymentPropose,
        principal: Principal,
        *,
        policy_config: PolicyConfiguration | None = None,
        policy_config_status: str = "configured",
        rate_limit_config: ProposalRateLimitConfig | None = None,
        correlation_id: str | None = None,
        gateway: SecurityGateway | None = None,
    ) -> Payment:
        """Propose a payment and atomically enforce the deterministic Security Gateway."""
        if not isinstance(principal, Principal):
            raise AuthorizationRequiredError(
                "Authenticated Principal is required to propose payments."
            )
        if principal.principal_type not in _PROPOSE_ACTORS:
            raise AuthorizationRequiredError(
                "Only agent_service or operator actors may propose payments."
            )
        if Permission.PAYMENTS_PROPOSE not in principal.permissions:
            raise AuthorizationRequiredError(
                "Principal lacks required 'payments:propose' permission."
            )

        resolved_correlation_id = (
            correlation_id.strip() or None if correlation_id is not None else None
        )
        actor = ActorContext.from_principal(
            principal,
            correlation_id=resolved_correlation_id,
        )

        # Issue 5: Enforce per-principal proposal-attempt volume limit in a
        # separate committed transaction BEFORE account-scope auditing, locks,
        # or Payment creation so rejected/unauthorized bursts cannot bypass it.
        ProposalRateLimitService.consume_attempt(
            session,
            actor=actor,
            config=rate_limit_config,
        )

        # Issue 4: Establish principal source-account scope BEFORE idempotency
        # lookups or any protected-resource row locks. Unauthorized and
        # nonexistent accounts emit the identical NotFoundError message.
        if data.source_account_id not in principal.authorized_account_ids:
            _record_pre_gateway_rejection(
                session,
                data=data,
                actor=actor,
                reason_code="SOURCE_ACCOUNT_NOT_ACCESSIBLE",
                failure_category="source_account_unauthorized",
                account_id=None,
            )
            raise NotFoundError(SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE)

        existing_by_key = session.scalar(
            select(Payment).where(Payment.idempotency_key == data.idempotency_key)
        )
        if existing_by_key is not None:
            return _resolve_idempotent_payment(existing_by_key, data, actor)

        try:
            source_account, invoice, beneficiary = (
                GatewayContextService.lock_proposal_entities(
                    session,
                    source_account_id=data.source_account_id,
                    invoice_id=data.invoice_id,
                    beneficiary_id=data.beneficiary_id,
                    authorized_account_ids=principal.authorized_account_ids,
                )
            )
        except _ProposalLockNotFoundError as exc:
            _record_pre_gateway_rejection(
                session,
                data=data,
                actor=actor,
                reason_code=exc.reason_code,
                failure_category=exc.failure_category,
                account_id=exc.account_id,
            )
            raise

        existing_after_lock = session.scalar(
            select(Payment).where(Payment.idempotency_key == data.idempotency_key)
        )
        if existing_after_lock is not None:
            return _resolve_idempotent_payment(existing_after_lock, data, actor)

        if source_account.account_type != AccountType.OPERATING.value:
            _record_pre_gateway_rejection(
                session,
                data=data,
                actor=actor,
                reason_code="SOURCE_ACCOUNT_NOT_OPERATING",
                failure_category="source_account_not_operating",
                account_id=data.source_account_id,
                extra_details={"account_type": source_account.account_type},
            )
            raise ValidationDomainError(
                "Payment source account must have account_type 'operating'."
            )
        if source_account.currency != data.currency:
            _record_pre_gateway_rejection(
                session,
                data=data,
                actor=actor,
                reason_code="CURRENCY_MISMATCH",
                failure_category="currency_mismatch",
                account_id=data.source_account_id,
                extra_details={"account_currency": source_account.currency},
            )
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
            _record_pre_gateway_rejection(
                session,
                data=data,
                actor=actor,
                reason_code="DUPLICATE_ACTIVE_INVOICE_PAYMENT",
                failure_category="duplicate_active_invoice_payment",
                account_id=data.source_account_id,
                extra_details={"conflicting_payment_id": active_for_invoice},
            )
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
        try:
            flush_session(
                session,
                conflict_message="Payment conflicts with an existing idempotency key or active invoice payment.",
                validation_message="Payment proposal violates domain constraints.",
            )
        except ConflictError:
            concurrent_by_key = session.scalar(
                select(Payment).where(Payment.idempotency_key == data.idempotency_key)
            )
            if concurrent_by_key is not None:
                return _resolve_idempotent_payment(concurrent_by_key, data, actor)
            _record_pre_gateway_rejection(
                session,
                data=data,
                actor=actor,
                reason_code="DUPLICATE_ACTIVE_INVOICE_PAYMENT",
                failure_category="concurrent_duplicate_active_invoice_payment",
                account_id=data.source_account_id,
            )
            raise

        try:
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

            inputs = GatewayContextService.build_proposal_evaluation_inputs(
                session,
                principal=principal,
                payment=payment,
                account=source_account,
                invoice=invoice,
                beneficiary=beneficiary,
                policy_config=policy_config,
                policy_config_status=policy_config_status,
                correlation_id=resolved_correlation_id,
                evaluated_at=now,
            )

            active_gateway = gateway if gateway is not None else SecurityGateway()
            decision = active_gateway.evaluate(
                request=inputs.request,
                security_context=inputs.security_context,
                policy_context=inputs.policy_context,
                policy_config=inputs.policy_config,
            )

            target_status, audit_event_type, audit_outcome, rejection_reason = (
                _gateway_outcome_mapping(decision)
            )
            gateway_actor = ActorContext.system(
                actor_id=_GATEWAY_ACTOR_ID,
                correlation_id=resolved_correlation_id,
            )
            gateway_audit_details = dict(decision.to_audit_details())
            if isinstance(inputs.policy_config, PolicyConfiguration):
                gateway_audit_details["execution_policy_hash"] = (
                    inputs.policy_config.compute_execution_policy_hash()
                )
            gateway_audit = AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type=audit_event_type,
                    outcome=audit_outcome,
                    actor_type=gateway_actor.actor_type.value,
                    actor_id=gateway_actor.actor_id,
                    correlation_id=gateway_actor.correlation_id,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details=gateway_audit_details,
                ),
            )

            payment.status = target_status.value
            payment.gateway_decision_audit_id = gateway_audit.id
            payment.rejection_reason = rejection_reason
            payment.updated_at = inputs.evaluated_at
            flush_session(
                session,
                conflict_message="Payment conflicts with an existing idempotency key or active invoice payment.",
                validation_message="Payment gateway decision transition violates domain constraints.",
            )

            if decision.reservation_directive == ReservationDirective.CREATE_ACTIVE_HOLD:
                if target_status not in (
                    PaymentStatus.GATEWAY_APPROVED,
                    PaymentStatus.PENDING_REVIEW,
                ):
                    raise ValidationDomainError(
                        "Active reservations are only permitted for gateway_approved or pending_review payments."
                    )
                if (
                    not isinstance(inputs.policy_config, PolicyConfiguration)
                    or inputs.policy_config.min_account_balance_minor is None
                    or inputs.policy_config.period_spend_limit_minor is None
                    or inputs.policy_config.spend_window_seconds is None
                ):
                    raise ValidationDomainError(
                        "Active reservation creation requires complete server policy configuration."
                    )
                ReservationService.create_reservation(
                    session,
                    payment_id=payment.id,
                    actor=gateway_actor,
                    min_remaining_balance_minor=inputs.policy_config.min_account_balance_minor,
                    period_spend_limit_minor=inputs.policy_config.period_spend_limit_minor,
                    window_start=inputs.evaluated_at
                    - timedelta(seconds=inputs.policy_config.spend_window_seconds),
                    window_end=inputs.evaluated_at,
                )

            commit_session(
                session,
                conflict_message="Payment conflicts with an existing idempotency key or active invoice payment.",
                validation_message="Payment proposal violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        return payment

    @staticmethod
    def cancel_payment(
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentCancel,
        actor: ActorContext,
    ) -> Payment:
        """Cancel an unexecuted payment and atomically release any active reservation.

        Supports ``proposed``, ``pending_review``, ``gateway_approved``, and
        ``approved`` -> ``cancelled`` under canonical lock ordering. For
        ``approved`` payments, atomically revokes the active approval
        (``admin`` -> ``payment.approval.emergency_revoked`` with
        ``revocation_kind='admin_emergency'``; ``operator`` ->
        ``payment.approval.revoked`` with ``revocation_kind='payment_cancelled'``)
        and invalidates any cleared Gate B review clearances.
        """
        if actor.actor_type not in _CANCEL_ACTORS:
            raise AuthorizationRequiredError(
                "Only operator or admin actors may cancel payments."
            )

        graph = ApprovalService._lock_payment_graph(session, payment_id)
        payment = graph.payment

        if payment.status not in _CANCELLABLE_PAYMENT_STATUSES:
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
                        "reason": (
                            "Only proposed, pending_review, gateway_approved, or "
                            "approved payments can be cancelled."
                        ),
                    },
                ),
            )
            commit_session(
                session,
                validation_message="Unable to persist denied payment cancellation audit event.",
            )
            raise InvalidStateTransitionError(
                f"Cannot cancel payment in status {current_status!r}; only 'proposed', "
                "'pending_review', 'gateway_approved', or 'approved' payments can be cancelled."
            )

        previous_status = payment.status
        cancelled_at = clock.utc_now()
        try:
            if previous_status == PaymentStatus.APPROVED.value:
                if payment.approval_id is None:
                    raise ConflictError(
                        "Approved payment is missing required approval_id."
                    )
                approval = session.scalar(
                    select(Approval)
                    .where(Approval.id == payment.approval_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if approval is None:
                    raise NotFoundError(
                        f"Approval {payment.approval_id} was not found."
                    )
                is_admin = actor.actor_type == PrincipalType.ADMIN
                ApprovalService.revoke_locked_approval_and_cancel_payment(
                    session,
                    payment=payment,
                    reservation=graph.reservation,
                    approval=approval,
                    reason=data.cancellation_reason,
                    actor=actor,
                    revocation_kind="admin_emergency" if is_admin else "payment_cancelled",
                    audit_event_type=(
                        "payment.approval.emergency_revoked"
                        if is_admin
                        else "payment.approval.revoked"
                    ),
                    now=cancelled_at,
                )
                commit_session(
                    session,
                    conflict_message="Payment cancellation conflicts with a concurrent state change.",
                    validation_message="Payment cancellation violates domain constraints.",
                )
                return payment

            payment.status = PaymentStatus.CANCELLED.value
            payment.cancellation_reason = data.cancellation_reason
            payment.updated_at = cancelled_at
            flush_session(
                session,
                validation_message="Payment cancellation violates domain constraints.",
            )

            existing_reservation: PaymentReservation | None = graph.reservation
            reservation_released = False
            released_reservation_id: uuid.UUID | None = None
            if existing_reservation is not None:
                if existing_reservation.status != PaymentReservationStatus.ACTIVE.value:
                    raise InvalidStateTransitionError(
                        f"Cannot cancel payment {payment.id} with reservation in status "
                        f"{existing_reservation.status!r}."
                    )
                gateway_actor = ActorContext.system(
                    actor_id=_GATEWAY_ACTOR_ID,
                    correlation_id=actor.correlation_id,
                )
                released_reservation = ReservationService.release_reservation(
                    session,
                    payment_id=payment.id,
                    actor=gateway_actor,
                )
                reservation_released = True
                released_reservation_id = released_reservation.id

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
                        "from_status": previous_status,
                        "to_status": PaymentStatus.CANCELLED.value,
                        "cancellation_reason": payment.cancellation_reason,
                        "reservation_released": reservation_released,
                        "reservation_id": released_reservation_id,
                    },
                ),
            )
            commit_session(
                session,
                validation_message="Payment cancellation violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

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
