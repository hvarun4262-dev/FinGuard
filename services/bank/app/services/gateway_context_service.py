"""Server-side trusted context builder for Stage 3E SecurityGateway evaluations."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import uuid

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import clock
from app.auth import Principal, PrincipalType
from app.exceptions import NotFoundError
from app.models import Account, Beneficiary, Invoice, Payment, PaymentReservation
from app.models.enums import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.policy import (
    AccountContext,
    BeneficiaryContext,
    DuplicateContext,
    InvoiceContext,
    PolicyActionType,
    PolicyConfiguration,
    PolicyEvaluationContext,
    ProposedFinancialAction,
    SpendUsageContext,
    VelocityContext,
)
from app.security import (
    AccountAuthorizationContext,
    GatewayRequest,
    PaymentLifecycleContext,
    ReservationContext,
    SecurityContext,
)
from app.services._db_utils import map_sqlalchemy_error
from app.services.reservation_service import ReservationService

logger = logging.getLogger(__name__)

_ACTIVE_INVOICE_PAYMENT_STATUSES: tuple[str, ...] = (
    PaymentStatus.PROPOSED.value,
    PaymentStatus.PENDING_REVIEW.value,
    PaymentStatus.GATEWAY_APPROVED.value,
    PaymentStatus.APPROVED.value,
    PaymentStatus.EXECUTED.value,
)

# POL-006 & POL-007 cross-invoice heuristic count cleared/settled proposals only
# (excluding rejected, cancelled, and failed probes).
_QUALIFYING_VELOCITY_AND_CROSS_INVOICE_STATUSES: tuple[str, ...] = (
    PaymentStatus.PENDING_REVIEW.value,
    PaymentStatus.GATEWAY_APPROVED.value,
    PaymentStatus.APPROVED.value,
    PaymentStatus.EXECUTED.value,
)


SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE = (
    "Source account was not found or is not accessible."
)


class _ProposalLockNotFoundError(NotFoundError):
    """Internal NotFoundError carrying sanitized pre-gateway audit metadata."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str,
        failure_category: str,
        account_id: uuid.UUID | None,
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.failure_category = failure_category
        self.account_id = account_id


class _InvalidPolicyConfigMarker:
    """Opaque sentinel representing malformed server policy configuration."""


INVALID_POLICY_CONFIG_MARKER = _InvalidPolicyConfigMarker()


def _to_utc_datetime(value: datetime | None) -> datetime | None:
    """Normalize a non-null datetime to timezone-aware UTC (handling SQLite round-trips)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class GatewayEvaluationInputs:
    """Assembled inputs passed from Bank Service persistence into SecurityGateway."""

    request: GatewayRequest | None
    security_context: SecurityContext | None
    policy_context: PolicyEvaluationContext | None
    policy_config: object | None
    evaluated_at: datetime


class GatewayContextService:
    """Constructs trusted, row-locked Gateway inputs from authoritative DB state."""

    @staticmethod
    def lock_proposal_entities(
        session: Session,
        *,
        source_account_id: uuid.UUID,
        invoice_id: uuid.UUID,
        beneficiary_id: uuid.UUID,
        authorized_account_ids: frozenset[uuid.UUID],
    ) -> tuple[Account, Invoice, Beneficiary]:
        """Authorize source account scope, then lock Account -> Invoice -> Beneficiary.

        Enforces Issue 4 invariant: principal account authorization is established
        BEFORE acquiring any protected-resource row locks. Unauthorized and
        nonexistent source accounts raise the identical ``NotFoundError`` message
        to prevent account enumeration.

        Uses ``populate_existing=True`` so identity-map caches never mask
        concurrent database state changes.
        """
        if source_account_id not in authorized_account_ids:
            raise _ProposalLockNotFoundError(
                SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE,
                reason_code="SOURCE_ACCOUNT_NOT_ACCESSIBLE",
                failure_category="source_account_unauthorized",
                account_id=None,
            )

        try:
            account = session.scalar(
                select(Account)
                .where(Account.id == source_account_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if account is None:
                raise _ProposalLockNotFoundError(
                    SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE,
                    reason_code="SOURCE_ACCOUNT_NOT_ACCESSIBLE",
                    failure_category="source_account_not_found",
                    account_id=None,
                )

            invoice = session.scalar(
                select(Invoice)
                .where(Invoice.id == invoice_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if invoice is None:
                raise _ProposalLockNotFoundError(
                    f"Invoice {invoice_id} was not found.",
                    reason_code="INVOICE_NOT_FOUND",
                    failure_category="invoice_not_found",
                    account_id=source_account_id,
                )

            beneficiary = session.scalar(
                select(Beneficiary)
                .where(Beneficiary.id == beneficiary_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if beneficiary is None:
                raise _ProposalLockNotFoundError(
                    f"Beneficiary {beneficiary_id} was not found.",
                    reason_code="BENEFICIARY_NOT_FOUND",
                    failure_category="beneficiary_not_found",
                    account_id=source_account_id,
                )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

        return account, invoice, beneficiary

    @staticmethod
    def build_proposal_evaluation_inputs(
        session: Session,
        *,
        principal: Principal,
        payment: Payment,
        account: Account,
        invoice: Invoice,
        beneficiary: Beneficiary,
        policy_config: PolicyConfiguration | None,
        policy_config_status: str = "configured",
        correlation_id: str | None = None,
        evaluated_at: datetime | None = None,
        request_id: uuid.UUID | None = None,
        action_id: uuid.UUID | None = None,
    ) -> GatewayEvaluationInputs:
        """Assemble locked, fresh Stage 3E Gateway and Stage 3D Policy Engine inputs.

        Database query failures propagate as sanitized domain/persistence errors
        after rollback; policy configuration unavailability and security-context
        validation anomalies return fail-closed inputs so ``SecurityGateway``
        emits a deterministic ``ERROR`` decision.
        """
        resolved_eval_at = _to_utc_datetime(evaluated_at or clock.utc_now())
        assert resolved_eval_at is not None
        resolved_request_id = request_id or uuid.uuid4()
        resolved_action_id = action_id or uuid.uuid4()

        active_config: PolicyConfiguration | None = (
            policy_config if isinstance(policy_config, PolicyConfiguration) else None
        )
        gateway_policy_config: object | None
        if policy_config_status == "invalid":
            gateway_policy_config = INVALID_POLICY_CONFIG_MARKER
        else:
            gateway_policy_config = active_config

        try:
            active_reserved_minor = ReservationService.get_active_reserved_minor(
                session, account.id
            )
            existing_reservation = ReservationService.get_by_payment_id(
                session, payment.id
            )

            spend_usage_ctx: SpendUsageContext | None = None
            if (
                active_config is not None
                and active_config.spend_window_seconds is not None
                and account.account_type == AccountType.OPERATING.value
            ):
                spend_window_start = resolved_eval_at - timedelta(
                    seconds=active_config.spend_window_seconds
                )
                usage_summary = ReservationService.get_account_usage_summary(
                    session,
                    account.id,
                    window_start=spend_window_start,
                    window_end=resolved_eval_at,
                )
                spend_usage_ctx = SpendUsageContext.from_usage_summary(usage_summary)

            velocity_ctx: VelocityContext | None = None
            if (
                active_config is not None
                and active_config.velocity_window_seconds is not None
            ):
                vel_window_start = resolved_eval_at - timedelta(
                    seconds=active_config.velocity_window_seconds
                )
                qualifying_count = session.scalar(
                    select(func.count(Payment.id)).where(
                        Payment.source_account_id == account.id,
                        Payment.id != payment.id,
                        Payment.status.in_(
                            _QUALIFYING_VELOCITY_AND_CROSS_INVOICE_STATUSES
                        ),
                        Payment.created_at >= vel_window_start,
                        Payment.created_at <= resolved_eval_at,
                    )
                )
                velocity_ctx = VelocityContext(
                    source_account_id=account.id,
                    window_start=vel_window_start,
                    window_end=resolved_eval_at,
                    qualifying_payment_count=int(qualifying_count or 0),
                )

            conflicting_active_ids = tuple(
                session.scalars(
                    select(Payment.id)
                    .where(
                        Payment.invoice_id == invoice.id,
                        Payment.id != payment.id,
                        Payment.status.in_(_ACTIVE_INVOICE_PAYMENT_STATUSES),
                    )
                    .order_by(Payment.created_at.asc(), Payment.id.asc())
                ).all()
            )

            cross_ids: tuple[uuid.UUID, ...] | None = None
            cross_start: datetime | None = None
            cross_end: datetime | None = None
            if (
                active_config is not None
                and active_config.cross_invoice_duplicate_check_enabled is True
                and active_config.duplicate_heuristic_window_seconds is not None
            ):
                cross_start = resolved_eval_at - timedelta(
                    seconds=active_config.duplicate_heuristic_window_seconds
                )
                cross_end = resolved_eval_at
                cross_ids = tuple(
                    session.scalars(
                        select(Payment.id)
                        .where(
                            Payment.id != payment.id,
                            Payment.invoice_id != invoice.id,
                            Payment.beneficiary_id == payment.beneficiary_id,
                            Payment.amount_minor == payment.amount_minor,
                            Payment.currency == payment.currency,
                            Payment.status.in_(
                                _QUALIFYING_VELOCITY_AND_CROSS_INVOICE_STATUSES
                            ),
                            Payment.created_at >= cross_start,
                            Payment.created_at <= cross_end,
                        )
                        .order_by(Payment.created_at.asc(), Payment.id.asc())
                    ).all()
                )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

        request_obj = _build_gateway_request_safely(
            request_id=resolved_request_id,
            action_id=resolved_action_id,
            payment=payment,
            evaluated_at=resolved_eval_at,
        )
        account_ctx = _build_account_context_safely(
            account=account,
            active_reserved_minor=active_reserved_minor,
        )
        beneficiary_ctx = _build_beneficiary_context_safely(beneficiary=beneficiary)
        invoice_ctx = _build_invoice_context_safely(invoice=invoice)
        reservation_ctx = _build_reservation_context_safely(
            active_reserved_minor=active_reserved_minor,
            existing_reservation=existing_reservation,
        )
        payment_lifecycle_ctx = _build_payment_lifecycle_context_safely(payment=payment)
        acct_auth_ctx = _build_account_authorization_context_safely(principal=principal)
        duplicate_ctx = _build_duplicate_context_safely(
            invoice_id=invoice.id,
            conflicting_active_ids=conflicting_active_ids,
            cross_ids=cross_ids,
            cross_start=cross_start,
            cross_end=cross_end,
        )

        security_ctx: SecurityContext | None
        try:
            security_ctx = SecurityContext(
                evaluated_at=resolved_eval_at,
                principal=principal,
                account_authorization=acct_auth_ctx,
                account=account_ctx,
                beneficiary=beneficiary_ctx,
                payment_lifecycle=payment_lifecycle_ctx,
                reservation=reservation_ctx,
                spend_usage=spend_usage_ctx,
                correlation_id=correlation_id,
            )
        except (ValidationError, ValueError):
            logger.warning(
                "SecurityContext assembly failed validation; failing closed.",
                extra={"payment_id": str(payment.id)},
            )
            security_ctx = None

        policy_ctx: PolicyEvaluationContext | None
        try:
            policy_ctx = PolicyEvaluationContext(
                evaluated_at=resolved_eval_at,
                account=account_ctx,
                beneficiary=beneficiary_ctx,
                invoice=invoice_ctx,
                spend_usage=spend_usage_ctx,
                velocity=velocity_ctx,
                duplicate=duplicate_ctx,
            )
        except (ValidationError, ValueError):
            logger.warning(
                "PolicyEvaluationContext assembly failed validation; failing closed.",
                extra={"payment_id": str(payment.id)},
            )
            policy_ctx = None

        return GatewayEvaluationInputs(
            request=request_obj,
            security_context=security_ctx,
            policy_context=policy_ctx,
            policy_config=gateway_policy_config,
            evaluated_at=resolved_eval_at,
        )


def _build_gateway_request_safely(
    *,
    request_id: uuid.UUID,
    action_id: uuid.UUID,
    payment: Payment,
    evaluated_at: datetime,
) -> GatewayRequest | None:
    try:
        action = ProposedFinancialAction(
            action_id=action_id,
            action_type=PolicyActionType.PAYMENT_PROPOSAL,
            payment_id=payment.id,
            idempotency_key=payment.idempotency_key,
            source_account_id=payment.source_account_id,
            beneficiary_id=payment.beneficiary_id,
            invoice_id=payment.invoice_id,
            amount_minor=payment.amount_minor,
            currency=payment.currency,
            proposed_at=evaluated_at,
        )
        return GatewayRequest(
            request_id=request_id,
            idempotency_key=payment.idempotency_key,
            action=action,
        )
    except (ValidationError, ValueError):
        return None


def _build_account_authorization_context_safely(
    *,
    principal: Principal,
) -> AccountAuthorizationContext | None:
    try:
        return AccountAuthorizationContext(
            principal_id=principal.principal_id,
            principal_type=principal.principal_type,
            authorized_account_ids=principal.authorized_account_ids,
        )
    except (ValidationError, ValueError):
        return None


def _build_account_context_safely(
    *,
    account: Account,
    active_reserved_minor: int,
) -> AccountContext | None:
    try:
        return AccountContext(
            account_id=account.id,
            account_type=AccountType(account.account_type),
            status=AccountStatus(account.status),
            currency=account.currency,
            balance_minor=account.balance_minor,
            active_reserved_minor=active_reserved_minor,
        )
    except (ValidationError, ValueError):
        return None


def _build_beneficiary_context_safely(
    *,
    beneficiary: Beneficiary,
) -> BeneficiaryContext | None:
    # Intentionally omits bank_account_number and routing_code.
    try:
        return BeneficiaryContext(
            beneficiary_id=beneficiary.id,
            beneficiary_code=beneficiary.beneficiary_code,
            status=BeneficiaryStatus(beneficiary.status),
            is_allowlisted=beneficiary.is_allowlisted,
            allowlisted_at=_to_utc_datetime(beneficiary.allowlisted_at),
            currency=beneficiary.currency,
        )
    except (ValidationError, ValueError):
        return None


def _build_invoice_context_safely(*, invoice: Invoice) -> InvoiceContext | None:
    # Intentionally omits untrusted raw_source_text.
    try:
        return InvoiceContext(
            invoice_id=invoice.id,
            invoice_number=invoice.invoice_number,
            beneficiary_id=invoice.beneficiary_id,
            amount_minor=invoice.amount_minor,
            currency=invoice.currency,
            status=InvoiceStatus(invoice.status),
            issued_date=invoice.issued_date,
            due_date=invoice.due_date,
        )
    except (ValidationError, ValueError):
        return None


def _build_payment_lifecycle_context_safely(
    *,
    payment: Payment,
) -> PaymentLifecycleContext | None:
    try:
        return PaymentLifecycleContext(
            payment_id=payment.id,
            current_status=PaymentStatus(payment.status),
            idempotency_key=payment.idempotency_key,
            source_account_id=payment.source_account_id,
            beneficiary_id=payment.beneficiary_id,
            invoice_id=payment.invoice_id,
            amount_minor=payment.amount_minor,
            currency=payment.currency,
            proposed_by_type=PrincipalType(payment.proposed_by_type),
            proposed_by_id=payment.proposed_by_id,
            gateway_decision_audit_id=payment.gateway_decision_audit_id,
            approval_id=payment.approval_id,
            transaction_id=payment.transaction_id,
        )
    except (ValidationError, ValueError):
        return None


def _build_reservation_context_safely(
    *,
    active_reserved_minor: int,
    existing_reservation: PaymentReservation | None,
) -> ReservationContext | None:
    try:
        if existing_reservation is None:
            return ReservationContext(
                account_active_reserved_minor=active_reserved_minor
            )
        return ReservationContext(
            account_active_reserved_minor=active_reserved_minor,
            existing_reservation_id=existing_reservation.id,
            existing_reservation_payment_id=existing_reservation.payment_id,
            existing_reservation_source_account_id=existing_reservation.source_account_id,
            existing_reservation_amount_minor=existing_reservation.amount_minor,
            existing_reservation_currency=existing_reservation.currency,
            existing_reservation_status=PaymentReservationStatus(
                existing_reservation.status
            ),
            existing_reservation_created_at=_to_utc_datetime(
                existing_reservation.created_at
            ),
            existing_reservation_released_at=_to_utc_datetime(
                existing_reservation.released_at
            ),
        )
    except (ValidationError, ValueError):
        return None


def _build_duplicate_context_safely(
    *,
    invoice_id: uuid.UUID,
    conflicting_active_ids: tuple[uuid.UUID, ...],
    cross_ids: tuple[uuid.UUID, ...] | None,
    cross_start: datetime | None,
    cross_end: datetime | None,
) -> DuplicateContext | None:
    try:
        return DuplicateContext(
            invoice_id=invoice_id,
            conflicting_active_payment_ids=conflicting_active_ids,
            cross_invoice_match_payment_ids=cross_ids,
            cross_invoice_window_start=cross_start,
            cross_invoice_window_end=cross_end,
        )
    except (ValidationError, ValueError):
        return None
