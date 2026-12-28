"""Domain service for Stage 4C/4D human approvals and Gate A/B independent reviews.

Connects the Stage 4B approval foundation (``Approval``, ``ReviewClearance``,
``ApprovalSigner``, ``ApprovalKeyring``, and SoD validators) to transactional
Bank Service workflows using canonical PostgreSQL row-lock ordering:

    Account -> Invoice -> Beneficiary -> Payment -> PaymentReservation
    -> Approval -> ReviewClearance (ascending id) -> Audit advisory lock (last)

All actor identities come exclusively from authenticated, server-verified
``Principal`` objects. No HMAC secrets, raw signing keys, raw signatures, or
unmasked beneficiary bank coordinates are ever exposed in API responses,
exceptions, or audit events.

Scope boundary (Stage 4D):
- Gate A exception review handles ``pending_review`` payments.
- Gate B pre-execution review is mandatory for every ``approved`` payment.
- Neither Gate A nor Gate B executes payments; execution, recovery, and
  reversal belong to Stages 4E/4F.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import re
from typing import Literal
import uuid

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import (
    CANONICAL_VERSION_V1,
    DEFAULT_APPROVAL_TTL_SECONDS,
    DEFAULT_REVIEW_TTL_SECONDS,
    ApprovalKeyring,
    ApprovalSigner,
    CanonicalApprovalPayload,
    compute_beneficiary_bank_coordinates_hash,
    compute_review_expiry,
    is_expired,
    validate_approval_sod,
    validate_gate_a_review_sod,
    validate_gate_b_review_sod,
)
from app.auth import Permission, Principal, PrincipalType
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    SeparationOfDutiesError,
    ValidationDomainError,
)
from app.models import (
    Account,
    Approval,
    AuditEvent,
    Beneficiary,
    Invoice,
    Payment,
    PaymentReservation,
    ReviewClearance,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    SigningAlgorithm,
)
from app.money import Money
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.approval import (
    ApprovalRead,
    ApprovalRevokeRequest,
    ApprovalRevokeResponse,
    GateAReviewResponse,
    GateBReviewResponse,
    PaymentApprovalResponse,
    PaymentApproveRequest,
    PaymentRejectRequest,
    PaymentReviewRequest,
    ReviewClearanceRead,
    ReviewPackageAccountSummary,
    ReviewPackageBeneficiarySummary,
    ReviewPackageGatewaySummary,
    ReviewPackageInvoiceSummary,
    ReviewPackagePaymentSummary,
    ReviewPackageRead,
    ReviewPackageSodSummary,
)
from app.schemas.audit import AuditEventCreate
from app.schemas.beneficiary import mask_bank_account_number
from app.schemas.common import ActorContext
from app.services._db_utils import commit_session, flush_session, map_sqlalchemy_error
from app.services.audit_service import AuditService
from app.services.reservation_service import ReservationService

logger = logging.getLogger(__name__)

GATE_A_PROPOSAL_CANONICAL_VERSION = "finguard.gate_a_proposal.v1"
_GATEWAY_ACTOR_ID = "bank-gateway"
_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _sha256_digests_equal(left: object, right: object) -> bool:
    """Compare two lowercase SHA-256 hex digests in constant time, failing closed."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if not _LOWER_SHA256_RE.fullmatch(left) or not _LOWER_SHA256_RE.fullmatch(right):
        return False
    return hmac.compare_digest(left, right)


def _to_utc_datetime(value: datetime | None) -> datetime | None:
    """Normalize a datetime to timezone-aware UTC (handles SQLite round-trips)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _require_utc(value: datetime, *, label: str) -> datetime:
    normalized = _to_utc_datetime(value)
    if normalized is None:
        raise ValidationDomainError(f"Missing required timestamp {label}.")
    return normalized


def _normalize_correlation_id(correlation_id: str | None) -> str | None:
    if correlation_id is None:
        return None
    stripped = correlation_id.strip()
    return stripped if stripped else None


def _require_approver_permission(
    principal: object,
    *,
    required_permission: Permission,
    role_label: str,
) -> Principal:
    """Enforce server-verified human ``approver`` principal holding ``required_permission``."""
    if not isinstance(principal, Principal):
        raise AuthorizationRequiredError(
            f"Authenticated Principal is required for {role_label}."
        )
    if principal.principal_type == PrincipalType.AGENT_SERVICE:
        raise SeparationOfDutiesError(
            f"AI agent_service is forbidden from performing {role_label}.",
            rule_code="SOD_AGENT_FORBIDDEN",
        )
    if principal.principal_type != PrincipalType.APPROVER:
        raise AuthorizationRequiredError(
            f"Only an 'approver' principal is permitted for {role_label}."
        )
    if required_permission not in principal.permissions:
        raise AuthorizationRequiredError(
            f"Principal lacks required {required_permission.value!r} permission for {role_label}."
        )
    return principal


def _extract_gateway_policy_binding(gateway_audit: AuditEvent) -> tuple[str, str]:
    """Extract and validate ``(policy_config_version, policy_config_hash)`` from gateway audit."""
    details = gateway_audit.details
    if not isinstance(details, dict):
        raise ValidationDomainError(
            "Linked gateway decision audit event is missing structured details."
        )
    version = details.get("policy_config_version")
    config_hash = details.get("policy_config_hash")
    if not isinstance(version, str) or not version.strip():
        raise ValidationDomainError(
            "Linked gateway decision audit event is missing policy_config_version."
        )
    if not isinstance(config_hash, str) or not _LOWER_SHA256_RE.fullmatch(config_hash):
        raise ValidationDomainError(
            "Linked gateway decision audit event is missing valid policy_config_hash."
        )
    return version, config_hash


def _extract_str_tuple(raw: object) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(str(item) for item in raw)


def _compute_bank_coords_hash(beneficiary: Beneficiary) -> str:
    return compute_beneficiary_bank_coordinates_hash(
        bank_account_number=beneficiary.bank_account_number,
        bank_name=beneficiary.bank_name,
        currency=beneficiary.currency,  # type: ignore[arg-type]
        routing_code=beneficiary.routing_code,
    )


def compute_proposal_payload_hash(
    *,
    payment: Payment,
    invoice: Invoice,
    account: Account,
    beneficiary: Beneficiary,
    gateway_decision_audit_id: uuid.UUID,
    gateway_policy_config_version: str,
    gateway_policy_config_hash: str,
) -> str:
    """Compute canonical SHA-256 digest of a Stage 3 payment proposal (for Gate A & approval confirmation)."""
    coords_hash = _compute_bank_coords_hash(beneficiary)
    payload = {
        "amount_minor": payment.amount_minor,
        "beneficiary_bank_coordinates_hash": coords_hash,
        "beneficiary_code": beneficiary.beneficiary_code,
        "beneficiary_id": str(beneficiary.id),
        "canonical_version": GATE_A_PROPOSAL_CANONICAL_VERSION,
        "currency": payment.currency,
        "gateway_decision_audit_id": str(gateway_decision_audit_id),
        "gateway_policy_config_hash": gateway_policy_config_hash,
        "gateway_policy_config_version": gateway_policy_config_version,
        "invoice_amount_minor": invoice.amount_minor,
        "invoice_currency": invoice.currency,
        "invoice_due_date": invoice.due_date.isoformat(),
        "invoice_id": str(invoice.id),
        "invoice_number": invoice.invoice_number,
        "payment_id": str(payment.id),
        "payment_idempotency_key": payment.idempotency_key,
        "payment_reference": payment.payment_reference,
        "proposed_by_id": payment.proposed_by_id,
        "proposed_by_type": payment.proposed_by_type,
        "purpose": payment.purpose,
        "source_account_id": str(account.id),
        "source_account_number": account.account_number,
    }
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _build_canonical_approval_payload(
    *,
    approval_id: uuid.UUID,
    payment: Payment,
    invoice: Invoice,
    account: Account,
    beneficiary: Beneficiary,
    gateway_decision_audit_id: uuid.UUID,
    gateway_policy_config_version: str,
    gateway_policy_config_hash: str,
    approver_type: str,
    approver_id: str,
    issued_at: datetime,
    expires_at: datetime,
) -> CanonicalApprovalPayload:
    """Reconstruct exact ADR 0010 ``finguard.approval.v1`` canonical payload from live DB rows."""
    coords_hash = _compute_bank_coords_hash(beneficiary)
    return CanonicalApprovalPayload(
        canonical_version=CANONICAL_VERSION_V1,
        approval_id=approval_id,
        payment_id=payment.id,
        payment_reference=payment.payment_reference,
        payment_idempotency_key=payment.idempotency_key,
        invoice_id=invoice.id,
        invoice_number=invoice.invoice_number,
        invoice_amount_minor=invoice.amount_minor,
        invoice_currency=invoice.currency,  # type: ignore[arg-type]
        invoice_due_date=invoice.due_date,
        source_account_id=account.id,
        source_account_number=account.account_number,
        beneficiary_id=beneficiary.id,
        beneficiary_code=beneficiary.beneficiary_code,
        beneficiary_bank_coordinates_hash=coords_hash,
        amount_minor=payment.amount_minor,
        currency=payment.currency,  # type: ignore[arg-type]
        purpose=payment.purpose,
        proposed_by_type=payment.proposed_by_type,
        proposed_by_id=payment.proposed_by_id,
        gateway_decision_audit_id=gateway_decision_audit_id,
        gateway_policy_config_version=gateway_policy_config_version,
        gateway_policy_config_hash=gateway_policy_config_hash,
        approver_type=approver_type,  # type: ignore[arg-type]
        approver_id=approver_id,
        issued_at=_require_utc(issued_at, label="issued_at"),
        expires_at=_require_utc(expires_at, label="expires_at"),
    )


def _record_separate_audit_event(
    session: Session,
    event_in: AuditEventCreate,
) -> None:
    """Persist an immutable audit event in a clean separate transaction on denial/failure."""
    if session.in_transaction():
        session.rollback()
    bind = session.get_bind()
    if bind is None:
        logger.warning(
            "Unable to persist security audit event: database bind unavailable.",
            extra={"event_type": event_in.event_type},
        )
        return
    audit_factory = sessionmaker(bind=bind, autoflush=False, expire_on_commit=False)
    try:
        with audit_factory() as audit_session:
            AuditService.record_event(audit_session, event_in)
    except Exception:
        logger.warning(
            "Failed to persist security audit event.",
            extra={"event_type": event_in.event_type},
        )


def _to_approval_read(
    approval: Approval,
    *,
    evaluated_at: datetime,
    verification_status: Literal[
        "valid",
        "invalid",
        "expired",
        "key_unavailable",
        "not_active",
    ] = "not_active",
) -> ApprovalRead:
    issued_utc = _require_utc(approval.issued_at, label="issued_at")
    expires_utc = _require_utc(approval.expires_at, label="expires_at")
    updated_utc = _require_utc(approval.updated_at, label="updated_at")
    expired_flag = approval.status == ApprovalStatus.EXPIRED.value or (
        approval.status == ApprovalStatus.ACTIVE.value
        and is_expired(expires_at=expires_utc, evaluated_at=evaluated_at)
    )
    return ApprovalRead(
        id=approval.id,
        payment_id=approval.payment_id,
        gateway_decision_audit_id=approval.gateway_decision_audit_id,
        canonical_version=approval.canonical_version,
        payload_hash=approval.payload_hash,
        signing_algorithm=approval.signing_algorithm,
        key_id=approval.key_id,
        approver_type=approval.approver_type,
        approver_id=approval.approver_id,
        status=ApprovalStatus(approval.status),
        issued_at=issued_utc,
        expires_at=expires_utc,
        consumed_at=_to_utc_datetime(approval.consumed_at),
        revoked_at=_to_utc_datetime(approval.revoked_at),
        revocation_reason=approval.revocation_reason,
        audit_event_id=approval.audit_event_id,
        updated_at=updated_utc,
        is_expired=expired_flag,
        signature_verification_status=verification_status,
    )


def _to_review_clearance_read(
    review: ReviewClearance,
    *,
    evaluated_at: datetime,
) -> ReviewClearanceRead:
    reviewed_utc = _require_utc(review.reviewed_at, label="reviewed_at")
    expires_utc = _require_utc(review.expires_at, label="expires_at")
    updated_utc = _require_utc(review.updated_at, label="updated_at")
    expired_flag = review.status == ReviewClearanceStatus.EXPIRED.value or (
        review.status == ReviewClearanceStatus.CLEARED.value
        and is_expired(expires_at=expires_utc, evaluated_at=evaluated_at)
    )
    return ReviewClearanceRead(
        id=review.id,
        payment_id=review.payment_id,
        review_phase=ReviewPhase(review.review_phase),
        approval_id=review.approval_id,
        gateway_decision_audit_id=review.gateway_decision_audit_id,
        bound_payload_hash=review.bound_payload_hash,
        reviewer_type=review.reviewer_type,
        reviewer_id=review.reviewer_id,
        status=ReviewClearanceStatus(review.status),
        decision_reason=review.decision_reason,
        reviewed_at=reviewed_utc,
        expires_at=expires_utc,
        invalidated_at=_to_utc_datetime(review.invalidated_at),
        invalidation_reason=review.invalidation_reason,
        consumed_at=_to_utc_datetime(review.consumed_at),
        audit_event_id=review.audit_event_id,
        updated_at=updated_utc,
        is_expired=expired_flag,
    )


@dataclass(frozen=True, slots=True)
class _LockedPaymentGraph:
    account: Account
    invoice: Invoice
    beneficiary: Beneficiary
    payment: Payment
    reservation: PaymentReservation | None


@dataclass(frozen=True, slots=True)
class VerifiedApprovalResult:
    """Result returned by ``ApprovalService.load_and_verify_approval``."""

    approval: Approval
    payment: Payment
    canonical_payload: CanonicalApprovalPayload
    evaluated_at: datetime


class ApprovalService:
    """Transactional workflows for signed approvals, Gate A reviews, and revocations."""

    @staticmethod
    def _lock_payment_graph(
        session: Session,
        payment_id: uuid.UUID,
    ) -> _LockedPaymentGraph:
        """Lock Account -> Invoice -> Beneficiary -> Payment -> PaymentReservation."""
        row = session.execute(
            select(
                Payment.source_account_id,
                Payment.invoice_id,
                Payment.beneficiary_id,
            ).where(Payment.id == payment_id)
        ).first()
        if row is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")

        source_account_id, invoice_id, beneficiary_id = row
        try:
            account = session.scalar(
                select(Account)
                .where(Account.id == source_account_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if account is None:
                raise NotFoundError(f"Source account {source_account_id} was not found.")

            invoice = session.scalar(
                select(Invoice)
                .where(Invoice.id == invoice_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if invoice is None:
                raise NotFoundError(f"Invoice {invoice_id} was not found.")

            beneficiary = session.scalar(
                select(Beneficiary)
                .where(Beneficiary.id == beneficiary_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if beneficiary is None:
                raise NotFoundError(f"Beneficiary {beneficiary_id} was not found.")

            payment = session.scalar(
                select(Payment)
                .where(Payment.id == payment_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if payment is None:
                raise NotFoundError(f"Payment {payment_id} was not found.")

            reservation = session.scalar(
                select(PaymentReservation)
                .where(PaymentReservation.payment_id == payment_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

        if (
            payment.source_account_id != account.id
            or payment.invoice_id != invoice.id
            or payment.beneficiary_id != beneficiary.id
        ):
            raise ConflictError("Payment entity references changed unexpectedly.")

        return _LockedPaymentGraph(
            account=account,
            invoice=invoice,
            beneficiary=beneficiary,
            payment=payment,
            reservation=reservation,
        )

    @staticmethod
    def _get_cleared_gate_a_review(
        session: Session,
        payment_id: uuid.UUID,
    ) -> ReviewClearance | None:
        return session.scalar(
            select(ReviewClearance).where(
                ReviewClearance.payment_id == payment_id,
                ReviewClearance.review_phase
                == ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
                ReviewClearance.status == ReviewClearanceStatus.CLEARED.value,
            )
        )

    @staticmethod
    def _lock_review_clearances_ordered(
        session: Session,
        payment_id: uuid.UUID,
    ) -> list[ReviewClearance]:
        """Lock all ReviewClearance rows for ``payment_id`` in ascending UUID order."""
        try:
            return list(
                session.scalars(
                    select(ReviewClearance)
                    .where(ReviewClearance.payment_id == payment_id)
                    .order_by(ReviewClearance.id.asc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).all()
            )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

    @staticmethod
    def _lock_approval_row(
        session: Session,
        approval_id: uuid.UUID,
    ) -> Approval | None:
        """Lock a single Approval row with ``populate_existing=True``."""
        try:
            return session.scalar(
                select(Approval)
                .where(Approval.id == approval_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

    @staticmethod
    def _find_cleared_gate_a_from_rows(
        review_rows: list[ReviewClearance],
    ) -> ReviewClearance | None:
        for rc in review_rows:
            if (
                rc.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value
                and rc.status == ReviewClearanceStatus.CLEARED.value
            ):
                return rc
        return None

    @staticmethod
    def _verify_stage3_invariants_for_approval(
        *,
        graph: _LockedPaymentGraph,
        gateway_audit: AuditEvent,
        gate_a_review: ReviewClearance | None,
        policy_config: PolicyConfiguration | None,
        evaluated_at: datetime,
    ) -> tuple[str, str]:
        """Re-verify live banking invariants and Gateway audit binding before signing."""
        payment = graph.payment
        account = graph.account
        invoice = graph.invoice
        beneficiary = graph.beneficiary
        reservation = graph.reservation

        if gateway_audit.payment_id != payment.id:
            raise ConflictError(
                "Gateway decision audit event does not belong to this payment."
            )

        if gateway_audit.event_type == "gateway.payment.allowed":
            if gateway_audit.outcome != AuditOutcome.ALLOWED.value:
                raise ConflictError(
                    "Linked gateway.payment.allowed audit event has invalid outcome."
                )
        elif gateway_audit.event_type == "gateway.payment.review_required":
            if gateway_audit.outcome != AuditOutcome.INFO.value:
                raise ConflictError(
                    "Linked gateway.payment.review_required audit event has invalid outcome."
                )
            if (
                gate_a_review is None
                or gate_a_review.payment_id != payment.id
                or gate_a_review.review_phase
                != ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value
                or gate_a_review.status != ReviewClearanceStatus.CLEARED.value
                or gate_a_review.approval_id is not None
                or gate_a_review.gateway_decision_audit_id != gateway_audit.id
            ):
                raise ConflictError(
                    "Payment requires a cleared Gate A review bound to the gateway decision."
                )
            if is_expired(
                expires_at=_require_utc(gate_a_review.expires_at, label="expires_at"),
                evaluated_at=evaluated_at,
            ):
                raise ApprovalExpiredError(
                    "Gate A review clearance has expired; approval cannot proceed."
                )
        else:
            raise ConflictError(
                "Payment gateway decision audit event does not authorize approval."
            )

        policy_version, policy_hash = _extract_gateway_policy_binding(gateway_audit)

        if gateway_audit.event_type == "gateway.payment.review_required":
            assert gate_a_review is not None
            live_proposal_hash = compute_proposal_payload_hash(
                payment=payment,
                invoice=invoice,
                account=account,
                beneficiary=beneficiary,
                gateway_decision_audit_id=gateway_audit.id,
                gateway_policy_config_version=policy_version,
                gateway_policy_config_hash=policy_hash,
            )
            if not _sha256_digests_equal(
                gate_a_review.bound_payload_hash, live_proposal_hash
            ):
                raise ConflictError(
                    "Gate A review bound payload hash does not match live payment proposal state."
                )

        if reservation is None or reservation.status != PaymentReservationStatus.ACTIVE.value:
            raise ConflictError(
                "Payment requires an active reservation before approval."
            )
        if (
            reservation.source_account_id != payment.source_account_id
            or reservation.amount_minor != payment.amount_minor
            or reservation.currency != payment.currency
        ):
            raise ConflictError(
                "Active payment reservation does not match payment terms."
            )

        if account.account_type != AccountType.OPERATING.value:
            raise ConflictError("Source account must be an operating account.")
        if account.status != AccountStatus.ACTIVE.value:
            raise ConflictError("Source account is not active.")
        if account.currency != payment.currency:
            raise ConflictError("Source account currency does not match payment currency.")
        if account.balance_minor < payment.amount_minor:
            raise ConflictError("Source account balance is insufficient for approval.")

        if invoice.status != InvoiceStatus.OPEN.value:
            raise ConflictError(
                f"Invoice must be 'open' for approval (current status: {invoice.status!r})."
            )
        if (
            invoice.beneficiary_id != payment.beneficiary_id
            or invoice.amount_minor != payment.amount_minor
            or invoice.currency != payment.currency
        ):
            raise ConflictError("Payment terms no longer match the authoritative invoice.")

        if beneficiary.status != BeneficiaryStatus.ACTIVE.value:
            raise ConflictError("Beneficiary is not active.")
        if beneficiary.is_allowlisted is not True:
            raise ConflictError("Beneficiary is no longer allowlisted.")
        if beneficiary.currency != payment.currency:
            raise ConflictError("Beneficiary currency does not match payment currency.")
        allowlisted_at = _to_utc_datetime(beneficiary.allowlisted_at)
        if allowlisted_at is None or allowlisted_at > evaluated_at:
            raise ConflictError("Beneficiary allowlisted_at timestamp is missing or invalid.")

        if (
            isinstance(policy_config, PolicyConfiguration)
            and policy_config.beneficiary_cooling_off_seconds is not None
            and policy_config.cooling_off_violation_verdict == PolicyVerdict.DENY
        ):
            if (evaluated_at - allowlisted_at) < timedelta(
                seconds=policy_config.beneficiary_cooling_off_seconds
            ):
                raise ConflictError(
                    "Beneficiary has not satisfied the mandatory cooling-off period."
                )

        return policy_version, policy_hash

    @classmethod
    def approve_payment(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentApproveRequest,
        principal: Principal,
        *,
        approval_keyring: ApprovalKeyring | None,
        approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        policy_config: PolicyConfiguration | None = None,
        correlation_id: str | None = None,
    ) -> PaymentApprovalResponse:
        """Issue a signed ``finguard.approval.v1`` approval (``gateway_approved -> approved``)."""
        approver = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_APPROVE,
            role_label="payment approval",
        )
        resolved_corr = _normalize_correlation_id(correlation_id)

        if approval_keyring is None or not isinstance(approval_keyring, ApprovalKeyring):
            raise ApprovalKeyUnavailableError(
                "Approval signing keyring is not configured or unavailable."
            )

        graph = cls._lock_payment_graph(session, payment_id)
        payment = graph.payment

        if payment.status != PaymentStatus.GATEWAY_APPROVED.value:
            raise InvalidStateTransitionError(
                f"Cannot approve payment in status {payment.status!r}; "
                "only 'gateway_approved' payments can be approved."
            )
        if payment.approval_id is not None:
            raise ConflictError("Payment already has a linked approval record.")
        if payment.gateway_decision_audit_id is None:
            raise ConflictError("Payment lacks required gateway_decision_audit_id.")

        gate_a_review = cls._get_cleared_gate_a_review(session, payment.id)
        ga_reviewer_id = gate_a_review.reviewer_id if gate_a_review is not None else None

        try:
            validate_approval_sod(
                proposer_id=payment.proposed_by_id,
                approver_principal=approver,
                gate_a_reviewer_id=ga_reviewer_id,
            )
        except SeparationOfDutiesError as exc:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.sod.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=approver.principal_type.value,
                    actor_id=approver.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "operation": "approve_payment",
                        "rule_code": exc.rule_code,
                        "payment_reference": payment.payment_reference,
                    },
                ),
            )
            raise

        gateway_audit = session.get(AuditEvent, payment.gateway_decision_audit_id)
        if gateway_audit is None:
            raise ConflictError("Linked gateway decision audit event was not found.")

        issued_at = clock.utc_now()
        policy_version, policy_hash = cls._verify_stage3_invariants_for_approval(
            graph=graph,
            gateway_audit=gateway_audit,
            gate_a_review=gate_a_review,
            policy_config=policy_config,
            evaluated_at=issued_at,
        )

        if data.expected_proposal_hash is not None:
            live_proposal_hash = compute_proposal_payload_hash(
                payment=payment,
                invoice=graph.invoice,
                account=graph.account,
                beneficiary=graph.beneficiary,
                gateway_decision_audit_id=gateway_audit.id,
                gateway_policy_config_version=policy_version,
                gateway_policy_config_hash=policy_hash,
            )
            if not _sha256_digests_equal(
                live_proposal_hash, data.expected_proposal_hash
            ):
                raise ConflictError(
                    "Confirmation proposal hash does not match live payment state."
                )

        approval_id = uuid.uuid4()
        coords_hash = _compute_bank_coords_hash(graph.beneficiary)
        signer = ApprovalSigner(approval_keyring)
        bundle = signer.sign_approval(
            approver_principal=approver,
            approval_id=approval_id,
            payment_id=payment.id,
            payment_reference=payment.payment_reference,
            payment_idempotency_key=payment.idempotency_key,
            invoice_id=graph.invoice.id,
            invoice_number=graph.invoice.invoice_number,
            invoice_amount_minor=graph.invoice.amount_minor,
            invoice_currency=graph.invoice.currency,
            invoice_due_date=graph.invoice.due_date,
            source_account_id=graph.account.id,
            source_account_number=graph.account.account_number,
            beneficiary_id=graph.beneficiary.id,
            beneficiary_code=graph.beneficiary.beneficiary_code,
            beneficiary_bank_coordinates_hash=coords_hash,
            amount_minor=payment.amount_minor,
            currency=payment.currency,
            purpose=payment.purpose,
            proposed_by_type=payment.proposed_by_type,
            proposed_by_id=payment.proposed_by_id,
            gateway_decision_audit_id=gateway_audit.id,
            gateway_policy_config_version=policy_version,
            gateway_policy_config_hash=policy_hash,
            approval_ttl_seconds=approval_ttl_seconds,
            issued_at=issued_at,
        )

        try:
            approval_audit = AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.approved",
                    outcome=AuditOutcome.ALLOWED,
                    actor_type=approver.principal_type.value,
                    actor_id=approver.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "payment_reference": payment.payment_reference,
                        "approval_id": approval_id,
                        "canonical_version": bundle.canonical_version,
                        "payload_hash": bundle.payload_hash,
                        "signing_algorithm": bundle.signing_algorithm,
                        "key_id": bundle.key_id,
                        "gateway_decision_audit_id": gateway_audit.id,
                        "gate_a_review_id": (
                            gate_a_review.id if gate_a_review is not None else None
                        ),
                        "issued_at": bundle.issued_at,
                        "expires_at": bundle.expires_at,
                        "from_status": PaymentStatus.GATEWAY_APPROVED.value,
                        "to_status": PaymentStatus.APPROVED.value,
                    },
                ),
            )

            approval = Approval(
                id=approval_id,
                payment_id=payment.id,
                gateway_decision_audit_id=gateway_audit.id,
                canonical_version=bundle.canonical_version,
                canonical_payload_json=bundle.canonical_payload_json,
                payload_hash=bundle.payload_hash,
                signing_algorithm=bundle.signing_algorithm,
                key_id=bundle.key_id,
                signature=bundle.signature,
                approver_type=bundle.approver_type,
                approver_id=bundle.approver_id,
                status=ApprovalStatus.ACTIVE.value,
                issued_at=bundle.issued_at,
                expires_at=bundle.expires_at,
                consumed_at=None,
                revoked_at=None,
                revocation_reason=None,
                audit_event_id=approval_audit.id,
                updated_at=bundle.issued_at,
            )
            session.add(approval)
            flush_session(
                session,
                conflict_message="Payment already has an active or consumed approval.",
                validation_message="Approval record violates domain constraints.",
            )

            payment.status = PaymentStatus.APPROVED.value
            payment.approval_id = approval.id
            payment.updated_at = bundle.issued_at
            flush_session(
                session,
                conflict_message="Payment approval linkage conflicts with an existing record.",
                validation_message="Payment approval transition violates domain constraints.",
            )

            commit_session(
                session,
                conflict_message="Payment already has an active or consumed approval.",
                validation_message="Payment approval violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        return PaymentApprovalResponse(
            payment_id=payment.id,
            payment_reference=payment.payment_reference,
            payment_status=PaymentStatus(payment.status),
            approval=_to_approval_read(
                approval,
                evaluated_at=issued_at,
                verification_status="valid",
            ),
        )

    @classmethod
    def reject_payment(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentRejectRequest,
        principal: Principal,
        *,
        correlation_id: str | None = None,
    ) -> Payment:
        """Reject a ``gateway_approved`` payment and release its active reservation."""
        approver = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_APPROVE,
            role_label="payment rejection",
        )
        resolved_corr = _normalize_correlation_id(correlation_id)

        graph = cls._lock_payment_graph(session, payment_id)
        payment = graph.payment

        if payment.status != PaymentStatus.GATEWAY_APPROVED.value:
            raise InvalidStateTransitionError(
                f"Cannot reject payment in status {payment.status!r}; "
                "only 'gateway_approved' payments can be rejected via this endpoint."
            )

        gate_a_review = cls._get_cleared_gate_a_review(session, payment.id)
        ga_reviewer_id = gate_a_review.reviewer_id if gate_a_review is not None else None

        try:
            validate_approval_sod(
                proposer_id=payment.proposed_by_id,
                approver_principal=approver,
                gate_a_reviewer_id=ga_reviewer_id,
            )
        except SeparationOfDutiesError as exc:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.sod.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=approver.principal_type.value,
                    actor_id=approver.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "operation": "reject_payment",
                        "rule_code": exc.rule_code,
                        "payment_reference": payment.payment_reference,
                    },
                ),
            )
            raise

        now = clock.utc_now()
        try:
            payment.status = PaymentStatus.REJECTED.value
            payment.rejection_reason = data.rejection_reason
            payment.updated_at = now
            flush_session(
                session,
                validation_message="Payment rejection violates domain constraints.",
            )

            reservation_released = False
            released_reservation_id: uuid.UUID | None = None
            if graph.reservation is not None:
                if graph.reservation.status != PaymentReservationStatus.ACTIVE.value:
                    raise InvalidStateTransitionError(
                        f"Cannot reject payment with reservation in status {graph.reservation.status!r}."
                    )
                gateway_actor = ActorContext.system(
                    actor_id=_GATEWAY_ACTOR_ID,
                    correlation_id=resolved_corr,
                )
                released = ReservationService.release_reservation(
                    session,
                    payment_id=payment.id,
                    actor=gateway_actor,
                )
                reservation_released = True
                released_reservation_id = released.id

            AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.rejected",
                    outcome=AuditOutcome.DENIED,
                    actor_type=approver.principal_type.value,
                    actor_id=approver.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "payment_reference": payment.payment_reference,
                        "from_status": PaymentStatus.GATEWAY_APPROVED.value,
                        "to_status": PaymentStatus.REJECTED.value,
                        "rejection_reason": data.rejection_reason,
                        "reservation_released": reservation_released,
                        "reservation_id": released_reservation_id,
                    },
                ),
            )
            commit_session(
                session,
                validation_message="Payment rejection violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        return payment

    @classmethod
    def _verify_approval_internal(
        cls,
        *,
        session: Session,
        approval: Approval,
        payment: Payment,
        account: Account,
        invoice: Invoice,
        beneficiary: Beneficiary,
        approval_keyring: ApprovalKeyring | None,
        evaluated_at: datetime,
        gate_a_review_override: ReviewClearance | None = None,
        use_gate_a_review_override: bool = False,
    ) -> CanonicalApprovalPayload:
        """Validate binding, lifecycle state, expiry, canonical payload, HMAC signature, and SoD."""
        if approval.payment_id != payment.id or payment.approval_id != approval.id:
            raise ApprovalSignatureError(
                "Approval is not bound to the specified payment record."
            )

        if approval.status == ApprovalStatus.CONSUMED.value:
            raise ConflictError("Approval has already been consumed.")
        if approval.status == ApprovalStatus.REVOKED.value:
            raise ConflictError("Approval has been revoked and cannot be used.")
        if approval.status == ApprovalStatus.EXPIRED.value:
            raise ApprovalExpiredError("Approval has expired and cannot be used.")
        if approval.status != ApprovalStatus.ACTIVE.value:
            raise ApprovalSignatureError(
                f"Approval is in invalid status {approval.status!r}."
            )
        if approval.consumed_at is not None or approval.revoked_at is not None:
            raise ConflictError("Approval lifecycle timestamps indicate prior consumption or revocation.")

        issued_utc = _require_utc(approval.issued_at, label="issued_at")
        expires_utc = _require_utc(approval.expires_at, label="expires_at")
        if is_expired(expires_at=expires_utc, evaluated_at=evaluated_at):
            raise ApprovalExpiredError("Approval has expired and cannot be used.")

        if approval.canonical_version != CANONICAL_VERSION_V1:
            raise ApprovalSignatureError(
                f"Unsupported approval canonical_version {approval.canonical_version!r}."
            )
        if approval.signing_algorithm != SigningAlgorithm.HMAC_SHA256.value:
            raise ApprovalSignatureError(
                f"Unsupported approval signing_algorithm {approval.signing_algorithm!r}."
            )

        if approval_keyring is None or not isinstance(approval_keyring, ApprovalKeyring):
            raise ApprovalKeyUnavailableError(
                "Approval signing keyring is not configured or unavailable."
            )

        gateway_audit = session.get(AuditEvent, approval.gateway_decision_audit_id)
        if gateway_audit is None or gateway_audit.payment_id != payment.id:
            raise ApprovalSignatureError(
                "Linked gateway decision audit event is missing or mismatched."
            )
        if gateway_audit.event_type == "gateway.payment.allowed":
            if gateway_audit.outcome != AuditOutcome.ALLOWED.value:
                raise ApprovalSignatureError(
                    "Linked gateway.payment.allowed audit event has invalid outcome."
                )
        elif gateway_audit.event_type == "gateway.payment.review_required":
            if gateway_audit.outcome != AuditOutcome.INFO.value:
                raise ApprovalSignatureError(
                    "Linked gateway.payment.review_required audit event has invalid outcome."
                )
        else:
            raise ApprovalSignatureError(
                "Linked gateway decision audit event does not authorize approval."
            )
        policy_version, policy_hash = _extract_gateway_policy_binding(gateway_audit)

        expected_payload = _build_canonical_approval_payload(
            approval_id=approval.id,
            payment=payment,
            invoice=invoice,
            account=account,
            beneficiary=beneficiary,
            gateway_decision_audit_id=gateway_audit.id,
            gateway_policy_config_version=policy_version,
            gateway_policy_config_hash=policy_hash,
            approver_type=approval.approver_type,
            approver_id=approval.approver_id,
            issued_at=issued_utc,
            expires_at=expires_utc,
        )

        if approval.canonical_payload_json != expected_payload.to_canonical_dict():
            raise ApprovalSignatureError(
                "Stored approval canonical payload does not match live payment records."
            )

        signer = ApprovalSigner(approval_keyring)
        signer.verify_approval(
            expected_payload=expected_payload,
            stored_canonical_version=approval.canonical_version,
            stored_payload_hash=approval.payload_hash,
            stored_signing_algorithm=approval.signing_algorithm,
            stored_key_id=approval.key_id,
            stored_signature=approval.signature,
            stored_approver_type=approval.approver_type,
            stored_approver_id=approval.approver_id,
            stored_issued_at=issued_utc,
            stored_expires_at=expires_utc,
            evaluated_at=evaluated_at,
        )

        # Verify persisted SoD invariants (P != A and GA != A if Gate A ran).
        if approval.approver_type != PrincipalType.APPROVER.value:
            raise SeparationOfDutiesError(
                "Approval approver_type must be 'approver'.",
                rule_code="SOD_INVALID_APPROVER_TYPE",
            )
        if approval.approver_id == payment.proposed_by_id:
            raise SeparationOfDutiesError(
                "Proposer cannot approve their own payment (P != A).",
                rule_code="SOD_PROPOSER_SELF_APPROVAL",
            )
        gate_a_review = (
            gate_a_review_override
            if use_gate_a_review_override
            else cls._get_cleared_gate_a_review(session, payment.id)
        )
        if (
            gateway_audit.event_type == "gateway.payment.review_required"
            and gate_a_review is None
        ):
            raise ApprovalSignatureError(
                "Payment gated by review_required is missing its cleared Gate A review."
            )
        if gate_a_review is not None:
            if gate_a_review.reviewer_id == approval.approver_id:
                raise SeparationOfDutiesError(
                    "Gate A reviewer cannot approve the same payment (GA != A).",
                    rule_code="SOD_GATE_A_CANNOT_APPROVE",
                )
            if (
                gate_a_review.payment_id != payment.id
                or gate_a_review.approval_id is not None
                or gate_a_review.gateway_decision_audit_id
                != approval.gateway_decision_audit_id
            ):
                raise ApprovalSignatureError(
                    "Linked Gate A review clearance binding does not match approval."
                )
            live_proposal_hash = compute_proposal_payload_hash(
                payment=payment,
                invoice=invoice,
                account=account,
                beneficiary=beneficiary,
                gateway_decision_audit_id=gateway_audit.id,
                gateway_policy_config_version=policy_version,
                gateway_policy_config_hash=policy_hash,
            )
            if not _sha256_digests_equal(
                gate_a_review.bound_payload_hash, live_proposal_hash
            ):
                raise ApprovalSignatureError(
                    "Linked Gate A review bound payload hash does not match live payment proposal state."
                )

        return expected_payload

    @classmethod
    def load_and_verify_approval(
        cls,
        session: Session,
        approval_id: uuid.UUID,
        *,
        approval_keyring: ApprovalKeyring | None,
        expected_payment_id: uuid.UUID | None = None,
        evaluated_at: datetime | None = None,
        actor: ActorContext | None = None,
        record_failure_audit: bool = False,
    ) -> VerifiedApprovalResult:
        """Load a locked approval, enforce lifecycle/expiry/single-use/SoD, and verify HMAC."""
        eval_utc = _require_utc(evaluated_at or clock.utc_now(), label="evaluated_at")

        payment_id = session.scalar(
            select(Approval.payment_id).where(Approval.id == approval_id)
        )
        if payment_id is None:
            raise NotFoundError(f"Approval {approval_id} was not found.")
        if expected_payment_id is not None and payment_id != expected_payment_id:
            raise ApprovalSignatureError(
                "Approval does not belong to the expected payment."
            )

        graph = cls._lock_payment_graph(session, payment_id)
        try:
            approval = session.scalar(
                select(Approval)
                .where(Approval.id == approval_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

        if approval is None:
            raise NotFoundError(f"Approval {approval_id} was not found.")

        try:
            canonical_payload = cls._verify_approval_internal(
                session=session,
                approval=approval,
                payment=graph.payment,
                account=graph.account,
                invoice=graph.invoice,
                beneficiary=graph.beneficiary,
                approval_keyring=approval_keyring,
                evaluated_at=eval_utc,
            )
        except (
            ApprovalExpiredError,
            ApprovalKeyUnavailableError,
            ApprovalSignatureError,
            ConflictError,
            SeparationOfDutiesError,
            ValidationDomainError,
        ) as exc:
            if record_failure_audit and actor is not None:
                event_type = (
                    "payment.approval.expired"
                    if isinstance(exc, ApprovalExpiredError)
                    else "payment.approval.verification_failed"
                )
                outcome = (
                    AuditOutcome.ERROR
                    if isinstance(exc, ApprovalKeyUnavailableError)
                    else AuditOutcome.DENIED
                )
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type=event_type,
                        outcome=outcome,
                        actor_type=actor.actor_type.value,
                        actor_id=actor.actor_id,
                        correlation_id=actor.correlation_id,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        details={
                            "approval_id": approval.id,
                            "key_id": approval.key_id,
                            "approval_status": approval.status,
                            "error_type": type(exc).__name__,
                        },
                    ),
                )
            raise

        return VerifiedApprovalResult(
            approval=approval,
            payment=graph.payment,
            canonical_payload=canonical_payload,
            evaluated_at=eval_utc,
        )

    @classmethod
    def get_approval_status(
        cls,
        session: Session,
        approval_id: uuid.UUID,
        *,
        approval_keyring: ApprovalKeyring | None = None,
    ) -> ApprovalRead:
        """Retrieve approval status and non-sensitive verification status (read-only)."""
        approval = session.get(Approval, approval_id)
        if approval is None:
            raise NotFoundError(f"Approval {approval_id} was not found.")

        eval_utc = clock.utc_now()
        verification_status: Literal[
            "valid",
            "invalid",
            "expired",
            "key_unavailable",
            "not_active",
        ] = "not_active"

        if approval.status == ApprovalStatus.ACTIVE.value:
            expires_utc = _require_utc(approval.expires_at, label="expires_at")
            if is_expired(expires_at=expires_utc, evaluated_at=eval_utc):
                verification_status = "expired"
            elif approval_keyring is None:
                verification_status = "key_unavailable"
            else:
                payment = session.get(Payment, approval.payment_id)
                account = (
                    session.get(Account, payment.source_account_id)
                    if payment is not None
                    else None
                )
                invoice = (
                    session.get(Invoice, payment.invoice_id)
                    if payment is not None
                    else None
                )
                beneficiary = (
                    session.get(Beneficiary, payment.beneficiary_id)
                    if payment is not None
                    else None
                )
                if None in (payment, account, invoice, beneficiary):
                    verification_status = "invalid"
                else:
                    try:
                        cls._verify_approval_internal(
                            session=session,
                            approval=approval,
                            payment=payment,  # type: ignore[arg-type]
                            account=account,  # type: ignore[arg-type]
                            invoice=invoice,  # type: ignore[arg-type]
                            beneficiary=beneficiary,  # type: ignore[arg-type]
                            approval_keyring=approval_keyring,
                            evaluated_at=eval_utc,
                        )
                        verification_status = "valid"
                    except ApprovalExpiredError:
                        verification_status = "expired"
                    except ApprovalKeyUnavailableError:
                        verification_status = "key_unavailable"
                    except (
                        ApprovalSignatureError,
                        ConflictError,
                        SeparationOfDutiesError,
                        ValidationDomainError,
                    ):
                        verification_status = "invalid"
        elif approval.status == ApprovalStatus.EXPIRED.value:
            verification_status = "expired"

        return _to_approval_read(
            approval,
            evaluated_at=eval_utc,
            verification_status=verification_status,
        )

    @staticmethod
    def revoke_locked_approval_and_cancel_payment(
        session: Session,
        *,
        payment: Payment,
        reservation: PaymentReservation | None,
        approval: Approval,
        reason: str,
        actor: ActorContext,
        revocation_kind: Literal[
            "issuing_approver",
            "peer_approver",
            "admin_emergency",
            "payment_cancelled",
        ],
        audit_event_type: str,
        now: datetime,
    ) -> tuple[bool, uuid.UUID | None, tuple[uuid.UUID, ...]]:
        """Atomically revoke an active approval, invalidate Gate B clearances, release hold, and cancel.

        Assumes caller already holds canonical ``FOR UPDATE`` locks on
        ``Account -> Invoice -> Beneficiary -> Payment -> PaymentReservation -> Approval``.
        """
        if approval.payment_id != payment.id or payment.approval_id != approval.id:
            raise ConflictError("Approval is not linked to the specified payment.")
        if approval.status == ApprovalStatus.CONSUMED.value:
            raise ConflictError("Consumed approvals cannot be revoked.")
        if approval.status != ApprovalStatus.ACTIVE.value:
            raise InvalidStateTransitionError(
                f"Cannot revoke approval in terminal status {approval.status!r}."
            )
        if payment.status != PaymentStatus.APPROVED.value:
            raise InvalidStateTransitionError(
                f"Cannot cancel approved payment in status {payment.status!r}."
            )

        # Canonical step 7: lock any ReviewClearance rows in ascending UUID order.
        gate_b_reviews = list(
            session.scalars(
                select(ReviewClearance)
                .where(
                    ReviewClearance.payment_id == payment.id,
                    ReviewClearance.review_phase
                    == ReviewPhase.PRE_EXECUTION_REVIEW.value,
                    ReviewClearance.status == ReviewClearanceStatus.CLEARED.value,
                )
                .order_by(ReviewClearance.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )

        approval.status = ApprovalStatus.REVOKED.value
        approval.revoked_at = now
        approval.revocation_reason = reason
        approval.updated_at = now

        invalidated_ids: list[uuid.UUID] = []
        for rc in gate_b_reviews:
            rc.status = ReviewClearanceStatus.INVALIDATED.value
            rc.invalidated_at = now
            rc.invalidation_reason = reason
            rc.updated_at = now
            invalidated_ids.append(rc.id)

        payment.status = PaymentStatus.CANCELLED.value
        payment.cancellation_reason = reason
        payment.updated_at = now

        flush_session(
            session,
            conflict_message="Approval revocation conflicts with a concurrent state change.",
            validation_message="Approval revocation violates domain constraints.",
        )

        reservation_released = False
        released_reservation_id: uuid.UUID | None = None
        if reservation is not None:
            if reservation.status != PaymentReservationStatus.ACTIVE.value:
                raise InvalidStateTransitionError(
                    f"Cannot cancel payment {payment.id} with reservation in status "
                    f"{reservation.status!r}."
                )
            gateway_actor = ActorContext.system(
                actor_id=_GATEWAY_ACTOR_ID,
                correlation_id=actor.correlation_id,
            )
            released = ReservationService.release_reservation(
                session,
                payment_id=payment.id,
                actor=gateway_actor,
            )
            reservation_released = True
            released_reservation_id = released.id

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type=audit_event_type,
                outcome=AuditOutcome.INFO,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                account_id=payment.source_account_id,
                payment_id=payment.id,
                details={
                    "payment_reference": payment.payment_reference,
                    "approval_id": approval.id,
                    "key_id": approval.key_id,
                    "payload_hash": approval.payload_hash,
                    "revocation_kind": revocation_kind,
                    "revocation_reason": reason,
                    "invalidated_review_clearance_ids": invalidated_ids,
                },
            ),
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
                    "from_status": PaymentStatus.APPROVED.value,
                    "to_status": PaymentStatus.CANCELLED.value,
                    "cancellation_reason": reason,
                    "approval_id": approval.id,
                    "revocation_kind": revocation_kind,
                    "reservation_released": reservation_released,
                    "reservation_id": released_reservation_id,
                },
            ),
        )
        return reservation_released, released_reservation_id, tuple(invalidated_ids)

    @classmethod
    def revoke_approval(
        cls,
        session: Session,
        approval_id: uuid.UUID,
        data: ApprovalRevokeRequest,
        principal: Principal,
        *,
        correlation_id: str | None = None,
    ) -> ApprovalRevokeResponse:
        """Revoke an active approval by issuing or peer ``approver`` (``payments:approve``)."""
        approver = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_APPROVE,
            role_label="approval revocation",
        )
        resolved_corr = _normalize_correlation_id(correlation_id)

        payment_id = session.scalar(
            select(Approval.payment_id).where(Approval.id == approval_id)
        )
        if payment_id is None:
            raise NotFoundError(f"Approval {approval_id} was not found.")

        graph = cls._lock_payment_graph(session, payment_id)
        try:
            approval = session.scalar(
                select(Approval)
                .where(Approval.id == approval_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

        if approval is None:
            raise NotFoundError(f"Approval {approval_id} was not found.")

        revocation_kind: Literal["issuing_approver", "peer_approver"] = (
            "issuing_approver"
            if approver.principal_id == approval.approver_id
            else "peer_approver"
        )
        actor = ActorContext.from_principal(approver, correlation_id=resolved_corr)
        now = clock.utc_now()

        try:
            reservation_released, _, invalidated_ids = (
                cls.revoke_locked_approval_and_cancel_payment(
                    session,
                    payment=graph.payment,
                    reservation=graph.reservation,
                    approval=approval,
                    reason=data.revocation_reason,
                    actor=actor,
                    revocation_kind=revocation_kind,
                    audit_event_type="payment.approval.revoked",
                    now=now,
                )
            )
            commit_session(
                session,
                conflict_message="Approval revocation conflicts with a concurrent state change.",
                validation_message="Approval revocation violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        return ApprovalRevokeResponse(
            approval=_to_approval_read(
                approval,
                evaluated_at=now,
                verification_status="not_active",
            ),
            payment_id=graph.payment.id,
            payment_status=PaymentStatus(graph.payment.status),
            revocation_kind=revocation_kind,
            reservation_released=reservation_released,
            invalidated_review_clearance_ids=invalidated_ids,
        )

    @classmethod
    def get_gate_a_review_package(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        principal: Principal,
    ) -> ReviewPackageRead:
        """Build masked Gate A exception review package for a ``pending_review`` payment."""
        reviewer = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_REVIEW,
            role_label="Gate A review package inspection",
        )

        payment = session.get(Payment, payment_id)
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")
        if payment.status == PaymentStatus.APPROVED.value:
            raise InvalidStateTransitionError(
                "Payment is in 'approved' status; use Gate B pre-execution review instead of Gate A."
            )
        if payment.status != PaymentStatus.PENDING_REVIEW.value:
            raise InvalidStateTransitionError(
                f"Payment in status {payment.status!r} is not eligible for Gate A review."
            )
        if payment.gateway_decision_audit_id is None:
            raise ConflictError("Payment lacks required gateway_decision_audit_id.")

        account = session.get(Account, payment.source_account_id)
        invoice = session.get(Invoice, payment.invoice_id)
        beneficiary = session.get(Beneficiary, payment.beneficiary_id)
        gateway_audit = session.get(AuditEvent, payment.gateway_decision_audit_id)
        if None in (account, invoice, beneficiary, gateway_audit):
            raise ConflictError("Payment review evidence records are incomplete.")
        assert account is not None
        assert invoice is not None
        assert beneficiary is not None
        assert gateway_audit is not None

        if (
            gateway_audit.payment_id != payment.id
            or gateway_audit.event_type != "gateway.payment.review_required"
        ):
            raise ConflictError(
                "Linked gateway decision audit event is not a valid review_required decision."
            )

        policy_version, policy_hash = _extract_gateway_policy_binding(gateway_audit)
        bound_payload_hash = compute_proposal_payload_hash(
            payment=payment,
            invoice=invoice,
            account=account,
            beneficiary=beneficiary,
            gateway_decision_audit_id=gateway_audit.id,
            gateway_policy_config_version=policy_version,
            gateway_policy_config_hash=policy_hash,
        )

        active_reserved_minor = ReservationService.get_active_reserved_minor(
            session, account.id
        )
        reservation = ReservationService.get_by_payment_id(session, payment.id)

        sod_eligible = True
        violated_rule_code: str | None = None
        sod_reason: str | None = None
        try:
            validate_gate_a_review_sod(
                proposer_id=payment.proposed_by_id,
                reviewer_principal=reviewer,
            )
        except SeparationOfDutiesError as exc:
            sod_eligible = False
            violated_rule_code = exc.rule_code
            sod_reason = str(exc)

        details = gateway_audit.details if isinstance(gateway_audit.details, dict) else {}
        now = clock.utc_now()
        is_overdue = (
            invoice.status == InvoiceStatus.OPEN.value
            and now.date() > invoice.due_date
        )

        return ReviewPackageRead(
            review_phase=ReviewPhase.GATEWAY_EXCEPTION_REVIEW,
            bound_payload_hash=bound_payload_hash,
            payment=ReviewPackagePaymentSummary(
                id=payment.id,
                payment_reference=payment.payment_reference,
                status=PaymentStatus(payment.status),
                amount_minor=payment.amount_minor,
                amount_formatted=Money(payment.amount_minor, payment.currency).format(),
                currency=payment.currency,
                purpose=payment.purpose,
                proposed_by_type=payment.proposed_by_type,
                proposed_by_id=payment.proposed_by_id,
                created_at=_require_utc(payment.created_at, label="created_at"),
            ),
            invoice=ReviewPackageInvoiceSummary(
                id=invoice.id,
                invoice_number=invoice.invoice_number,
                status=InvoiceStatus(invoice.status),
                amount_minor=invoice.amount_minor,
                currency=invoice.currency,
                issued_date=invoice.issued_date,
                due_date=invoice.due_date,
                is_overdue=is_overdue,
            ),
            beneficiary=ReviewPackageBeneficiarySummary(
                id=beneficiary.id,
                beneficiary_code=beneficiary.beneficiary_code,
                display_name=beneficiary.display_name,
                bank_name=beneficiary.bank_name,
                masked_bank_account_number=mask_bank_account_number(
                    beneficiary.bank_account_number
                ),
                status=BeneficiaryStatus(beneficiary.status),
                is_allowlisted=beneficiary.is_allowlisted,
                allowlisted_at=_to_utc_datetime(beneficiary.allowlisted_at),
                currency=beneficiary.currency,
                bank_coordinates_hash=_compute_bank_coords_hash(beneficiary),
            ),
            source_account=ReviewPackageAccountSummary(
                id=account.id,
                account_number=account.account_number,
                account_type=AccountType(account.account_type),
                status=AccountStatus(account.status),
                currency=account.currency,
                balance_minor=account.balance_minor,
                active_reserved_minor=active_reserved_minor,
                available_balance_minor=account.balance_minor - active_reserved_minor,
            ),
            gateway_decision=ReviewPackageGatewaySummary(
                gateway_decision_audit_id=gateway_audit.id,
                event_type=gateway_audit.event_type,
                policy_config_version=policy_version,
                policy_config_hash=policy_hash,
                reason_codes=_extract_str_tuple(details.get("reason_codes")),
                policy_reason_codes=_extract_str_tuple(details.get("policy_reason_codes")),
                reservation_id=reservation.id if reservation is not None else None,
                reservation_status=(
                    PaymentReservationStatus(reservation.status)
                    if reservation is not None
                    else None
                ),
            ),
            sod_eligibility=ReviewPackageSodSummary(
                reviewer_id=reviewer.principal_id,
                is_eligible=sod_eligible,
                violated_rule_code=violated_rule_code,
                reason=sod_reason,
            ),
        )

    @classmethod
    def _submit_gate_a_review_locked(
        cls,
        session: Session,
        *,
        graph: _LockedPaymentGraph,
        data: PaymentReviewRequest,
        reviewer: Principal,
        review_ttl_seconds: int = DEFAULT_REVIEW_TTL_SECONDS,
        resolved_corr: str | None = None,
    ) -> GateAReviewResponse:
        """Persist a Gate A review decision assuming canonical locks are already held."""
        payment = graph.payment

        if payment.status == PaymentStatus.APPROVED.value:
            raise InvalidStateTransitionError(
                "Payment is in 'approved' status; use Gate B pre-execution review instead of Gate A."
            )
        if payment.status != PaymentStatus.PENDING_REVIEW.value:
            raise InvalidStateTransitionError(
                f"Cannot perform Gate A review on payment in status {payment.status!r}; "
                "only 'pending_review' payments are eligible."
            )
        if payment.gateway_decision_audit_id is None:
            raise ConflictError("Payment lacks required gateway_decision_audit_id.")

        try:
            validate_gate_a_review_sod(
                proposer_id=payment.proposed_by_id,
                reviewer_principal=reviewer,
            )
        except SeparationOfDutiesError as exc:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.sod.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "operation": "gate_a_review",
                        "review_phase": ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
                        "rule_code": exc.rule_code,
                        "payment_reference": payment.payment_reference,
                    },
                ),
            )
            raise

        gateway_audit = session.get(AuditEvent, payment.gateway_decision_audit_id)
        if (
            gateway_audit is None
            or gateway_audit.payment_id != payment.id
            or gateway_audit.event_type != "gateway.payment.review_required"
        ):
            raise ConflictError(
                "Linked gateway decision audit event is not a valid review_required decision."
            )

        policy_version, policy_hash = _extract_gateway_policy_binding(gateway_audit)
        bound_payload_hash = compute_proposal_payload_hash(
            payment=payment,
            invoice=graph.invoice,
            account=graph.account,
            beneficiary=graph.beneficiary,
            gateway_decision_audit_id=gateway_audit.id,
            gateway_policy_config_version=policy_version,
            gateway_policy_config_hash=policy_hash,
        )

        if data.expected_payload_hash is not None and not _sha256_digests_equal(
            data.expected_payload_hash, bound_payload_hash
        ):
            raise ConflictError(
                "expected_payload_hash does not match live payment proposal state."
            )

        reviewed_at = clock.utc_now()
        expires_at = compute_review_expiry(
            reviewed_at=reviewed_at,
            review_ttl_seconds=review_ttl_seconds,
        )
        review_id = uuid.uuid4()
        is_cleared = data.decision == "cleared"
        review_status = (
            ReviewClearanceStatus.CLEARED if is_cleared else ReviewClearanceStatus.REJECTED
        )
        target_payment_status = (
            PaymentStatus.GATEWAY_APPROVED if is_cleared else PaymentStatus.REJECTED
        )
        audit_event_type = (
            "gateway.payment.review_cleared"
            if is_cleared
            else "gateway.payment.review_rejected"
        )
        audit_outcome = AuditOutcome.ALLOWED if is_cleared else AuditOutcome.DENIED

        reservation_released = False
        released_reservation_id: uuid.UUID | None = None
        try:
            if not is_cleared and graph.reservation is not None:
                if graph.reservation.status != PaymentReservationStatus.ACTIVE.value:
                    raise InvalidStateTransitionError(
                        f"Cannot reject payment with reservation in status {graph.reservation.status!r}."
                    )
                gateway_actor = ActorContext.system(
                    actor_id=_GATEWAY_ACTOR_ID,
                    correlation_id=resolved_corr,
                )
                released = ReservationService.release_reservation(
                    session,
                    payment_id=payment.id,
                    actor=gateway_actor,
                )
                reservation_released = True
                released_reservation_id = released.id

            audit_details: dict[str, object] = {
                "payment_reference": payment.payment_reference,
                "review_clearance_id": review_id,
                "review_phase": ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
                "bound_payload_hash": bound_payload_hash,
                "gateway_decision_audit_id": gateway_audit.id,
                "decision": review_status.value,
                "decision_reason": data.decision_reason,
                "expires_at": expires_at,
                "from_status": PaymentStatus.PENDING_REVIEW.value,
                "to_status": target_payment_status.value,
            }
            if not is_cleared:
                audit_details["reservation_released"] = reservation_released
                audit_details["reservation_id"] = released_reservation_id

            review_audit = AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type=audit_event_type,
                    outcome=audit_outcome,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details=audit_details,
                ),
            )

            review_record = ReviewClearance(
                id=review_id,
                payment_id=payment.id,
                review_phase=ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
                approval_id=None,
                gateway_decision_audit_id=gateway_audit.id,
                bound_payload_hash=bound_payload_hash,
                reviewer_type=reviewer.principal_type.value,
                reviewer_id=reviewer.principal_id,
                status=review_status.value,
                decision_reason=data.decision_reason,
                reviewed_at=reviewed_at,
                expires_at=expires_at,
                invalidated_at=None,
                invalidation_reason=None,
                consumed_at=None,
                audit_event_id=review_audit.id,
                updated_at=reviewed_at,
            )
            session.add(review_record)
            flush_session(
                session,
                conflict_message="Payment already has an active Gate A review clearance.",
                validation_message="Gate A review record violates domain constraints.",
            )

            payment.status = target_payment_status.value
            if not is_cleared:
                payment.rejection_reason = data.decision_reason
            payment.updated_at = reviewed_at
            flush_session(
                session,
                validation_message="Gate A review payment transition violates domain constraints.",
            )

            commit_session(
                session,
                conflict_message="Payment already has an active Gate A review clearance.",
                validation_message="Gate A review violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        return GateAReviewResponse(
            payment_id=payment.id,
            payment_reference=payment.payment_reference,
            payment_status=PaymentStatus(payment.status),
            review_clearance=_to_review_clearance_read(
                review_record,
                evaluated_at=reviewed_at,
            ),
            reservation_released=reservation_released,
        )

    @classmethod
    def submit_gate_a_review(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentReviewRequest,
        principal: Principal,
        *,
        review_ttl_seconds: int = DEFAULT_REVIEW_TTL_SECONDS,
        correlation_id: str | None = None,
    ) -> GateAReviewResponse:
        """Persist a Gate A exception review decision (``pending_review -> gateway_approved | rejected``).

        Never approves or executes a payment. For Gate B pre-execution review
        (``approved`` payments), use ``submit_gate_b_review`` or ``submit_review``.
        """
        reviewer = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_REVIEW,
            role_label="Gate A exception review",
        )
        resolved_corr = _normalize_correlation_id(correlation_id)
        graph = cls._lock_payment_graph(session, payment_id)
        return cls._submit_gate_a_review_locked(
            session,
            graph=graph,
            data=data,
            reviewer=reviewer,
            review_ttl_seconds=review_ttl_seconds,
            resolved_corr=resolved_corr,
        )

    @staticmethod
    def _select_latest_gate_b_review(
        review_rows: list[ReviewClearance],
    ) -> ReviewClearance | None:
        gate_b_rows = [
            rc
            for rc in review_rows
            if rc.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value
        ]
        if not gate_b_rows:
            return None
        for status_pref in (
            ReviewClearanceStatus.CLEARED.value,
            ReviewClearanceStatus.CONSUMED.value,
            ReviewClearanceStatus.REJECTED.value,
        ):
            matching = [rc for rc in gate_b_rows if rc.status == status_pref]
            if matching:
                return max(
                    matching,
                    key=lambda rc: (
                        _require_utc(rc.reviewed_at, label="reviewed_at"),
                        str(rc.id),
                    ),
                )
        return max(
            gate_b_rows,
            key=lambda rc: (
                _require_utc(rc.reviewed_at, label="reviewed_at"),
                str(rc.id),
            ),
        )

    @classmethod
    def get_gate_b_review_status(
        cls,
        session: Session,
        payment_id: uuid.UUID,
    ) -> ReviewClearanceRead | None:
        """Return the latest Gate B review clearance status for ``payment_id`` (read-only)."""
        payment = session.get(Payment, payment_id)
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")
        rows = list(
            session.scalars(
                select(ReviewClearance).where(
                    ReviewClearance.payment_id == payment_id,
                    ReviewClearance.review_phase
                    == ReviewPhase.PRE_EXECUTION_REVIEW.value,
                )
            ).all()
        )
        selected = cls._select_latest_gate_b_review(rows)
        if selected is None:
            return None
        return _to_review_clearance_read(selected, evaluated_at=clock.utc_now())

    @classmethod
    def get_gate_b_review_package(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        principal: Principal,
        *,
        approval_keyring: ApprovalKeyring | None = None,
    ) -> ReviewPackageRead:
        """Build masked Gate B pre-execution review package for an ``approved`` payment."""
        reviewer = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_REVIEW,
            role_label="Gate B review package inspection",
        )

        payment = session.get(Payment, payment_id)
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")
        if payment.status == PaymentStatus.PENDING_REVIEW.value:
            raise InvalidStateTransitionError(
                "Payment is in 'pending_review' status; use Gate A review package instead of Gate B."
            )
        if payment.status != PaymentStatus.APPROVED.value:
            raise InvalidStateTransitionError(
                f"Payment in status {payment.status!r} is not eligible for Gate B review."
            )
        if payment.gateway_decision_audit_id is None:
            raise ConflictError("Payment lacks required gateway_decision_audit_id.")
        if payment.approval_id is None:
            raise ConflictError("Approved payment lacks required approval_id.")

        account = session.get(Account, payment.source_account_id)
        invoice = session.get(Invoice, payment.invoice_id)
        beneficiary = session.get(Beneficiary, payment.beneficiary_id)
        gateway_audit = session.get(AuditEvent, payment.gateway_decision_audit_id)
        approval = session.get(Approval, payment.approval_id)
        if None in (account, invoice, beneficiary, gateway_audit, approval):
            raise ConflictError("Payment Gate B review evidence records are incomplete.")
        assert account is not None
        assert invoice is not None
        assert beneficiary is not None
        assert gateway_audit is not None
        assert approval is not None

        if approval.payment_id != payment.id:
            raise ConflictError("Linked approval does not belong to this payment.")
        if approval.gateway_decision_audit_id != gateway_audit.id:
            raise ConflictError(
                "Linked approval gateway_decision_audit_id does not match payment."
            )
        if gateway_audit.payment_id != payment.id:
            raise ConflictError(
                "Linked gateway decision audit event does not belong to this payment."
            )

        now = clock.utc_now()
        review_rows = list(
            session.scalars(
                select(ReviewClearance)
                .where(ReviewClearance.payment_id == payment.id)
                .order_by(ReviewClearance.id.asc())
            ).all()
        )
        gate_a_review = cls._find_cleared_gate_a_from_rows(review_rows)
        latest_gate_b = cls._select_latest_gate_b_review(review_rows)

        approval_verification: Literal[
            "valid",
            "invalid",
            "expired",
            "key_unavailable",
            "not_active",
        ] = "not_active"
        if approval.status == ApprovalStatus.ACTIVE.value:
            expires_utc = _require_utc(approval.expires_at, label="expires_at")
            if is_expired(expires_at=expires_utc, evaluated_at=now):
                approval_verification = "expired"
            elif approval_keyring is None:
                approval_verification = "key_unavailable"
            else:
                try:
                    cls._verify_approval_internal(
                        session=session,
                        approval=approval,
                        payment=payment,
                        account=account,
                        invoice=invoice,
                        beneficiary=beneficiary,
                        approval_keyring=approval_keyring,
                        evaluated_at=now,
                        gate_a_review_override=gate_a_review,
                        use_gate_a_review_override=True,
                    )
                    approval_verification = "valid"
                except ApprovalExpiredError:
                    approval_verification = "expired"
                except ApprovalKeyUnavailableError:
                    approval_verification = "key_unavailable"
                except (
                    ApprovalSignatureError,
                    ConflictError,
                    SeparationOfDutiesError,
                    ValidationDomainError,
                ):
                    approval_verification = "invalid"
        elif approval.status == ApprovalStatus.EXPIRED.value:
            approval_verification = "expired"

        policy_version, policy_hash = _extract_gateway_policy_binding(gateway_audit)
        active_reserved_minor = ReservationService.get_active_reserved_minor(
            session, account.id
        )
        reservation = ReservationService.get_by_payment_id(session, payment.id)

        sod_eligible = True
        violated_rule_code: str | None = None
        sod_reason: str | None = None
        try:
            validate_gate_b_review_sod(
                proposer_id=payment.proposed_by_id,
                approver_id=approval.approver_id,
                reviewer_principal=reviewer,
                gate_a_reviewer_id=(
                    gate_a_review.reviewer_id if gate_a_review is not None else None
                ),
            )
        except SeparationOfDutiesError as exc:
            sod_eligible = False
            violated_rule_code = exc.rule_code
            sod_reason = str(exc)

        details = gateway_audit.details if isinstance(gateway_audit.details, dict) else {}
        is_overdue = (
            invoice.status == InvoiceStatus.OPEN.value
            and now.date() > invoice.due_date
        )

        return ReviewPackageRead(
            review_phase=ReviewPhase.PRE_EXECUTION_REVIEW,
            bound_payload_hash=approval.payload_hash,
            payment=ReviewPackagePaymentSummary(
                id=payment.id,
                payment_reference=payment.payment_reference,
                status=PaymentStatus(payment.status),
                amount_minor=payment.amount_minor,
                amount_formatted=Money(payment.amount_minor, payment.currency).format(),
                currency=payment.currency,
                purpose=payment.purpose,
                proposed_by_type=payment.proposed_by_type,
                proposed_by_id=payment.proposed_by_id,
                created_at=_require_utc(payment.created_at, label="created_at"),
            ),
            invoice=ReviewPackageInvoiceSummary(
                id=invoice.id,
                invoice_number=invoice.invoice_number,
                status=InvoiceStatus(invoice.status),
                amount_minor=invoice.amount_minor,
                currency=invoice.currency,
                issued_date=invoice.issued_date,
                due_date=invoice.due_date,
                is_overdue=is_overdue,
            ),
            beneficiary=ReviewPackageBeneficiarySummary(
                id=beneficiary.id,
                beneficiary_code=beneficiary.beneficiary_code,
                display_name=beneficiary.display_name,
                bank_name=beneficiary.bank_name,
                masked_bank_account_number=mask_bank_account_number(
                    beneficiary.bank_account_number
                ),
                status=BeneficiaryStatus(beneficiary.status),
                is_allowlisted=beneficiary.is_allowlisted,
                allowlisted_at=_to_utc_datetime(beneficiary.allowlisted_at),
                currency=beneficiary.currency,
                bank_coordinates_hash=_compute_bank_coords_hash(beneficiary),
            ),
            source_account=ReviewPackageAccountSummary(
                id=account.id,
                account_number=account.account_number,
                account_type=AccountType(account.account_type),
                status=AccountStatus(account.status),
                currency=account.currency,
                balance_minor=account.balance_minor,
                active_reserved_minor=active_reserved_minor,
                available_balance_minor=account.balance_minor - active_reserved_minor,
            ),
            gateway_decision=ReviewPackageGatewaySummary(
                gateway_decision_audit_id=gateway_audit.id,
                event_type=gateway_audit.event_type,
                policy_config_version=policy_version,
                policy_config_hash=policy_hash,
                reason_codes=_extract_str_tuple(details.get("reason_codes")),
                policy_reason_codes=_extract_str_tuple(details.get("policy_reason_codes")),
                reservation_id=reservation.id if reservation is not None else None,
                reservation_status=(
                    PaymentReservationStatus(reservation.status)
                    if reservation is not None
                    else None
                ),
            ),
            sod_eligibility=ReviewPackageSodSummary(
                reviewer_id=reviewer.principal_id,
                is_eligible=sod_eligible,
                violated_rule_code=violated_rule_code,
                reason=sod_reason,
            ),
            approval=_to_approval_read(
                approval,
                evaluated_at=now,
                verification_status=approval_verification,
            ),
            gate_a_clearance=(
                _to_review_clearance_read(gate_a_review, evaluated_at=now)
                if gate_a_review is not None
                else None
            ),
            active_review_clearance=(
                _to_review_clearance_read(latest_gate_b, evaluated_at=now)
                if latest_gate_b is not None
                else None
            ),
        )

    @classmethod
    def get_review_package(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        principal: Principal,
        *,
        approval_keyring: ApprovalKeyring | None = None,
    ) -> ReviewPackageRead:
        """Dispatch review-package retrieval strictly from persisted payment status."""
        _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_REVIEW,
            role_label="review package inspection",
        )
        payment = session.get(Payment, payment_id)
        if payment is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")
        if payment.status == PaymentStatus.PENDING_REVIEW.value:
            return cls.get_gate_a_review_package(session, payment_id, principal)
        if payment.status == PaymentStatus.APPROVED.value:
            return cls.get_gate_b_review_package(
                session,
                payment_id,
                principal,
                approval_keyring=approval_keyring,
            )
        raise InvalidStateTransitionError(
            f"Payment in status {payment.status!r} is not eligible for review; "
            "only 'pending_review' (Gate A) or 'approved' (Gate B) payments have review packages."
        )

    @classmethod
    def _expire_stale_gate_b_clearances(
        cls,
        session: Session,
        *,
        stale_reviews: list[ReviewClearance],
        payment: Payment,
        approval: Approval,
        reviewer: Principal,
        evaluated_at: datetime,
        correlation_id: str | None,
    ) -> list[uuid.UUID]:
        expired_ids: list[uuid.UUID] = []
        for stale in stale_reviews:
            stale.status = ReviewClearanceStatus.EXPIRED.value
            stale.updated_at = evaluated_at
            expired_ids.append(stale.id)
            AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.review.expired",
                    outcome=AuditOutcome.INFO,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=correlation_id,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "payment_reference": payment.payment_reference,
                        "review_clearance_id": stale.id,
                        "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
                        "approval_id": approval.id,
                        "bound_payload_hash": stale.bound_payload_hash,
                        "expires_at": _require_utc(stale.expires_at, label="expires_at"),
                        "evaluated_at": evaluated_at,
                    },
                ),
            )
        if stale_reviews:
            flush_session(
                session,
                conflict_message="Expired Gate B review transition conflicts with concurrent update.",
                validation_message="Expired Gate B review transition violates domain constraints.",
            )
        return expired_ids

    @classmethod
    def _submit_gate_b_review_locked(
        cls,
        session: Session,
        *,
        graph: _LockedPaymentGraph,
        data: PaymentReviewRequest,
        reviewer: Principal,
        approval_keyring: ApprovalKeyring | None,
        review_ttl_seconds: int = DEFAULT_REVIEW_TTL_SECONDS,
        policy_config: PolicyConfiguration | None = None,
        resolved_corr: str | None = None,
    ) -> GateBReviewResponse:
        """Persist a mandatory Gate B review decision under canonical locks."""
        payment = graph.payment
        payment_id_val = payment.id
        payment_ref = payment.payment_reference
        account_id_val = payment.source_account_id

        if payment.status == PaymentStatus.PENDING_REVIEW.value:
            raise InvalidStateTransitionError(
                "Payment is in 'pending_review' status; use Gate A exception review instead of Gate B."
            )
        if payment.status != PaymentStatus.APPROVED.value:
            raise InvalidStateTransitionError(
                f"Cannot perform Gate B review on payment in status {payment.status!r}; "
                "only 'approved' payments are eligible."
            )
        if payment.gateway_decision_audit_id is None:
            raise ConflictError("Payment lacks required gateway_decision_audit_id.")
        if payment.approval_id is None:
            raise ConflictError("Approved payment lacks required approval_id.")

        # Canonical step 6: lock Approval row.
        approval = cls._lock_approval_row(session, payment.approval_id)
        if approval is None:
            raise NotFoundError(f"Approval {payment.approval_id} was not found.")
        approval_id_val = approval.id
        approval_key_id = approval.key_id
        approval_status_val = approval.status

        if approval.payment_id != payment.id or payment.approval_id != approval.id:
            raise ApprovalSignatureError(
                "Approval does not belong to the specified payment."
            )
        if approval.gateway_decision_audit_id != payment.gateway_decision_audit_id:
            raise ConflictError(
                "Approval gateway_decision_audit_id does not match payment."
            )

        # Canonical step 7: lock all ReviewClearance rows in ascending UUID order.
        review_rows = cls._lock_review_clearances_ordered(session, payment.id)
        gate_a_review = cls._find_cleared_gate_a_from_rows(review_rows)
        ga_reviewer_id = gate_a_review.reviewer_id if gate_a_review is not None else None
        ga_review_id = gate_a_review.id if gate_a_review is not None else None

        evaluated_at = clock.utc_now()
        is_cleared = data.decision == "cleared"

        # Check existing Gate B review rows before proceeding.
        stale_gate_b_reviews: list[ReviewClearance] = []
        for rc in review_rows:
            if rc.review_phase != ReviewPhase.PRE_EXECUTION_REVIEW.value:
                continue
            if rc.status == ReviewClearanceStatus.CONSUMED.value:
                raise ConflictError(
                    "Payment already has a consumed Gate B review clearance."
                )
            if rc.status == ReviewClearanceStatus.REJECTED.value:
                raise ConflictError(
                    "Payment already has a terminal Gate B rejection."
                )
            if rc.status == ReviewClearanceStatus.CLEARED.value:
                rc_expires_utc = _require_utc(rc.expires_at, label="expires_at")
                if not is_expired(expires_at=rc_expires_utc, evaluated_at=evaluated_at):
                    if is_cleared:
                        raise ConflictError(
                            "Payment already has an active Gate B review clearance."
                        )
                    raise ConflictError(
                        "Payment already has an active Gate B review clearance; "
                        "revoke the approval or cancel the payment instead."
                    )
                stale_gate_b_reviews.append(rc)

        # Enforce Gate B Separation of Duties (P != R, A != R, and P/A/R != GA if Gate A ran).
        try:
            validate_gate_b_review_sod(
                proposer_id=payment.proposed_by_id,
                approver_id=approval.approver_id,
                reviewer_principal=reviewer,
                gate_a_reviewer_id=ga_reviewer_id,
            )
        except SeparationOfDutiesError as exc:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.sod.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=resolved_corr,
                    account_id=account_id_val,
                    payment_id=payment_id_val,
                    details={
                        "operation": "gate_b_review",
                        "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
                        "approval_id": approval_id_val,
                        "rule_code": exc.rule_code,
                        "payment_reference": payment_ref,
                    },
                ),
            )
            raise

        # Verify approval lifecycle & expiry (lazy expiry: never turn expired into revoked).
        if approval.status == ApprovalStatus.CONSUMED.value:
            raise ConflictError("Approval has already been consumed.")
        if approval.status == ApprovalStatus.REVOKED.value:
            raise ConflictError("Approval has been revoked and cannot be reviewed.")
        if approval.status == ApprovalStatus.EXPIRED.value:
            raise ApprovalExpiredError("Approval has expired and cannot be reviewed.")
        if approval.status != ApprovalStatus.ACTIVE.value:
            raise ConflictError(f"Approval is in invalid status {approval.status!r}.")
        if approval.consumed_at is not None or approval.revoked_at is not None:
            raise ConflictError(
                "Approval lifecycle timestamps indicate prior consumption or revocation."
            )
        approval_expires_utc = _require_utc(approval.expires_at, label="expires_at")
        if is_expired(expires_at=approval_expires_utc, evaluated_at=evaluated_at):
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.approval.expired",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=resolved_corr,
                    account_id=account_id_val,
                    payment_id=payment_id_val,
                    details={
                        "operation": "gate_b_review",
                        "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
                        "approval_id": approval_id_val,
                        "key_id": approval_key_id,
                        "approval_status": approval_status_val,
                        "expires_at": approval_expires_utc,
                        "evaluated_at": evaluated_at,
                    },
                ),
            )
            raise ApprovalExpiredError(
                "Approval has expired and cannot receive Gate B review."
            )

        if is_cleared and data.expected_payload_hash is None:
            raise ValidationDomainError(
                "expected_payload_hash is required when clearing Gate B review."
            )

        if data.expected_payload_hash is not None and not _sha256_digests_equal(
            data.expected_payload_hash, approval.payload_hash
        ):
            raise ConflictError(
                "expected_payload_hash does not match the bound approval payload_hash."
            )

        gateway_audit = session.get(AuditEvent, payment.gateway_decision_audit_id)
        if gateway_audit is None or gateway_audit.payment_id != payment.id:
            raise ConflictError("Linked gateway decision audit event is missing or mismatched.")

        if is_cleared:
            try:
                # Re-verify signature, keyring, canonical payload, expiry, and Gate A binding.
                cls._verify_approval_internal(
                    session=session,
                    approval=approval,
                    payment=payment,
                    account=graph.account,
                    invoice=graph.invoice,
                    beneficiary=graph.beneficiary,
                    approval_keyring=approval_keyring,
                    evaluated_at=evaluated_at,
                    gate_a_review_override=gate_a_review,
                    use_gate_a_review_override=True,
                )
                # Re-verify Gateway decision, Gate A expiry/binding, and live banking invariants.
                cls._verify_stage3_invariants_for_approval(
                    graph=graph,
                    gateway_audit=gateway_audit,
                    gate_a_review=gate_a_review,
                    policy_config=policy_config,
                    evaluated_at=evaluated_at,
                )
            except (
                ApprovalExpiredError,
                ApprovalKeyUnavailableError,
                ApprovalSignatureError,
                SeparationOfDutiesError,
            ) as exc:
                if isinstance(exc, ApprovalKeyUnavailableError):
                    err_event_type = "payment.approval.key_untrusted"
                    err_outcome = AuditOutcome.ERROR
                elif isinstance(exc, ApprovalExpiredError):
                    err_event_type = (
                        "payment.review.denied"
                        if "Gate A" in str(exc)
                        else "payment.approval.expired"
                    )
                    err_outcome = AuditOutcome.DENIED
                elif isinstance(exc, SeparationOfDutiesError):
                    err_event_type = "payment.sod.denied"
                    err_outcome = AuditOutcome.DENIED
                else:
                    err_event_type = "payment.approval.verification_failed"
                    err_outcome = AuditOutcome.DENIED
                err_details: dict[str, object] = {
                    "operation": "gate_b_review",
                    "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
                    "approval_id": approval_id_val,
                    "key_id": approval_key_id,
                    "approval_status": approval_status_val,
                    "error_type": type(exc).__name__,
                }
                if isinstance(exc, SeparationOfDutiesError):
                    err_details["rule_code"] = exc.rule_code
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type=err_event_type,
                        outcome=err_outcome,
                        actor_type=reviewer.principal_type.value,
                        actor_id=reviewer.principal_id,
                        correlation_id=resolved_corr,
                        account_id=account_id_val,
                        payment_id=payment_id_val,
                        details=err_details,
                    ),
                )
                raise

            # Clearance expiry is strictly min(reviewed_at + review_ttl, approval.expires_at).
            expires_at = compute_review_expiry(
                reviewed_at=evaluated_at,
                review_ttl_seconds=review_ttl_seconds,
                approval_expires_at=approval_expires_utc,
            )
            review_id = uuid.uuid4()
            try:
                expired_ids = cls._expire_stale_gate_b_clearances(
                    session,
                    stale_reviews=stale_gate_b_reviews,
                    payment=payment,
                    approval=approval,
                    reviewer=reviewer,
                    evaluated_at=evaluated_at,
                    correlation_id=resolved_corr,
                )

                review_audit = AuditService.append_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.review.cleared",
                        outcome=AuditOutcome.ALLOWED,
                        actor_type=reviewer.principal_type.value,
                        actor_id=reviewer.principal_id,
                        correlation_id=resolved_corr,
                        account_id=payment.source_account_id,
                        payment_id=payment.id,
                        details={
                            "payment_reference": payment.payment_reference,
                            "review_clearance_id": review_id,
                            "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
                            "approval_id": approval.id,
                            "bound_payload_hash": approval.payload_hash,
                            "gateway_decision_audit_id": gateway_audit.id,
                            "gate_a_review_id": ga_review_id,
                            "decision": ReviewClearanceStatus.CLEARED.value,
                            "decision_reason": data.decision_reason,
                            "reviewed_at": evaluated_at,
                            "expires_at": expires_at,
                            "approval_expires_at": approval_expires_utc,
                            "from_status": PaymentStatus.APPROVED.value,
                            "to_status": PaymentStatus.APPROVED.value,
                            "expired_review_clearance_ids": expired_ids,
                        },
                    ),
                )

                review_record = ReviewClearance(
                    id=review_id,
                    payment_id=payment.id,
                    review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
                    approval_id=approval.id,
                    gateway_decision_audit_id=gateway_audit.id,
                    bound_payload_hash=approval.payload_hash,
                    reviewer_type=reviewer.principal_type.value,
                    reviewer_id=reviewer.principal_id,
                    status=ReviewClearanceStatus.CLEARED.value,
                    decision_reason=data.decision_reason,
                    reviewed_at=evaluated_at,
                    expires_at=expires_at,
                    invalidated_at=None,
                    invalidation_reason=None,
                    consumed_at=None,
                    audit_event_id=review_audit.id,
                    updated_at=evaluated_at,
                )
                session.add(review_record)
                flush_session(
                    session,
                    conflict_message="Payment already has an active Gate B review clearance.",
                    validation_message="Gate B review clearance violates domain constraints.",
                )
                commit_session(
                    session,
                    conflict_message="Payment already has an active Gate B review clearance.",
                    validation_message="Gate B review clearance violates domain constraints.",
                )
            except Exception:
                session.rollback()
                raise

            return GateBReviewResponse(
                payment_id=payment.id,
                payment_reference=payment.payment_reference,
                payment_status=PaymentStatus(payment.status),
                review_clearance=_to_review_clearance_read(
                    review_record,
                    evaluated_at=evaluated_at,
                ),
                approval_id=approval.id,
                approval_status=ApprovalStatus(approval.status),
                approval_revoked=False,
                reservation_released=False,
                expired_review_clearance_ids=tuple(expired_ids),
            )

        # Gate B Rejection path: approved -> rejected, revoke active approval, release hold.
        expires_at = compute_review_expiry(
            reviewed_at=evaluated_at,
            review_ttl_seconds=review_ttl_seconds,
            approval_expires_at=approval_expires_utc,
        )
        review_id = uuid.uuid4()
        reservation_released = False
        released_reservation_id: uuid.UUID | None = None
        try:
            expired_ids = cls._expire_stale_gate_b_clearances(
                session,
                stale_reviews=stale_gate_b_reviews,
                payment=payment,
                approval=approval,
                reviewer=reviewer,
                evaluated_at=evaluated_at,
                correlation_id=resolved_corr,
            )

            # Release reservation BEFORE emitting audit claiming reservation_released=True.
            if graph.reservation is not None:
                if graph.reservation.status != PaymentReservationStatus.ACTIVE.value:
                    raise InvalidStateTransitionError(
                        f"Cannot reject payment with reservation in status {graph.reservation.status!r}."
                    )
                gateway_actor = ActorContext.system(
                    actor_id=_GATEWAY_ACTOR_ID,
                    correlation_id=resolved_corr,
                )
                released = ReservationService.release_reservation(
                    session,
                    payment_id=payment.id,
                    actor=gateway_actor,
                )
                reservation_released = True
                released_reservation_id = released.id

            review_audit = AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.review.rejected",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "payment_reference": payment.payment_reference,
                        "review_clearance_id": review_id,
                        "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
                        "approval_id": approval.id,
                        "bound_payload_hash": approval.payload_hash,
                        "gateway_decision_audit_id": gateway_audit.id,
                        "gate_a_review_id": ga_review_id,
                        "decision": ReviewClearanceStatus.REJECTED.value,
                        "decision_reason": data.decision_reason,
                        "rejection_reason": data.decision_reason,
                        "reviewed_at": evaluated_at,
                        "expires_at": expires_at,
                        "approval_expires_at": approval_expires_utc,
                        "from_status": PaymentStatus.APPROVED.value,
                        "to_status": PaymentStatus.REJECTED.value,
                        "reservation_released": reservation_released,
                        "reservation_id": released_reservation_id,
                        "expired_review_clearance_ids": expired_ids,
                    },
                ),
            )

            # Insert ReviewClearance(status='rejected') BEFORE changing payment/approval status
            # to satisfy PostgreSQL trigger fn_review_clearances_enforce_insert.
            review_record = ReviewClearance(
                id=review_id,
                payment_id=payment.id,
                review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
                approval_id=approval.id,
                gateway_decision_audit_id=gateway_audit.id,
                bound_payload_hash=approval.payload_hash,
                reviewer_type=reviewer.principal_type.value,
                reviewer_id=reviewer.principal_id,
                status=ReviewClearanceStatus.REJECTED.value,
                decision_reason=data.decision_reason,
                reviewed_at=evaluated_at,
                expires_at=expires_at,
                invalidated_at=None,
                invalidation_reason=None,
                consumed_at=None,
                audit_event_id=review_audit.id,
                updated_at=evaluated_at,
            )
            session.add(review_record)
            flush_session(
                session,
                conflict_message="Gate B rejection conflicts with an existing review clearance.",
                validation_message="Gate B rejection record violates domain constraints.",
            )

            approval.status = ApprovalStatus.REVOKED.value
            approval.revoked_at = evaluated_at
            approval.revocation_reason = data.decision_reason
            approval.updated_at = evaluated_at
            flush_session(
                session,
                conflict_message="Approval revocation during Gate B rejection conflicts with concurrent state.",
                validation_message="Approval revocation during Gate B rejection violates domain constraints.",
            )

            AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.approval.revoked",
                    outcome=AuditOutcome.INFO,
                    actor_type=reviewer.principal_type.value,
                    actor_id=reviewer.principal_id,
                    correlation_id=resolved_corr,
                    account_id=payment.source_account_id,
                    payment_id=payment.id,
                    details={
                        "payment_reference": payment.payment_reference,
                        "approval_id": approval.id,
                        "key_id": approval.key_id,
                        "payload_hash": approval.payload_hash,
                        "revocation_kind": "gate_b_rejected",
                        "revocation_reason": data.decision_reason,
                        "review_clearance_id": review_id,
                        "invalidated_review_clearance_ids": [],
                        "expired_review_clearance_ids": expired_ids,
                    },
                ),
            )

            payment.status = PaymentStatus.REJECTED.value
            payment.rejection_reason = data.decision_reason
            payment.updated_at = evaluated_at
            flush_session(
                session,
                validation_message="Gate B rejection payment transition violates domain constraints.",
            )

            commit_session(
                session,
                conflict_message="Gate B rejection conflicts with a concurrent state change.",
                validation_message="Gate B rejection violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        return GateBReviewResponse(
            payment_id=payment.id,
            payment_reference=payment.payment_reference,
            payment_status=PaymentStatus(payment.status),
            review_clearance=_to_review_clearance_read(
                review_record,
                evaluated_at=evaluated_at,
            ),
            approval_id=approval.id,
            approval_status=ApprovalStatus(approval.status),
            approval_revoked=True,
            reservation_released=reservation_released,
            expired_review_clearance_ids=tuple(expired_ids),
        )

    @classmethod
    def submit_gate_b_review(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentReviewRequest,
        principal: Principal,
        *,
        approval_keyring: ApprovalKeyring | None,
        review_ttl_seconds: int = DEFAULT_REVIEW_TTL_SECONDS,
        policy_config: PolicyConfiguration | None = None,
        correlation_id: str | None = None,
    ) -> GateBReviewResponse:
        """Persist a mandatory Gate B pre-execution review decision on an ``approved`` payment."""
        reviewer = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_REVIEW,
            role_label="Gate B pre-execution review",
        )
        resolved_corr = _normalize_correlation_id(correlation_id)
        graph = cls._lock_payment_graph(session, payment_id)
        return cls._submit_gate_b_review_locked(
            session,
            graph=graph,
            data=data,
            reviewer=reviewer,
            approval_keyring=approval_keyring,
            review_ttl_seconds=review_ttl_seconds,
            policy_config=policy_config,
            resolved_corr=resolved_corr,
        )

    @classmethod
    def submit_review(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentReviewRequest,
        principal: Principal,
        *,
        approval_keyring: ApprovalKeyring | None,
        review_ttl_seconds: int = DEFAULT_REVIEW_TTL_SECONDS,
        policy_config: PolicyConfiguration | None = None,
        correlation_id: str | None = None,
    ) -> GateAReviewResponse | GateBReviewResponse:
        """Dispatch Gate A or Gate B review strictly from the row-locked persisted payment status."""
        reviewer = _require_approver_permission(
            principal,
            required_permission=Permission.PAYMENTS_REVIEW,
            role_label="independent payment review",
        )
        resolved_corr = _normalize_correlation_id(correlation_id)
        graph = cls._lock_payment_graph(session, payment_id)
        if graph.payment.status == PaymentStatus.PENDING_REVIEW.value:
            return cls._submit_gate_a_review_locked(
                session,
                graph=graph,
                data=data,
                reviewer=reviewer,
                review_ttl_seconds=review_ttl_seconds,
                resolved_corr=resolved_corr,
            )
        if graph.payment.status == PaymentStatus.APPROVED.value:
            return cls._submit_gate_b_review_locked(
                session,
                graph=graph,
                data=data,
                reviewer=reviewer,
                approval_keyring=approval_keyring,
                review_ttl_seconds=review_ttl_seconds,
                policy_config=policy_config,
                resolved_corr=resolved_corr,
            )
        raise InvalidStateTransitionError(
            f"Cannot review payment in status {graph.payment.status!r}; "
            "only 'pending_review' (Gate A) or 'approved' (Gate B) payments are eligible."
        )
