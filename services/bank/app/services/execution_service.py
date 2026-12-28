"""Domain service for Stage 4E deterministic, idempotent payment execution.

Implements the ADR 0012 / ADR 0013 payout execution protocol (no Stage 4F
reconciliation endpoints, recovery workers, or reversal workflows):

- **Pre-flight:** Authenticate/authorize ``operator`` or ``admin`` holding
  ``payments:execute``, verify source-account scope (non-enumerating), and
  check existing ``payment_executions`` records for idempotent replay or
  conflicts.
- **Tx0 (Intent):** Under canonical ``SELECT ... FOR UPDATE`` lock ordering
  (``Account`` ascending UUID -> ``Invoice`` -> ``Beneficiary`` -> ``Payment``
  -> ``PaymentReservation`` -> ``Approval`` -> ``ReviewClearance`` ascending
  UUID -> ``PaymentExecution`` -> Audit advisory lock last), verify ALL
  preconditions (SoD, approval crypto/expiry/revocation, mandatory Gate B
  clearance/expiry/binding, Gateway/Gate A invariants, clearing account,
  reservation, and policy limits), compute ``finguard.exec_fp.v1``, insert
  ``payment_executions(status='in_progress')``, append
  ``payment.execution.started``, and commit ``Tx0``.
- **Tx1 (Atomic Posting):** Re-lock canonically, re-verify ALL preconditions
  live, flush ``Transaction(simulated_payout, pending -> authorized -> executed)``
  + exact 2 balanced ``LedgerEntry`` rows + updated ``Account.balance_minor``
  projections via ``LedgerService.post_simulated_payout_flush_only``, mark
  ``Payment='executed'``, ``Invoice='paid'``, ``PaymentReservation='consumed'``,
  ``Approval='consumed'``, Gate B ``ReviewClearance='consumed'``, and
  ``PaymentExecution='succeeded'``, append ``payment.executed``, and commit
  atomically in a single ``COMMIT``.
- **Tx2 (Post-Rollback Classification):** If ``Tx1`` fails, roll back and
  persist accurate terminal (``failed_terminal`` + ``Payment='failed'``),
  retryable (``failed_retryable`` leaving ``Payment='approved'``), or
  ``uncertain`` durable state so Stage 4F can recover safely.

No signing secrets, raw HMAC signatures, or raw beneficiary bank coordinates
are ever included in fingerprints, responses, exceptions, or audit logs.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import logging
import re
import uuid

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import (
    ApprovalKeyring,
    is_expired,
    validate_execution_sod,
)
from app.auth import Permission, Principal, PrincipalType
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    NotFoundError,
    PersistenceError,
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
    PaymentExecution,
    PaymentReservation,
    ReviewClearance,
    Transaction,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    InvoiceStatus,
    PaymentExecutionStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    TransactionStatus,
    TransactionType,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.execution import (
    PaymentExecuteRequest,
    PaymentExecuteResponse,
    PaymentExecutionRead,
)
from app.services._db_utils import (
    _extract_pg_sqlstate,
    commit_session,
    flush_session,
    map_sqlalchemy_error,
)
from app.services.approval_service import (
    ApprovalService,
    _record_separate_audit_event,
    _require_utc,
    _to_utc_datetime,
)
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from app.services.reservation_service import ReservationService

logger = logging.getLogger(__name__)

EXECUTION_FINGERPRINT_VERSION_V1: str = "finguard.exec_fp.v1"
DEFAULT_CLEARING_ACCOUNT_NUMBER: str = "CL-SETTLE-001"
_GATEWAY_ACTOR_ID = "bank-gateway"
_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_EXECUTE_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.OPERATOR, PrincipalType.ADMIN}
)
_TRANSIENT_PG_SQLSTATES: frozenset[str] = frozenset({"40P01", "40001", "55P03"})
_ACTIVE_INVOICE_PAYMENT_STATUSES: tuple[str, ...] = (
    PaymentStatus.PROPOSED.value,
    PaymentStatus.PENDING_REVIEW.value,
    PaymentStatus.GATEWAY_APPROVED.value,
    PaymentStatus.APPROVED.value,
    PaymentStatus.EXECUTED.value,
)
_PAYMENT_UNAVAILABLE_MESSAGE = "Payment was not found or is not accessible."


def _sha256_equal(left: object, right: object) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if not _LOWER_SHA256_RE.fullmatch(left) or not _LOWER_SHA256_RE.fullmatch(right):
        return False
    return hmac.compare_digest(left, right)


def _normalize_correlation_id(correlation_id: str | None) -> str | None:
    if correlation_id is None:
        return None
    stripped = correlation_id.strip()
    return stripped if stripped else None


def _require_executor_principal(principal: object) -> Principal:
    if not isinstance(principal, Principal):
        raise AuthorizationRequiredError(
            "Authenticated Principal is required for payment execution."
        )
    if principal.principal_type == PrincipalType.AGENT_SERVICE:
        raise SeparationOfDutiesError(
            "AI agent_service is forbidden from executing payments.",
            rule_code="SOD_AGENT_FORBIDDEN",
        )
    if principal.principal_type not in _EXECUTE_ACTORS:
        raise AuthorizationRequiredError(
            f"Principal type {principal.principal_type.value!r} is not permitted to execute payments."
        )
    if Permission.PAYMENTS_EXECUTE not in principal.permissions:
        raise AuthorizationRequiredError(
            "Principal lacks required 'payments:execute' permission."
        )
    return principal


def compute_execution_fingerprint(
    *,
    payment_id: uuid.UUID,
    invoice_id: uuid.UUID,
    source_account_id: uuid.UUID,
    destination_account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    amount_minor: int,
    currency: str,
    approval_id: uuid.UUID,
    approval_payload_hash: str,
    review_clearance_id: uuid.UUID,
    review_bound_payload_hash: str,
    gateway_decision_audit_id: uuid.UUID,
) -> str:
    """Compute the ADR 0012 deterministic SHA-256 payout execution fingerprint.

    Uses canonical compact UTF-8 JSON (``finguard.exec_fp.v1``). Excludes
    ``execution_idempotency_key``, wall-clock timestamps, correlation IDs,
    attempt IDs, secrets, and raw bank coordinates so retries with identical or
    distinct caller keys collide deterministically on the semantic payout.
    """
    for label, val in (
        ("payment_id", payment_id),
        ("invoice_id", invoice_id),
        ("source_account_id", source_account_id),
        ("destination_account_id", destination_account_id),
        ("beneficiary_id", beneficiary_id),
        ("approval_id", approval_id),
        ("review_clearance_id", review_clearance_id),
        ("gateway_decision_audit_id", gateway_decision_audit_id),
    ):
        if not isinstance(val, uuid.UUID):
            raise ValidationDomainError(f"{label} must be a UUID.")
    if source_account_id == destination_account_id:
        raise ValidationDomainError(
            "source_account_id and destination_account_id must be distinct."
        )
    if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) or amount_minor <= 0:
        raise ValidationDomainError("amount_minor must be a positive integer.")
    if (
        not isinstance(currency, str)
        or len(currency) != 3
        or not currency.isascii()
        or not currency.isalpha()
        or not currency.isupper()
    ):
        raise ValidationDomainError(
            "currency must be a 3-character uppercase ASCII ISO-4217 code."
        )
    for label, digest in (
        ("approval_payload_hash", approval_payload_hash),
        ("review_bound_payload_hash", review_bound_payload_hash),
    ):
        if not isinstance(digest, str) or not _LOWER_SHA256_RE.fullmatch(digest):
            raise ValidationDomainError(
                f"{label} must be a 64-character lowercase hex SHA-256 digest."
            )

    payload = {
        "amount_minor": amount_minor,
        "approval_id": str(approval_id),
        "approval_payload_hash": approval_payload_hash,
        "beneficiary_id": str(beneficiary_id),
        "currency": currency,
        "destination_account_id": str(destination_account_id),
        "fingerprint_version": EXECUTION_FINGERPRINT_VERSION_V1,
        "gateway_decision_audit_id": str(gateway_decision_audit_id),
        "invoice_id": str(invoice_id),
        "operation_type": TransactionType.SIMULATED_PAYOUT.value,
        "payment_id": str(payment_id),
        "review_bound_payload_hash": review_bound_payload_hash,
        "review_clearance_id": str(review_clearance_id),
        "source_account_id": str(source_account_id),
    }
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _to_execution_read(execution: PaymentExecution) -> PaymentExecutionRead:
    return PaymentExecutionRead(
        id=execution.id,
        payment_id=execution.payment_id,
        approval_id=execution.approval_id,
        review_clearance_id=execution.review_clearance_id,
        execution_idempotency_key=execution.execution_idempotency_key,
        attempt_number=execution.attempt_number,
        execution_fingerprint=execution.execution_fingerprint,
        transaction_id=execution.transaction_id,
        executor_type=execution.executor_type,
        executor_id=execution.executor_id,
        status=PaymentExecutionStatus(execution.status),
        failure_code=execution.failure_code,
        failure_reason=execution.failure_reason,
        started_at=_require_utc(execution.started_at, label="started_at"),
        updated_at=_require_utc(execution.updated_at, label="updated_at"),
        completed_at=_to_utc_datetime(execution.completed_at),
        reconciled_at=_to_utc_datetime(execution.reconciled_at),
        reconciled_by=execution.reconciled_by,
        audit_event_id=execution.audit_event_id,
    )


def _truncate_reason(message: str) -> str:
    cleaned = message.strip() or "Execution failed."
    if len(cleaned) <= 255:
        return cleaned
    return f"{cleaned[:252]}..."


@dataclass(frozen=True, slots=True)
class _LockedExecutionGraph:
    source_account: Account
    clearing_account: Account
    invoice: Invoice
    beneficiary: Beneficiary
    payment: Payment
    reservation: PaymentReservation | None
    approval: Approval | None
    review_rows: list[ReviewClearance]
    execution_rows: list[PaymentExecution]


@dataclass(frozen=True, slots=True)
class _VerifiedExecutionContext:
    approval: Approval
    gate_b_review: ReviewClearance
    gate_a_review: ReviewClearance | None
    gateway_audit: AuditEvent
    execution_fingerprint: str


class ExecutionService:
    """Transactional Stage 4E payout execution and idempotency service."""

    @staticmethod
    def _resolve_clearing_account_id(
        session: Session,
        clearing_account_number: str,
    ) -> uuid.UUID:
        acct_id = session.scalar(
            select(Account.id).where(Account.account_number == clearing_account_number)
        )
        if acct_id is None:
            raise ConflictError(
                f"Configured settlement clearing account {clearing_account_number!r} was not found."
            )
        return acct_id

    @classmethod
    def _lock_execution_graph(
        cls,
        session: Session,
        *,
        payment_id: uuid.UUID,
        clearing_account_number: str,
    ) -> _LockedExecutionGraph:
        """Acquire canonical FOR UPDATE locks including both accounts ascending by UUID.

        Lock order:
            Account (source + clearing, ascending UUID) -> Invoice -> Beneficiary
            -> Payment -> PaymentReservation -> Approval
            -> ReviewClearance (ascending UUID) -> PaymentExecution (ascending attempt, id)
        """
        row = session.execute(
            select(
                Payment.source_account_id,
                Payment.invoice_id,
                Payment.beneficiary_id,
                Payment.approval_id,
            ).where(Payment.id == payment_id)
        ).first()
        if row is None:
            raise NotFoundError(f"Payment {payment_id} was not found.")
        source_account_id, invoice_id, beneficiary_id, approval_id = row
        clearing_account_id = cls._resolve_clearing_account_id(
            session, clearing_account_number
        )
        if clearing_account_id == source_account_id:
            raise ConflictError(
                "Source account and settlement clearing account must be distinct."
            )

        ordered_account_ids = sorted([source_account_id, clearing_account_id])
        try:
            acct_rows = list(
                session.scalars(
                    select(Account)
                    .where(Account.id.in_(ordered_account_ids))
                    .order_by(Account.id.asc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).all()
            )
            by_acct_id = {acct.id: acct for acct in acct_rows}
            source_account = by_acct_id.get(source_account_id)
            clearing_account = by_acct_id.get(clearing_account_id)
            if source_account is None:
                raise NotFoundError(f"Source account {source_account_id} was not found.")
            if clearing_account is None:
                raise ConflictError(
                    f"Configured settlement clearing account {clearing_account_number!r} was not found."
                )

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

            approval: Approval | None = None
            target_approval_id = payment.approval_id or approval_id
            if target_approval_id is not None:
                approval = session.scalar(
                    select(Approval)
                    .where(Approval.id == target_approval_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )

            review_rows = list(
                session.scalars(
                    select(ReviewClearance)
                    .where(ReviewClearance.payment_id == payment_id)
                    .order_by(ReviewClearance.id.asc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).all()
            )

            execution_rows = list(
                session.scalars(
                    select(PaymentExecution)
                    .where(PaymentExecution.payment_id == payment_id)
                    .order_by(PaymentExecution.attempt_number.asc(), PaymentExecution.id.asc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).all()
            )
        except SQLAlchemyError as exc:
            session.rollback()
            raise map_sqlalchemy_error(exc) from None

        if (
            payment.source_account_id != source_account.id
            or payment.invoice_id != invoice.id
            or payment.beneficiary_id != beneficiary.id
        ):
            raise ConflictError("Payment entity references changed unexpectedly.")

        return _LockedExecutionGraph(
            source_account=source_account,
            clearing_account=clearing_account,
            invoice=invoice,
            beneficiary=beneficiary,
            payment=payment,
            reservation=reservation,
            approval=approval,
            review_rows=review_rows,
            execution_rows=execution_rows,
        )

    @staticmethod
    def _build_replay_response(
        session: Session,
        *,
        payment: Payment,
        execution: PaymentExecution,
    ) -> PaymentExecuteResponse:
        invoice = session.get(Invoice, payment.invoice_id)
        approval = session.get(Approval, execution.approval_id)
        review = session.get(ReviewClearance, execution.review_clearance_id)
        tx = (
            session.get(Transaction, execution.transaction_id)
            if execution.transaction_id is not None
            else None
        )
        if (
            None in (invoice, approval, review, tx)
            or execution.transaction_id is None
            or payment.executed_at is None
        ):
            raise ConflictError("Committed execution records are incomplete for replay.")
        assert invoice is not None and approval is not None and review is not None and tx is not None
        if (
            payment.transaction_id != tx.id
            or tx.status != TransactionStatus.EXECUTED.value
            or tx.request_fingerprint != execution.execution_fingerprint
        ):
            raise ConflictError(
                "Committed execution transaction binding does not match execution fingerprint."
            )
        return PaymentExecuteResponse(
            payment_id=payment.id,
            payment_reference=payment.payment_reference,
            payment_status=PaymentStatus(payment.status),
            invoice_status=InvoiceStatus(invoice.status),
            approval_id=approval.id,
            approval_status=ApprovalStatus(approval.status),
            review_clearance_id=review.id,
            review_clearance_status=ReviewClearanceStatus(review.status),
            transaction_id=execution.transaction_id,
            executed_at=_require_utc(payment.executed_at, label="executed_at"),
            replayed=True,
            execution=_to_execution_read(execution),
        )

    @staticmethod
    def _find_gate_b_clearance_for_execution(
        review_rows: list[ReviewClearance],
        *,
        payment_id: uuid.UUID,
        approval_id: uuid.UUID,
    ) -> ReviewClearance | None:
        for rc in review_rows:
            if (
                rc.payment_id == payment_id
                and rc.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value
                and rc.approval_id == approval_id
                and rc.status == ReviewClearanceStatus.CLEARED.value
            ):
                return rc
        return None

    @staticmethod
    def _find_gate_a_clearance(
        review_rows: list[ReviewClearance],
        *,
        payment_id: uuid.UUID,
    ) -> ReviewClearance | None:
        for rc in review_rows:
            if (
                rc.payment_id == payment_id
                and rc.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value
                and rc.status == ReviewClearanceStatus.CLEARED.value
            ):
                return rc
        return None

    @classmethod
    def _verify_execution_preconditions(
        cls,
        session: Session,
        *,
        graph: _LockedExecutionGraph,
        executor: Principal,
        approval_keyring: ApprovalKeyring | None,
        policy_config: PolicyConfiguration | None,
        policy_config_status: str,
        evaluated_at: datetime,
    ) -> _VerifiedExecutionContext:
        payment = graph.payment
        approval = graph.approval

        if policy_config_status == "invalid":
            raise ConflictError(
                "Policy configuration is invalid; payment execution fails closed."
            )

        if payment.status != PaymentStatus.APPROVED.value:
            raise InvalidStateTransitionError(
                f"Cannot execute payment in status {payment.status!r}; "
                "only 'approved' payments with valid Gate B clearance can execute."
            )
        if payment.transaction_id is not None or payment.executed_at is not None:
            raise ConflictError("Payment already carries execution linkage.")
        if payment.gateway_decision_audit_id is None:
            raise ConflictError("Payment lacks required gateway_decision_audit_id.")
        if payment.approval_id is None or approval is None:
            raise ConflictError("Approved payment lacks required approval record.")

        gate_a_review = cls._find_gate_a_clearance(
            graph.review_rows, payment_id=payment.id
        )
        gate_b_review = cls._find_gate_b_clearance_for_execution(
            graph.review_rows,
            payment_id=payment.id,
            approval_id=approval.id,
        )
        if gate_b_review is None:
            raise ConflictError(
                "Payment lacks a mandatory cleared Gate B pre_execution_review clearance."
            )

        # Verify Gate B lifecycle, expiry, and binding BEFORE executing.
        if gate_b_review.reviewer_type != PrincipalType.APPROVER.value:
            raise SeparationOfDutiesError(
                "Gate B review reviewer_type must be 'approver'.",
                rule_code="SOD_INVALID_REVIEWER_TYPE",
            )
        if gate_b_review.gateway_decision_audit_id != payment.gateway_decision_audit_id:
            raise ConflictError(
                "Gate B review clearance gateway_decision_audit_id does not match payment."
            )
        if gate_b_review.consumed_at is not None or gate_b_review.invalidated_at is not None:
            raise ConflictError(
                "Gate B review clearance lifecycle timestamps indicate invalidation or consumption."
            )
        gb_expires_utc = _require_utc(gate_b_review.expires_at, label="expires_at")
        if is_expired(expires_at=gb_expires_utc, evaluated_at=evaluated_at):
            raise ApprovalExpiredError(
                "Gate B review clearance has expired and cannot authorize execution."
            )

        # Enforce all execution SoD rules (E != P/A/R/GA + upstream distinctness).
        validate_execution_sod(
            proposer_id=payment.proposed_by_id,
            approver_id=approval.approver_id,
            gate_b_reviewer_id=gate_b_review.reviewer_id,
            executor_principal=executor,
            gate_a_reviewer_id=(
                gate_a_review.reviewer_id if gate_a_review is not None else None
            ),
        )

        # Re-verify signed approval payload, HMAC signature, key trust, expiry, revocation, & Gate A binding.
        ApprovalService._verify_approval_internal(
            session=session,
            approval=approval,
            payment=payment,
            account=graph.source_account,
            invoice=graph.invoice,
            beneficiary=graph.beneficiary,
            approval_keyring=approval_keyring,
            evaluated_at=evaluated_at,
            gate_a_review_override=gate_a_review,
            use_gate_a_review_override=True,
        )

        if not _sha256_equal(gate_b_review.bound_payload_hash, approval.payload_hash):
            raise ApprovalSignatureError(
                "Gate B review bound_payload_hash does not match verified approval payload_hash."
            )

        gateway_audit = session.get(AuditEvent, payment.gateway_decision_audit_id)
        if gateway_audit is None or gateway_audit.payment_id != payment.id:
            raise ConflictError(
                "Linked gateway decision audit event is missing or mismatched."
            )

        # Re-verify Stage 3 Gateway invariants, Gate A expiry/binding, account, invoice, beneficiary, reservation.
        from app.services.approval_service import _LockedPaymentGraph

        ApprovalService._verify_stage3_invariants_for_approval(
            graph=_LockedPaymentGraph(
                account=graph.source_account,
                invoice=graph.invoice,
                beneficiary=graph.beneficiary,
                payment=payment,
                reservation=graph.reservation,
            ),
            gateway_audit=gateway_audit,
            gate_a_review=gate_a_review,
            policy_config=policy_config,
            evaluated_at=evaluated_at,
        )

        # Verify server-resolved settlement clearing account.
        clearing = graph.clearing_account
        if clearing.account_type != AccountType.CLEARING.value:
            raise LedgerIntegrityError(
                "Configured settlement destination must have account_type 'clearing'."
            )
        if clearing.status != AccountStatus.ACTIVE.value:
            raise ConflictError("Settlement clearing account is not active.")
        if clearing.currency != payment.currency:
            raise ConflictError(
                "Settlement clearing account currency does not match payment currency."
            )
        if clearing.balance_minor < payment.amount_minor:
            raise ConflictError(
                "Settlement clearing account balance is insufficient for simulated payout."
            )

        # POL-007: ensure no other active or executed payment exists for this invoice.
        other_active = session.scalar(
            select(Payment.id).where(
                Payment.invoice_id == graph.invoice.id,
                Payment.id != payment.id,
                Payment.status.in_(_ACTIVE_INVOICE_PAYMENT_STATUSES),
            )
        )
        if other_active is not None:
            raise ConflictError(
                "Another active or executed payment already exists for this invoice."
            )

        # Policy limit rechecks excluding self's own active reservation (no double-counting!).
        if isinstance(policy_config, PolicyConfiguration):
            if (
                policy_config.min_account_balance_minor is not None
                and graph.source_account.account_type == AccountType.OPERATING.value
            ):
                active_reserved = ReservationService.get_active_reserved_minor(
                    session, graph.source_account.id
                )
                other_reserved = active_reserved - payment.amount_minor
                if other_reserved < 0:
                    raise ConflictError(
                        "Account reservation total is inconsistent with this payment's active hold."
                    )
                if (
                    graph.source_account.balance_minor
                    - other_reserved
                    - payment.amount_minor
                ) < policy_config.min_account_balance_minor:
                    raise ConflictError(
                        "Source account balance net of reservations would fall below minimum reserve."
                    )
            if (
                policy_config.period_spend_limit_minor is not None
                and policy_config.spend_window_seconds is not None
            ):
                usage_summary = ReservationService.get_account_usage_summary(
                    session,
                    graph.source_account.id,
                    window_start=evaluated_at
                    - timedelta(seconds=policy_config.spend_window_seconds),
                    window_end=evaluated_at,
                )
                other_usage = usage_summary.total_usage_minor - payment.amount_minor
                if other_usage < 0:
                    other_usage = 0
                if (other_usage + payment.amount_minor) > policy_config.period_spend_limit_minor:
                    raise ConflictError(
                        "Payment exceeds configured period spend limit at execution time."
                    )

        fingerprint = compute_execution_fingerprint(
            payment_id=payment.id,
            invoice_id=graph.invoice.id,
            source_account_id=graph.source_account.id,
            destination_account_id=clearing.id,
            beneficiary_id=graph.beneficiary.id,
            amount_minor=payment.amount_minor,
            currency=payment.currency,
            approval_id=approval.id,
            approval_payload_hash=approval.payload_hash,
            review_clearance_id=gate_b_review.id,
            review_bound_payload_hash=gate_b_review.bound_payload_hash,
            gateway_decision_audit_id=gateway_audit.id,
        )

        return _VerifiedExecutionContext(
            approval=approval,
            gate_b_review=gate_b_review,
            gate_a_review=gate_a_review,
            gateway_audit=gateway_audit,
            execution_fingerprint=fingerprint,
        )

    @staticmethod
    def _record_pre_tx0_denial(
        session: Session,
        *,
        exc: Exception,
        executor: Principal,
        payment_id: uuid.UUID,
        account_id: uuid.UUID | None,
        approval_id: uuid.UUID | None,
        review_clearance_id: uuid.UUID | None,
        correlation_id: str | None,
    ) -> None:
        if isinstance(exc, SeparationOfDutiesError):
            event_type = "payment.sod.denied"
            outcome = AuditOutcome.DENIED
            details: dict[str, object] = {
                "operation": "execute_payment",
                "rule_code": exc.rule_code,
                "approval_id": approval_id,
                "review_clearance_id": review_clearance_id,
            }
        elif isinstance(exc, ApprovalKeyUnavailableError):
            event_type = "payment.approval.key_untrusted"
            outcome = AuditOutcome.ERROR
            details = {
                "operation": "execute_payment",
                "approval_id": approval_id,
                "review_clearance_id": review_clearance_id,
                "error_type": type(exc).__name__,
            }
        elif isinstance(exc, ApprovalExpiredError):
            event_type = (
                "payment.review.expired"
                if "Gate B" in str(exc) or "Gate A" in str(exc)
                else "payment.approval.expired"
            )
            outcome = AuditOutcome.DENIED
            details = {
                "operation": "execute_payment",
                "approval_id": approval_id,
                "review_clearance_id": review_clearance_id,
                "error_type": type(exc).__name__,
            }
        elif isinstance(exc, ApprovalSignatureError):
            event_type = "payment.approval.verification_failed"
            outcome = AuditOutcome.DENIED
            details = {
                "operation": "execute_payment",
                "approval_id": approval_id,
                "review_clearance_id": review_clearance_id,
                "error_type": type(exc).__name__,
            }
        else:
            event_type = "payment.execution.denied"
            outcome = AuditOutcome.DENIED
            details = {
                "operation": "execute_payment",
                "approval_id": approval_id,
                "review_clearance_id": review_clearance_id,
                "error_type": type(exc).__name__,
            }

        _record_separate_audit_event(
            session,
            AuditEventCreate(
                event_type=event_type,
                outcome=outcome,
                actor_type=executor.principal_type.value,
                actor_id=executor.principal_id,
                correlation_id=correlation_id,
                account_id=account_id,
                payment_id=payment_id,
                details=details,
            ),
        )

    @classmethod
    def _record_tx2_outcome(
        cls,
        session: Session,
        *,
        payment_id: uuid.UUID,
        execution_id: uuid.UUID,
        clearing_account_number: str,
        executor: Principal,
        correlation_id: str | None,
        classification: str,
        failure_code: str,
        failure_reason: str,
    ) -> PaymentExecuteResponse | None:
        """Persist post-rollback ``Tx2`` outcome in a clean separate transaction.

        Returns a ``PaymentExecuteResponse`` if authoritative state reveals that
        ``Tx1`` actually committed before the error occurred (reconcile-first).
        """
        bind = session.get_bind()
        if bind is None:
            logger.warning(
                "Unable to persist Tx2 execution outcome: database bind unavailable.",
                extra={"payment_id": str(payment_id), "execution_id": str(execution_id)},
            )
            return None

        safe_reason = _truncate_reason(failure_reason)
        now = clock.utc_now()
        tx2_factory = sessionmaker(bind=bind, autoflush=False, expire_on_commit=False)
        try:
            with tx2_factory() as tx2:
                graph = cls._lock_execution_graph(
                    tx2,
                    payment_id=payment_id,
                    clearing_account_number=clearing_account_number,
                )
                execution = next(
                    (row for row in graph.execution_rows if row.id == execution_id),
                    None,
                )
                if execution is None:
                    return None

                # Reconcile-first: if Tx1 actually committed, return committed result.
                if (
                    graph.payment.status == PaymentStatus.EXECUTED.value
                    and execution.status == PaymentExecutionStatus.SUCCEEDED.value
                    and execution.transaction_id is not None
                ):
                    return cls._build_replay_response(
                        tx2, payment=graph.payment, execution=execution
                    )

                if execution.status != PaymentExecutionStatus.IN_PROGRESS.value:
                    return None

                if classification == "failed_retryable":
                    execution.status = PaymentExecutionStatus.FAILED_RETRYABLE.value
                    execution.failure_code = failure_code[:64]
                    execution.failure_reason = safe_reason
                    execution.completed_at = now
                    execution.updated_at = now
                    AuditService.append_event(
                        tx2,
                        AuditEventCreate(
                            event_type="payment.execution.interrupted",
                            outcome=AuditOutcome.ERROR,
                            actor_type=executor.principal_type.value,
                            actor_id=executor.principal_id,
                            correlation_id=correlation_id,
                            account_id=graph.payment.source_account_id,
                            payment_id=graph.payment.id,
                            attempt_id=execution.id,
                            details={
                                "execution_id": execution.id,
                                "execution_fingerprint": execution.execution_fingerprint,
                                "failure_code": failure_code[:64],
                                "failure_reason": safe_reason,
                                "classification": "failed_retryable",
                            },
                        ),
                    )
                    commit_session(tx2)
                    return None

                if classification == "uncertain":
                    execution.status = PaymentExecutionStatus.UNCERTAIN.value
                    execution.failure_code = failure_code[:64]
                    execution.failure_reason = safe_reason
                    execution.updated_at = now
                    AuditService.append_event(
                        tx2,
                        AuditEventCreate(
                            event_type="payment.execution.uncertain",
                            outcome=AuditOutcome.ERROR,
                            actor_type=executor.principal_type.value,
                            actor_id=executor.principal_id,
                            correlation_id=correlation_id,
                            account_id=graph.payment.source_account_id,
                            payment_id=graph.payment.id,
                            attempt_id=execution.id,
                            details={
                                "execution_id": execution.id,
                                "execution_fingerprint": execution.execution_fingerprint,
                                "failure_code": failure_code[:64],
                                "failure_reason": safe_reason,
                                "classification": "uncertain",
                            },
                        ),
                    )
                    commit_session(tx2)
                    return None

                # classification == "failed_terminal"
                if graph.payment.status == PaymentStatus.APPROVED.value:
                    approval = graph.approval
                    if approval is not None and approval.status == ApprovalStatus.ACTIVE.value:
                        appr_exp = _require_utc(approval.expires_at, label="expires_at")
                        if is_expired(expires_at=appr_exp, evaluated_at=now):
                            approval.status = ApprovalStatus.EXPIRED.value
                            approval.updated_at = now
                        else:
                            approval.status = ApprovalStatus.REVOKED.value
                            approval.revoked_at = now
                            approval.revocation_reason = safe_reason
                            approval.updated_at = now

                    for rc in graph.review_rows:
                        if (
                            rc.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value
                            and rc.status == ReviewClearanceStatus.CLEARED.value
                        ):
                            rc_exp = _require_utc(rc.expires_at, label="expires_at")
                            if is_expired(expires_at=rc_exp, evaluated_at=now):
                                rc.status = ReviewClearanceStatus.EXPIRED.value
                                rc.updated_at = now
                            else:
                                rc.status = ReviewClearanceStatus.INVALIDATED.value
                                rc.invalidated_at = now
                                rc.invalidation_reason = safe_reason
                                rc.updated_at = now

                    if (
                        graph.reservation is not None
                        and graph.reservation.status == PaymentReservationStatus.ACTIVE.value
                    ):
                        ReservationService.release_reservation(
                            tx2,
                            payment_id=graph.payment.id,
                            actor=ActorContext.system(
                                actor_id=_GATEWAY_ACTOR_ID,
                                correlation_id=correlation_id,
                            ),
                        )

                    graph.payment.status = PaymentStatus.FAILED.value
                    graph.payment.failure_reason = safe_reason
                    graph.payment.updated_at = now

                execution.status = PaymentExecutionStatus.FAILED_TERMINAL.value
                execution.failure_code = failure_code[:64]
                execution.failure_reason = safe_reason
                execution.completed_at = now
                execution.updated_at = now
                flush_session(tx2)

                AuditService.append_event(
                    tx2,
                    AuditEventCreate(
                        event_type="payment.execution_failed",
                        outcome=AuditOutcome.ERROR,
                        actor_type=executor.principal_type.value,
                        actor_id=executor.principal_id,
                        correlation_id=correlation_id,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        attempt_id=execution.id,
                        details={
                            "execution_id": execution.id,
                            "execution_fingerprint": execution.execution_fingerprint,
                            "failure_code": failure_code[:64],
                            "failure_reason": safe_reason,
                            "classification": "failed_terminal",
                        },
                    ),
                )
                commit_session(tx2)
                return None
        except Exception:
            logger.warning(
                "Failed to persist Tx2 execution outcome.",
                extra={"payment_id": str(payment_id), "execution_id": str(execution_id)},
            )
            return None

    @classmethod
    def execute_payment(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentExecuteRequest,
        principal: Principal,
        *,
        approval_keyring: ApprovalKeyring | None,
        clearing_account_number: str = DEFAULT_CLEARING_ACCOUNT_NUMBER,
        policy_config: PolicyConfiguration | None = None,
        policy_config_status: str = "configured",
        correlation_id: str | None = None,
    ) -> PaymentExecuteResponse:
        """Execute an ``approved`` and Gate-B-cleared payment exactly once (Tx0 -> Tx1)."""
        executor = _require_executor_principal(principal)
        resolved_corr = _normalize_correlation_id(correlation_id)

        # Pre-flight existence + non-enumerating account scope check.
        payment_snapshot = session.get(Payment, payment_id)
        if payment_snapshot is None:
            raise NotFoundError(_PAYMENT_UNAVAILABLE_MESSAGE)
        if payment_snapshot.source_account_id not in executor.authorized_account_ids:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.execution.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=executor.principal_type.value,
                    actor_id=executor.principal_id,
                    correlation_id=resolved_corr,
                    account_id=None,
                    payment_id=payment_id,
                    details={
                        "operation": "execute_payment",
                        "reason_code": "SOURCE_ACCOUNT_NOT_ACCESSIBLE",
                    },
                ),
            )
            raise NotFoundError(_PAYMENT_UNAVAILABLE_MESSAGE)

        # Pre-flight idempotency key lookup across all payments (blocks cross-payment reuse).
        existing_for_key = list(
            session.scalars(
                select(PaymentExecution)
                .where(
                    PaymentExecution.execution_idempotency_key
                    == data.execution_idempotency_key
                )
                .order_by(PaymentExecution.attempt_number.asc(), PaymentExecution.id.asc())
            ).all()
        )
        if existing_for_key:
            latest_for_key = existing_for_key[-1]
            if (
                latest_for_key.payment_id != payment_id
                or latest_for_key.executor_type != executor.principal_type.value
                or latest_for_key.executor_id != executor.principal_id
            ):
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.execution.idempotency_conflict",
                        outcome=AuditOutcome.DENIED,
                        actor_type=executor.principal_type.value,
                        actor_id=executor.principal_id,
                        correlation_id=resolved_corr,
                        account_id=payment_snapshot.source_account_id,
                        payment_id=payment_id,
                        details={
                            "operation": "execute_payment",
                            "execution_idempotency_key": data.execution_idempotency_key,
                            "reason_code": "IDEMPOTENCY_KEY_REUSED_DIFFERENT_REQUEST",
                        },
                    ),
                )
                raise IdempotencyConflictError(
                    "execution_idempotency_key has already been used for a different execution request."
                )
            if latest_for_key.status == PaymentExecutionStatus.SUCCEEDED.value:
                return cls._build_replay_response(
                    session,
                    payment=payment_snapshot,
                    execution=latest_for_key,
                )
            if latest_for_key.status == PaymentExecutionStatus.IN_PROGRESS.value:
                raise ConflictError(
                    "An execution attempt for this payment is already in progress; reconciliation is required."
                )
            if latest_for_key.status == PaymentExecutionStatus.UNCERTAIN.value:
                raise ConflictError(
                    "Execution outcome is uncertain; reconciliation is required before retrying."
                )
            if latest_for_key.status == PaymentExecutionStatus.FAILED_TERMINAL.value:
                raise ConflictError(
                    "Payment execution previously failed terminally; a new payment proposal is required."
                )

        # ---- Tx0: Persist Execution Intent (no financial/payment/approval mutations) ----
        tx0_started_at = clock.utc_now()
        try:
            graph = cls._lock_execution_graph(
                session,
                payment_id=payment_id,
                clearing_account_number=clearing_account_number,
            )
        except Exception:
            session.rollback()
            raise

        # Re-check idempotency key and active execution rows under canonical lock.
        same_key_rows = list(
            session.scalars(
                select(PaymentExecution)
                .where(
                    PaymentExecution.execution_idempotency_key
                    == data.execution_idempotency_key
                )
                .order_by(PaymentExecution.attempt_number.asc(), PaymentExecution.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )
        if same_key_rows:
            latest_key_row = same_key_rows[-1]
            if (
                latest_key_row.payment_id != graph.payment.id
                or latest_key_row.executor_type != executor.principal_type.value
                or latest_key_row.executor_id != executor.principal_id
            ):
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.execution.idempotency_conflict",
                        outcome=AuditOutcome.DENIED,
                        actor_type=executor.principal_type.value,
                        actor_id=executor.principal_id,
                        correlation_id=resolved_corr,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        details={
                            "operation": "execute_payment",
                            "execution_idempotency_key": data.execution_idempotency_key,
                            "reason_code": "IDEMPOTENCY_KEY_REUSED_DIFFERENT_REQUEST",
                        },
                    ),
                )
                raise IdempotencyConflictError(
                    "execution_idempotency_key has already been used for a different execution request."
                )
            if latest_key_row.status == PaymentExecutionStatus.SUCCEEDED.value:
                return cls._build_replay_response(
                    session,
                    payment=graph.payment,
                    execution=latest_key_row,
                )
            if latest_key_row.status == PaymentExecutionStatus.IN_PROGRESS.value:
                raise ConflictError(
                    "An execution attempt for this payment is already in progress; reconciliation is required."
                )
            if latest_key_row.status == PaymentExecutionStatus.UNCERTAIN.value:
                raise ConflictError(
                    "Execution outcome is uncertain; reconciliation is required before retrying."
                )
            if latest_key_row.status == PaymentExecutionStatus.FAILED_TERMINAL.value:
                raise ConflictError(
                    "Payment execution previously failed terminally; a new payment proposal is required."
                )

        # Check conflicting executions on the same payment with a DIFFERENT idempotency key.
        for existing_exec in graph.execution_rows:
            if existing_exec.execution_idempotency_key == data.execution_idempotency_key:
                continue
            if existing_exec.status == PaymentExecutionStatus.SUCCEEDED.value:
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.execution.denied",
                        outcome=AuditOutcome.DENIED,
                        actor_type=executor.principal_type.value,
                        actor_id=executor.principal_id,
                        correlation_id=resolved_corr,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        details={
                            "operation": "execute_payment",
                            "reason_code": "PAYMENT_ALREADY_EXECUTED",
                            "existing_execution_id": existing_exec.id,
                        },
                    ),
                )
                raise ConflictError("Payment has already been executed.")
            if existing_exec.status == PaymentExecutionStatus.IN_PROGRESS.value:
                raise ConflictError(
                    "An execution attempt for this payment is already in progress."
                )
            if existing_exec.status == PaymentExecutionStatus.UNCERTAIN.value:
                raise ConflictError(
                    "Execution outcome is uncertain; reconciliation is required before retrying."
                )
            if existing_exec.status == PaymentExecutionStatus.FAILED_TERMINAL.value:
                raise ConflictError(
                    "Payment execution previously failed terminally; a new payment proposal is required."
                )

        # Verify ALL execution preconditions before committing Tx0 intent.
        pre_payment_id = graph.payment.id
        pre_account_id = graph.payment.source_account_id
        pre_approval_id = graph.approval.id if graph.approval is not None else None
        pre_gate_b_id = (
            next(
                (
                    rc.id
                    for rc in graph.review_rows
                    if rc.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value
                    and rc.status == ReviewClearanceStatus.CLEARED.value
                ),
                None,
            )
        )
        try:
            verified = cls._verify_execution_preconditions(
                session,
                graph=graph,
                executor=executor,
                approval_keyring=approval_keyring,
                policy_config=policy_config,
                policy_config_status=policy_config_status,
                evaluated_at=tx0_started_at,
            )
        except Exception as exc:
            cls._record_pre_tx0_denial(
                session,
                exc=exc,
                executor=executor,
                payment_id=pre_payment_id,
                account_id=pre_account_id,
                approval_id=pre_approval_id,
                review_clearance_id=pre_gate_b_id,
                correlation_id=resolved_corr,
            )
            raise

        # If retrying after failed_retryable with the same key, require identical fingerprint.
        next_attempt_number = 1
        if same_key_rows:
            if any(
                row.execution_fingerprint != verified.execution_fingerprint
                for row in same_key_rows
            ):
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.execution.idempotency_conflict",
                        outcome=AuditOutcome.DENIED,
                        actor_type=executor.principal_type.value,
                        actor_id=executor.principal_id,
                        correlation_id=resolved_corr,
                        account_id=pre_account_id,
                        payment_id=pre_payment_id,
                        details={
                            "operation": "execute_payment",
                            "execution_idempotency_key": data.execution_idempotency_key,
                            "reason_code": "IDEMPOTENCY_FINGERPRINT_MISMATCH",
                        },
                    ),
                )
                raise IdempotencyConflictError(
                    "execution_idempotency_key conflicts with a different execution fingerprint."
                )
            next_attempt_number = max(row.attempt_number for row in same_key_rows) + 1

        exec_id = uuid.uuid4()
        try:
            started_audit = AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.execution.started",
                    outcome=AuditOutcome.INFO,
                    actor_type=executor.principal_type.value,
                    actor_id=executor.principal_id,
                    correlation_id=resolved_corr,
                    account_id=graph.payment.source_account_id,
                    payment_id=graph.payment.id,
                    attempt_id=exec_id,
                    details={
                        "payment_reference": graph.payment.payment_reference,
                        "execution_id": exec_id,
                        "execution_idempotency_key": data.execution_idempotency_key,
                        "attempt_number": next_attempt_number,
                        "execution_fingerprint": verified.execution_fingerprint,
                        "approval_id": verified.approval.id,
                        "review_clearance_id": verified.gate_b_review.id,
                    },
                ),
            )
            execution = PaymentExecution(
                id=exec_id,
                payment_id=graph.payment.id,
                approval_id=verified.approval.id,
                review_clearance_id=verified.gate_b_review.id,
                execution_idempotency_key=data.execution_idempotency_key,
                attempt_number=next_attempt_number,
                execution_fingerprint=verified.execution_fingerprint,
                transaction_id=None,
                executor_type=executor.principal_type.value,
                executor_id=executor.principal_id,
                status=PaymentExecutionStatus.IN_PROGRESS.value,
                failure_code=None,
                failure_reason=None,
                started_at=tx0_started_at,
                updated_at=tx0_started_at,
                completed_at=None,
                reconciled_at=None,
                reconciled_by=None,
                audit_event_id=started_audit.id,
            )
            session.add(execution)
            flush_session(
                session,
                conflict_message="Payment execution conflicts with an active or completed execution.",
                validation_message="Payment execution intent violates domain constraints.",
            )
            commit_session(
                session,
                conflict_message="Payment execution conflicts with an active or completed execution.",
                validation_message="Payment execution intent violates domain constraints.",
            )
        except Exception:
            session.rollback()
            raise

        # ---- Tx1: Single Atomic Financial Posting ----
        tx1_now = clock.utc_now()
        try:
            graph1 = cls._lock_execution_graph(
                session,
                payment_id=payment_id,
                clearing_account_number=clearing_account_number,
            )
            exec1 = next(
                (row for row in graph1.execution_rows if row.id == exec_id),
                None,
            )
            if exec1 is None or exec1.status != PaymentExecutionStatus.IN_PROGRESS.value:
                raise ConflictError("Execution intent row is no longer in 'in_progress' status.")

            verified1 = cls._verify_execution_preconditions(
                session,
                graph=graph1,
                executor=executor,
                approval_keyring=approval_keyring,
                policy_config=policy_config,
                policy_config_status=policy_config_status,
                evaluated_at=tx1_now,
            )
            if verified1.execution_fingerprint != exec1.execution_fingerprint:
                raise ConflictError(
                    "Live execution fingerprint drifted from persisted execution intent."
                )

            # Flush double-entry posting WITHOUT committing (caller-owned Tx1 boundary).
            tx = LedgerService.post_simulated_payout_flush_only(
                session,
                idempotency_key=exec1.execution_idempotency_key,
                source_account=graph1.source_account,
                destination_account=graph1.clearing_account,
                amount_minor=graph1.payment.amount_minor,
                currency=graph1.payment.currency,
                description=graph1.payment.purpose
                or f"Simulated payout for {graph1.payment.payment_reference}",
                initiated_by=executor.principal_id,
                request_fingerprint=exec1.execution_fingerprint,
                attempt_id=exec1.id,
                posted_at=tx1_now,
            )

            # Transition all linked lifecycle records atomically inside Tx1.
            graph1.payment.status = PaymentStatus.EXECUTED.value
            graph1.payment.transaction_id = tx.id
            graph1.payment.executed_at = tx1_now
            graph1.payment.updated_at = tx1_now

            graph1.invoice.status = InvoiceStatus.PAID.value
            graph1.invoice.updated_at = tx1_now

            ReservationService.consume_reservation(
                session,
                payment_id=graph1.payment.id,
                actor=ActorContext.system(
                    actor_id=_GATEWAY_ACTOR_ID,
                    correlation_id=resolved_corr,
                ),
            )

            verified1.approval.status = ApprovalStatus.CONSUMED.value
            verified1.approval.consumed_at = tx1_now
            verified1.approval.updated_at = tx1_now

            verified1.gate_b_review.status = ReviewClearanceStatus.CONSUMED.value
            verified1.gate_b_review.consumed_at = tx1_now
            verified1.gate_b_review.updated_at = tx1_now

            exec1.status = PaymentExecutionStatus.SUCCEEDED.value
            exec1.transaction_id = tx.id
            exec1.completed_at = tx1_now
            exec1.updated_at = tx1_now

            flush_session(
                session,
                conflict_message="Payment execution conflicts with existing execution or ledger records.",
                validation_message="Payment execution violates domain constraints.",
            )

            exec_audit = AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.executed",
                    outcome=AuditOutcome.ALLOWED,
                    actor_type=executor.principal_type.value,
                    actor_id=executor.principal_id,
                    correlation_id=resolved_corr,
                    account_id=graph1.source_account.id,
                    transaction_id=tx.id,
                    payment_id=graph1.payment.id,
                    attempt_id=exec1.id,
                    details={
                        "payment_reference": graph1.payment.payment_reference,
                        "execution_id": exec1.id,
                        "execution_idempotency_key": exec1.execution_idempotency_key,
                        "attempt_number": exec1.attempt_number,
                        "execution_fingerprint": exec1.execution_fingerprint,
                        "transaction_id": tx.id,
                        "transaction_reference": tx.reference_code,
                        "approval_id": verified1.approval.id,
                        "review_clearance_id": verified1.gate_b_review.id,
                        "gate_a_review_id": (
                            verified1.gate_a_review.id
                            if verified1.gate_a_review is not None
                            else None
                        ),
                        "source_account_id": graph1.source_account.id,
                        "destination_account_id": graph1.clearing_account.id,
                        "amount_minor": graph1.payment.amount_minor,
                        "currency": graph1.payment.currency,
                        "replayed": False,
                        "executed_at": tx1_now,
                        "from_status": PaymentStatus.APPROVED.value,
                        "to_status": PaymentStatus.EXECUTED.value,
                    },
                ),
            )
            exec1.audit_event_id = exec_audit.id

            # Single atomic COMMIT for Tx1 (triggers deferred 0006/0009/0011/0015 checks).
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            sqlstate = _extract_pg_sqlstate(exc)
            if sqlstate in _TRANSIENT_PG_SQLSTATES:
                cls._record_tx2_outcome(
                    session,
                    payment_id=payment_id,
                    execution_id=exec_id,
                    clearing_account_number=clearing_account_number,
                    executor=executor,
                    correlation_id=resolved_corr,
                    classification="failed_retryable",
                    failure_code=f"PG_{sqlstate}",
                    failure_reason="Transient database conflict interrupted execution before commit.",
                )
                raise map_sqlalchemy_error(exc) from None

            mapped = map_sqlalchemy_error(
                exc,
                conflict_message="Payment execution conflicts with existing records.",
                validation_message="Payment execution violated database integrity constraints.",
            )
            if isinstance(mapped, PersistenceError):
                reconciled = cls._record_tx2_outcome(
                    session,
                    payment_id=payment_id,
                    execution_id=exec_id,
                    clearing_account_number=clearing_account_number,
                    executor=executor,
                    correlation_id=resolved_corr,
                    classification="uncertain",
                    failure_code="COMMIT_UNCERTAIN",
                    failure_reason="Database error during execution commit; outcome requires reconciliation.",
                )
                if reconciled is not None:
                    return reconciled
                raise mapped from None

            cls._record_tx2_outcome(
                session,
                payment_id=payment_id,
                execution_id=exec_id,
                clearing_account_number=clearing_account_number,
                executor=executor,
                correlation_id=resolved_corr,
                classification="failed_terminal",
                failure_code=type(mapped).__name__,
                failure_reason=str(mapped),
            )
            raise mapped from None
        except ApprovalKeyUnavailableError as exc:
            session.rollback()
            cls._record_tx2_outcome(
                session,
                payment_id=payment_id,
                execution_id=exec_id,
                clearing_account_number=clearing_account_number,
                executor=executor,
                correlation_id=resolved_corr,
                classification="failed_retryable",
                failure_code=type(exc).__name__,
                failure_reason=str(exc),
            )
            raise
        except (
            ApprovalExpiredError,
            ApprovalSignatureError,
            ConflictError,
            InvalidStateTransitionError,
            LedgerIntegrityError,
            SeparationOfDutiesError,
            ValidationDomainError,
        ) as exc:
            session.rollback()
            cls._record_tx2_outcome(
                session,
                payment_id=payment_id,
                execution_id=exec_id,
                clearing_account_number=clearing_account_number,
                executor=executor,
                correlation_id=resolved_corr,
                classification="failed_terminal",
                failure_code=type(exc).__name__,
                failure_reason=str(exc),
            )
            raise
        except Exception:
            session.rollback()
            reconciled = cls._record_tx2_outcome(
                session,
                payment_id=payment_id,
                execution_id=exec_id,
                clearing_account_number=clearing_account_number,
                executor=executor,
                correlation_id=resolved_corr,
                classification="uncertain",
                failure_code="UNEXPECTED_EXECUTION_ERROR",
                failure_reason="Unexpected error during execution; outcome requires reconciliation.",
            )
            if reconciled is not None:
                return reconciled
            raise

        return PaymentExecuteResponse(
            payment_id=graph1.payment.id,
            payment_reference=graph1.payment.payment_reference,
            payment_status=PaymentStatus(graph1.payment.status),
            invoice_status=InvoiceStatus(graph1.invoice.status),
            approval_id=verified1.approval.id,
            approval_status=ApprovalStatus(verified1.approval.status),
            review_clearance_id=verified1.gate_b_review.id,
            review_clearance_status=ReviewClearanceStatus(verified1.gate_b_review.status),
            transaction_id=tx.id,
            executed_at=_require_utc(tx1_now, label="executed_at"),
            replayed=False,
            execution=_to_execution_read(exec1),
        )
