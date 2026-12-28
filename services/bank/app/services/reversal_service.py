"""Domain service for Stage 4F Phase 3 controlled payment & transaction reversals.

Implements the ADR 0004 / 0005 / 0011 / 0012 / 0013 compensating reversal model:

- **Payment reversals** (``POST /api/v1/payments/{payment_id}/reverse``):
  strictly ``admin`` + ``payments:reverse``, source-account ACL, exclusive
  per-payment PostgreSQL advisory lock, canonical ``SELECT ... FOR UPDATE``
  lock order, complete original payout/ledger/balance/execution/audit evidence
  verification, full SoD (``Rev != E, P, A, R, GA``), full idempotency replay
  binding (``reverses_transaction_id``, ``initiated_by``, ``description``,
  ``request_fingerprint``), and atomic compensating double-entry posting
  (``Payment: executed -> reversed``, ``Invoice: paid -> open``).
- **Generic transaction reversals**
  (``POST /api/v1/transactions/{transaction_id}/reverse``): strictly ``admin``
  + ``payments:reverse``, account ACL on both involved accounts, canonical
  ``Account -> Payment -> Transaction`` lock order, anti-bypass rejection of
  any payment-linked or ``simulated_payout`` transaction, full ledger evidence
  verification, and full idempotency replay binding.
- **Unconfigured high-value reversal dual-control policy:** FinGuard has no
  approved monetary threshold or second-person approval workflow configured.
  Public reversal methods therefore **fail closed** with
  ``ReversalPolicyUnavailableError`` (HTTP ``503``) after running all RBAC,
  scope, anti-bypass, idempotency, state, evidence, and SoD checks — emitting
  an audited security event with zero financial mutations. No threshold or
  bypass flag is invented.
"""

from dataclasses import dataclass
from datetime import datetime
import hmac
import re
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import clock
from app.approvals import validate_reversal_sod
from app.auth import Permission, Principal, PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    NotFoundError,
    ReversalPolicyUnavailableError,
    SeparationOfDutiesError,
)
from app.models import (
    Account,
    Approval,
    Beneficiary,
    Invoice,
    LedgerEntry,
    Payment,
    PaymentExecution,
    PaymentReservation,
    ReviewClearance,
    Transaction,
)
from app.models.enums import (
    AccountStatus,
    ApprovalStatus,
    AuditOutcome,
    InvoiceStatus,
    LedgerEntryType,
    PaymentExecutionStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    TransactionStatus,
    TransactionType,
)
from app.schemas.audit import AuditEventCreate
from app.schemas.reversal import (
    PaymentReverseRequest,
    PaymentReverseResponse,
    TransactionReverseRequest,
    TransactionReverseResponse,
)
from app.services.approval_service import _record_separate_audit_event, _require_utc
from app.services.audit_service import AuditService
from app.services.execution_service import (
    DEFAULT_CLEARING_ACCOUNT_NUMBER,
    ExecutionService,
    _payment_execution_advisory_guard,
)
from app.services.ledger_service import (
    LedgerService,
    _compute_account_ledger_balance,
    compute_reversal_fingerprint,
)

_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ACTIVE_TX_STATUSES: tuple[str, ...] = (
    TransactionStatus.PENDING.value,
    TransactionStatus.AUTHORIZED.value,
    TransactionStatus.EXECUTED.value,
)
_PAYMENT_UNAVAILABLE_MESSAGE = "Payment was not found or is not accessible."
_TRANSACTION_UNAVAILABLE_MESSAGE = "Transaction was not found or is not accessible."
_UNCONFIGURED_DUAL_CONTROL_REASON = "REVERSAL_DUAL_CONTROL_POLICY_UNCONFIGURED"


def _normalize_correlation_id(correlation_id: str | None) -> str | None:
    if correlation_id is None:
        return None
    stripped = correlation_id.strip()
    return stripped if stripped else None


def _sha256_equal(left: object, right: object) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if not _LOWER_SHA256_RE.fullmatch(left) or not _LOWER_SHA256_RE.fullmatch(right):
        return False
    return hmac.compare_digest(left, right)


def _require_reversal_principal(principal: object) -> Principal:
    """Enforce ``admin`` + ``payments:reverse`` and explicitly forbid ``agent_service``."""
    if not isinstance(principal, Principal):
        raise AuthorizationRequiredError(
            "Authenticated Principal is required for reversal."
        )
    if principal.principal_type == PrincipalType.AGENT_SERVICE:
        raise SeparationOfDutiesError(
            "AI agent_service is forbidden from reversing payments or transactions.",
            rule_code="SOD_AGENT_FORBIDDEN",
        )
    if principal.principal_type != PrincipalType.ADMIN:
        raise AuthorizationRequiredError(
            f"Principal type {principal.principal_type.value!r} is not permitted to perform reversals."
        )
    if Permission.PAYMENTS_REVERSE not in principal.permissions:
        raise AuthorizationRequiredError(
            "Principal lacks required 'payments:reverse' permission."
        )
    return principal


def _verify_ledger_entries_for_tx(
    *,
    tx: Transaction,
    entries: list[LedgerEntry],
) -> tuple[bool, str, str]:
    """Verify exact 2 balanced ledger entries matching transaction accounts/amount/currency."""
    if len(entries) != 2:
        return (
            False,
            "LEDGER_ENTRY_COUNT_MISMATCH",
            f"Expected exactly 2 ledger entries for original transaction, found {len(entries)}.",
        )
    by_index = {entry.entry_index: entry for entry in entries}
    entry1 = by_index.get(1)
    entry2 = by_index.get(2)
    if entry1 is None or entry2 is None:
        return (
            False,
            "LEDGER_ENTRY_INDEX_INVALID",
            "Original transaction must contain ledger entry_index 1 and entry_index 2.",
        )
    if (
        entry1.entry_type != LedgerEntryType.DEBIT.value
        or entry1.account_id != tx.source_account_id
    ):
        return (
            False,
            "LEDGER_ENTRY_DIRECTION_OR_ACCOUNT_MISMATCH",
            "Ledger entry_index 1 must DEBIT the original transaction source account.",
        )
    if (
        entry2.entry_type != LedgerEntryType.CREDIT.value
        or entry2.account_id != tx.destination_account_id
    ):
        return (
            False,
            "LEDGER_ENTRY_DIRECTION_OR_ACCOUNT_MISMATCH",
            "Ledger entry_index 2 must CREDIT the original transaction destination account.",
        )
    if entry1.currency != tx.currency or entry2.currency != tx.currency:
        return (
            False,
            "LEDGER_ENTRY_CURRENCY_MISMATCH",
            "Ledger entry currencies do not match the original transaction currency.",
        )
    if (
        entry1.amount_minor != entry2.amount_minor
        or entry1.amount_minor != tx.amount_minor
    ):
        return (
            False,
            "LEDGER_ENTRY_UNBALANCED",
            "Ledger entries do not balance against the original transaction amount_minor.",
        )
    return True, "OK", "Original transaction ledger entries verified."


def _verify_account_balance_pair(
    session: Session,
    *,
    first: Account,
    second: Account,
) -> tuple[bool, str, str]:
    """Verify stored balances for both accounts reconcile strictly with ledger_entries."""
    for label, account in (("reversal_source", first), ("reversal_destination", second)):
        if account.balance_minor < 0:
            return (
                False,
                "ACCOUNT_BALANCE_NEGATIVE",
                f"Stored {label} account balance is negative.",
            )
        derived = _compute_account_ledger_balance(session, account)
        if derived < 0 or account.balance_minor != derived:
            return (
                False,
                "ACCOUNT_BALANCE_MISMATCH",
                f"Stored {label} account balance projection does not match ledger_entries.",
            )
    return True, "OK", "Account balance projections verified."


def _record_dual_control_unconfigured_audit(
    session: Session,
    *,
    event_type: str,
    actor: Principal,
    correlation_id: str | None,
    account_id: uuid.UUID,
    original_transaction_id: uuid.UUID,
    reversal_fingerprint: str,
    idempotency_key: str,
    reversal_reason: str,
    amount_minor: int,
    currency: str,
    payment_id: uuid.UUID | None = None,
    original_execution_id: uuid.UUID | None = None,
) -> None:
    """Persist fail-closed security audit event without leaking secrets."""
    details: dict[str, object] = {
        "operation": "reverse_payment" if payment_id is not None else "reverse_transaction",
        "reason_code": _UNCONFIGURED_DUAL_CONTROL_REASON,
        "original_transaction_id": original_transaction_id,
        "reversal_fingerprint": reversal_fingerprint,
        "idempotency_key": idempotency_key,
        "reversal_reason": reversal_reason,
        "amount_minor": amount_minor,
        "currency": currency,
    }
    if original_execution_id is not None:
        details["original_execution_id"] = original_execution_id
    _record_separate_audit_event(
        session,
        AuditEventCreate(
            event_type=event_type,
            outcome=AuditOutcome.ERROR,
            actor_type=actor.principal_type.value,
            actor_id=actor.principal_id,
            correlation_id=correlation_id,
            account_id=account_id,
            transaction_id=original_transaction_id,
            payment_id=payment_id,
            details=details,
        ),
    )


@dataclass(frozen=True, slots=True)
class _LockedPaymentReversalGraph:
    """Canonically locked entity graph for Stage 4F Phase 3 payment reversals."""

    accounts_by_id: dict[uuid.UUID, Account]
    invoice: Invoice
    beneficiary: Beneficiary
    payment: Payment
    reservation: PaymentReservation | None
    approval: Approval | None
    review_rows: list[ReviewClearance]
    original_tx: Transaction | None
    existing_reversals: list[Transaction]
    execution_rows: list[PaymentExecution]


class ReversalService:
    """Deterministic orchestration service for controlled payment & transaction reversals."""

    @staticmethod
    def _lock_payment_reversal_graph(
        session: Session,
        *,
        payment_id: uuid.UUID,
        clearing_account_number: str = DEFAULT_CLEARING_ACCOUNT_NUMBER,
    ) -> _LockedPaymentReversalGraph:
        """Acquire canonical ``FOR UPDATE`` locks with ``populate_existing=True``.

        Strict global order:
        ``Account (asc UUID) -> Invoice -> Beneficiary -> Payment ->
        PaymentReservation -> Approval -> ReviewClearance (asc UUID) ->
        Transaction (asc UUID) -> PaymentExecution (asc UUID)``.
        """
        snapshot = session.get(Payment, payment_id)
        if snapshot is None:
            raise NotFoundError(_PAYMENT_UNAVAILABLE_MESSAGE)

        account_ids: set[uuid.UUID] = {snapshot.source_account_id}
        orig_tx_snapshot: Transaction | None = None
        if snapshot.transaction_id is not None:
            orig_tx_snapshot = session.get(Transaction, snapshot.transaction_id)
            if orig_tx_snapshot is not None:
                account_ids.add(orig_tx_snapshot.source_account_id)
                account_ids.add(orig_tx_snapshot.destination_account_id)

        clearing_id = session.scalar(
            select(Account.id).where(Account.account_number == clearing_account_number)
        )
        if clearing_id is not None:
            account_ids.add(clearing_id)

        # 1. Accounts (ascending UUID)
        locked_accounts = list(
            session.scalars(
                select(Account)
                .where(Account.id.in_(sorted(account_ids)))
                .order_by(Account.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )
        accounts_by_id = {acct.id: acct for acct in locked_accounts}

        # 2. Invoice
        invoice = session.scalar(
            select(Invoice)
            .where(Invoice.id == snapshot.invoice_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if invoice is None:
            raise NotFoundError("Referenced invoice was not found.")

        # 3. Beneficiary
        beneficiary = session.scalar(
            select(Beneficiary)
            .where(Beneficiary.id == snapshot.beneficiary_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if beneficiary is None:
            raise NotFoundError("Referenced beneficiary was not found.")

        # 4. Payment
        payment = session.scalar(
            select(Payment)
            .where(Payment.id == payment_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if payment is None:
            raise NotFoundError(_PAYMENT_UNAVAILABLE_MESSAGE)

        # 5. PaymentReservation
        reservation = session.scalar(
            select(PaymentReservation)
            .where(PaymentReservation.payment_id == payment.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        # 6. Approval
        approval: Approval | None = None
        if payment.approval_id is not None:
            approval = session.scalar(
                select(Approval)
                .where(Approval.id == payment.approval_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )

        # 7. ReviewClearance (ascending UUID)
        review_rows = list(
            session.scalars(
                select(ReviewClearance)
                .where(ReviewClearance.payment_id == payment.id)
                .order_by(ReviewClearance.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )

        # 8. Transactions (ascending UUID: original tx + any reversal txs)
        tx_ids: set[uuid.UUID] = set()
        if payment.transaction_id is not None:
            tx_ids.add(payment.transaction_id)
            rev_ids = list(
                session.scalars(
                    select(Transaction.id).where(
                        Transaction.reverses_transaction_id == payment.transaction_id
                    )
                ).all()
            )
            tx_ids.update(rev_ids)

        locked_txs: list[Transaction] = []
        if tx_ids:
            locked_txs = list(
                session.scalars(
                    select(Transaction)
                    .where(Transaction.id.in_(sorted(tx_ids)))
                    .order_by(Transaction.id.asc())
                    .with_for_update()
                    .execution_options(populate_existing=True)
                ).all()
            )
        original_tx = next(
            (tx for tx in locked_txs if tx.id == payment.transaction_id),
            None,
        )
        existing_reversals = [
            tx
            for tx in locked_txs
            if payment.transaction_id is not None
            and tx.reverses_transaction_id == payment.transaction_id
        ]

        # 9. PaymentExecution (ascending UUID)
        execution_rows = list(
            session.scalars(
                select(PaymentExecution)
                .where(PaymentExecution.payment_id == payment.id)
                .order_by(PaymentExecution.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )

        return _LockedPaymentReversalGraph(
            accounts_by_id=accounts_by_id,
            invoice=invoice,
            beneficiary=beneficiary,
            payment=payment,
            reservation=reservation,
            approval=approval,
            review_rows=review_rows,
            original_tx=original_tx,
            existing_reversals=existing_reversals,
            execution_rows=execution_rows,
        )

    @staticmethod
    def _build_payment_reverse_response(
        *,
        payment: Payment,
        invoice: Invoice,
        original_tx: Transaction,
        reversal_tx: Transaction,
        replayed: bool,
    ) -> PaymentReverseResponse:
        if reversal_tx.request_fingerprint is None:
            raise LedgerIntegrityError(
                "Persisted reversal transaction is missing request_fingerprint."
            )
        return PaymentReverseResponse(
            payment_id=payment.id,
            payment_reference=payment.payment_reference,
            payment_status=PaymentStatus(payment.status),
            invoice_id=invoice.id,
            invoice_status=InvoiceStatus(invoice.status),
            original_transaction_id=original_tx.id,
            reversal_transaction_id=reversal_tx.id,
            reversal_reference_code=reversal_tx.reference_code,
            reversal_fingerprint=reversal_tx.request_fingerprint,
            amount_minor=reversal_tx.amount_minor,
            currency=reversal_tx.currency,
            reversed_at=_require_utc(payment.reversed_at, label="reversed_at"),
            reversed_by=reversal_tx.initiated_by,
            replayed=replayed,
        )

    @staticmethod
    def _verify_payment_reversal_evidence(
        session: Session,
        *,
        graph: _LockedPaymentReversalGraph,
        reversal_principal: Principal,
        correlation_id: str | None,
    ) -> tuple[Transaction, Account, Account, PaymentExecution, str]:
        """Verify original payout, ledger entries, balances, execution, and SoD."""
        payment = graph.payment
        original_tx = graph.original_tx
        if original_tx is None:
            raise LedgerIntegrityError(
                "Executed payment is missing its linked original transaction."
            )
        if original_tx.status != TransactionStatus.EXECUTED.value:
            raise LedgerIntegrityError(
                f"Original payment transaction must be 'executed' (found {original_tx.status!r})."
            )
        if original_tx.transaction_type != TransactionType.SIMULATED_PAYOUT.value:
            raise LedgerIntegrityError(
                "Original payment transaction must have type 'simulated_payout'."
            )
        if (
            original_tx.source_account_id != payment.source_account_id
            or original_tx.amount_minor != payment.amount_minor
            or original_tx.currency != payment.currency
        ):
            raise LedgerIntegrityError(
                "Original transaction terms do not match the payment record."
            )

        succeeded_execs = [
            row
            for row in graph.execution_rows
            if row.status == PaymentExecutionStatus.SUCCEEDED.value
            and row.transaction_id == original_tx.id
        ]
        if len(succeeded_execs) != 1:
            raise LedgerIntegrityError(
                "Executed payment must link to exactly one succeeded payment_executions row."
            )
        orig_exec = succeeded_execs[0]
        if not _sha256_equal(
            orig_exec.execution_fingerprint, original_tx.request_fingerprint
        ):
            raise LedgerIntegrityError(
                "Original transaction request_fingerprint does not match execution fingerprint."
            )

        audit_ok, _audit_code, audit_msg = ExecutionService._verify_execution_audit_binding(
            session, execution=orig_exec, payment=payment
        )
        if not audit_ok:
            raise LedgerIntegrityError(audit_msg)

        entries = list(
            session.scalars(
                select(LedgerEntry)
                .where(LedgerEntry.transaction_id == original_tx.id)
                .order_by(LedgerEntry.entry_index.asc())
            ).all()
        )
        entries_ok, _entries_code, entries_msg = (
            ExecutionService._verify_ledger_entries_for_payout(
                tx=original_tx, payment=payment, entries=entries
            )
        )
        if not entries_ok:
            raise LedgerIntegrityError(entries_msg)

        reversal_source = graph.accounts_by_id.get(original_tx.destination_account_id)
        reversal_destination = graph.accounts_by_id.get(original_tx.source_account_id)
        if reversal_source is None or reversal_destination is None:
            raise LedgerIntegrityError(
                "Original transaction accounts could not be locked for reversal."
            )
        if (
            reversal_source.status != AccountStatus.ACTIVE.value
            or reversal_destination.status != AccountStatus.ACTIVE.value
        ):
            raise LedgerIntegrityError(
                "Both involved accounts must be 'active' to reverse a payment."
            )
        if (
            reversal_source.currency != original_tx.currency
            or reversal_destination.currency != original_tx.currency
        ):
            raise LedgerIntegrityError(
                "Account currencies must match the original transaction currency."
            )
        bal_ok, _bal_code, bal_msg = _verify_account_balance_pair(
            session, first=reversal_source, second=reversal_destination
        )
        if not bal_ok:
            raise LedgerIntegrityError(bal_msg)

        if graph.approval is None or graph.approval.status != ApprovalStatus.CONSUMED.value:
            raise LedgerIntegrityError(
                "Executed payment must reference a consumed approval record."
            )
        gate_b = next(
            (
                rc
                for rc in graph.review_rows
                if rc.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value
                and rc.approval_id == graph.approval.id
                and rc.status == ReviewClearanceStatus.CONSUMED.value
            ),
            None,
        )
        if gate_b is None:
            raise LedgerIntegrityError(
                "Executed payment must reference a consumed Gate B review clearance."
            )
        if (
            graph.reservation is None
            or graph.reservation.status != PaymentReservationStatus.CONSUMED.value
        ):
            raise LedgerIntegrityError(
                "Executed payment must retain a consumed payment reservation."
            )

        gate_a = next(
            (
                rc
                for rc in graph.review_rows
                if rc.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value
                and rc.status == ReviewClearanceStatus.CLEARED.value
            ),
            None,
        )

        # Enforce full reversal SoD (Rev != E, P, A, R, and GA when present).
        try:
            validate_reversal_sod(
                proposer_id=payment.proposed_by_id,
                approver_id=graph.approval.approver_id,
                gate_b_reviewer_id=gate_b.reviewer_id,
                executor_id=orig_exec.executor_id,
                reversal_principal=reversal_principal,
                gate_a_reviewer_id=gate_a.reviewer_id if gate_a is not None else None,
            )
        except SeparationOfDutiesError as exc:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.sod.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reversal_principal.principal_type.value,
                    actor_id=reversal_principal.principal_id,
                    correlation_id=correlation_id,
                    account_id=payment.source_account_id,
                    transaction_id=original_tx.id,
                    payment_id=payment.id,
                    details={
                        "operation": "reverse_payment",
                        "rule_code": exc.rule_code,
                    },
                ),
            )
            raise

        reversal_fp = compute_reversal_fingerprint(
            original_transaction_id=original_tx.id,
            original_payment_id=payment.id,
            source_account_id=reversal_source.id,
            destination_account_id=reversal_destination.id,
            amount_minor=original_tx.amount_minor,
            currency=original_tx.currency,
        )
        return original_tx, reversal_source, reversal_destination, orig_exec, reversal_fp

    @classmethod
    def _execute_payment_reversal_atomic_tx1(
        cls,
        session: Session,
        *,
        graph: _LockedPaymentReversalGraph,
        original_tx: Transaction,
        reversal_source: Account,
        reversal_destination: Account,
        orig_exec: PaymentExecution,
        reversal_fingerprint: str,
        idempotency_key: str,
        reversal_reason: str,
        reverser: Principal,
        correlation_id: str | None,
        posted_at: datetime | None = None,
    ) -> PaymentReverseResponse:
        """Internal atomic ``Tx1`` compensating reversal posting (caller holds locks & policy approval).

        NOT invoked by ``reverse_payment()`` while high-value dual-control policy
        remains unconfigured. Exists solely as the single atomic accounting
        implementation wrapping ``LedgerService.post_reversal_flush_only()``,
        ``Payment: executed -> reversed``, ``Invoice: paid -> open``, and
        hash-chained ``AuditEvent('payment.reversed')`` in one ``COMMIT``.
        """
        now = clock.utc_now() if posted_at is None else posted_at
        try:
            rev_tx = LedgerService.post_reversal_flush_only(
                session,
                idempotency_key=idempotency_key,
                original_transaction=original_tx,
                reversal_source_account=reversal_source,
                reversal_destination_account=reversal_destination,
                original_payment_id=graph.payment.id,
                description=reversal_reason,
                initiated_by=reverser.principal_id,
                request_fingerprint=reversal_fingerprint,
                posted_at=now,
            )

            graph.payment.status = PaymentStatus.REVERSED.value
            graph.payment.reversed_at = now
            graph.payment.updated_at = now

            if graph.invoice.status == InvoiceStatus.PAID.value:
                graph.invoice.status = InvoiceStatus.OPEN.value
                graph.invoice.updated_at = now

            AuditService.append_event(
                session,
                AuditEventCreate(
                    event_type="payment.reversed",
                    outcome=AuditOutcome.ALLOWED,
                    actor_type=reverser.principal_type.value,
                    actor_id=reverser.principal_id,
                    correlation_id=correlation_id,
                    account_id=reversal_source.id,
                    transaction_id=rev_tx.id,
                    payment_id=graph.payment.id,
                    attempt_id=rev_tx.current_attempt_id,
                    details={
                        "payment_reference": graph.payment.payment_reference,
                        "original_transaction_id": original_tx.id,
                        "reversal_transaction_id": rev_tx.id,
                        "original_execution_id": orig_exec.id,
                        "reversal_fingerprint": reversal_fingerprint,
                        "idempotency_key": idempotency_key,
                        "reversal_reason": reversal_reason,
                        "source_account_id": reversal_source.id,
                        "destination_account_id": reversal_destination.id,
                        "amount_minor": original_tx.amount_minor,
                        "currency": original_tx.currency,
                        "from_status": PaymentStatus.EXECUTED.value,
                        "to_status": PaymentStatus.REVERSED.value,
                        "replayed": False,
                    },
                ),
            )
            session.commit()
        except Exception:
            session.rollback()
            raise

        return cls._build_payment_reverse_response(
            payment=graph.payment,
            invoice=graph.invoice,
            original_tx=original_tx,
            reversal_tx=rev_tx,
            replayed=False,
        )

    @classmethod
    def reverse_payment(
        cls,
        session: Session,
        payment_id: uuid.UUID,
        data: PaymentReverseRequest,
        principal: Principal,
        *,
        clearing_account_number: str = DEFAULT_CLEARING_ACCOUNT_NUMBER,
        correlation_id: str | None = None,
    ) -> PaymentReverseResponse:
        """Validate and gate a payment reversal request (fails closed while dual control is unconfigured)."""
        reverser = _require_reversal_principal(principal)
        resolved_corr = _normalize_correlation_id(correlation_id)

        payment_snapshot = session.get(Payment, payment_id)
        if payment_snapshot is None:
            raise NotFoundError(_PAYMENT_UNAVAILABLE_MESSAGE)
        if payment_snapshot.source_account_id not in reverser.authorized_account_ids:
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="payment.reversal.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reverser.principal_type.value,
                    actor_id=reverser.principal_id,
                    correlation_id=resolved_corr,
                    account_id=None,
                    payment_id=payment_id,
                    details={
                        "operation": "reverse_payment",
                        "reason_code": "SOURCE_ACCOUNT_NOT_ACCESSIBLE",
                    },
                ),
            )
            raise NotFoundError(_PAYMENT_UNAVAILABLE_MESSAGE)

        with _payment_execution_advisory_guard(
            session, payment_id, shared=False
        ) as guard_acquired:
            if not guard_acquired:
                raise ConflictError(
                    "An execution or reversal operation for this payment is currently in progress."
                )

            graph = cls._lock_payment_reversal_graph(
                session,
                payment_id=payment_id,
                clearing_account_number=clearing_account_number,
            )

            # Check global idempotency key reuse across all transactions.
            existing_by_key = session.scalar(
                select(Transaction)
                .where(Transaction.idempotency_key == data.idempotency_key)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if existing_by_key is not None:
                if (
                    graph.payment.status == PaymentStatus.REVERSED.value
                    and graph.original_tx is not None
                    and existing_by_key.transaction_type == TransactionType.REVERSAL.value
                    and existing_by_key.reverses_transaction_id == graph.original_tx.id
                    and existing_by_key.status == TransactionStatus.EXECUTED.value
                    and existing_by_key.initiated_by == reverser.principal_id
                    and existing_by_key.description == data.reversal_reason
                ):
                    expected_fp = compute_reversal_fingerprint(
                        original_transaction_id=graph.original_tx.id,
                        original_payment_id=graph.payment.id,
                        source_account_id=graph.original_tx.destination_account_id,
                        destination_account_id=graph.original_tx.source_account_id,
                        amount_minor=graph.original_tx.amount_minor,
                        currency=graph.original_tx.currency,
                    )
                    if _sha256_equal(existing_by_key.request_fingerprint, expected_fp):
                        return cls._build_payment_reverse_response(
                            payment=graph.payment,
                            invoice=graph.invoice,
                            original_tx=graph.original_tx,
                            reversal_tx=existing_by_key,
                            replayed=True,
                        )
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.reversal.idempotency_conflict",
                        outcome=AuditOutcome.DENIED,
                        actor_type=reverser.principal_type.value,
                        actor_id=reverser.principal_id,
                        correlation_id=resolved_corr,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        details={
                            "operation": "reverse_payment",
                            "idempotency_key": data.idempotency_key,
                            "reason_code": "IDEMPOTENCY_KEY_REUSED_DIFFERENT_REQUEST",
                        },
                    ),
                )
                raise IdempotencyConflictError(
                    "idempotency_key has already been used for a different reversal request."
                )

            if graph.payment.status == PaymentStatus.REVERSED.value:
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.reversal.denied",
                        outcome=AuditOutcome.DENIED,
                        actor_type=reverser.principal_type.value,
                        actor_id=reverser.principal_id,
                        correlation_id=resolved_corr,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        details={
                            "operation": "reverse_payment",
                            "reason_code": "PAYMENT_ALREADY_REVERSED",
                        },
                    ),
                )
                raise ConflictError("Payment has already been reversed.")

            if graph.payment.status != PaymentStatus.EXECUTED.value:
                _record_separate_audit_event(
                    session,
                    AuditEventCreate(
                        event_type="payment.reversal.denied",
                        outcome=AuditOutcome.DENIED,
                        actor_type=reverser.principal_type.value,
                        actor_id=reverser.principal_id,
                        correlation_id=resolved_corr,
                        account_id=graph.payment.source_account_id,
                        payment_id=graph.payment.id,
                        details={
                            "operation": "reverse_payment",
                            "reason_code": "PAYMENT_NOT_EXECUTED",
                            "current_status": graph.payment.status,
                        },
                    ),
                )
                raise InvalidStateTransitionError(
                    f"Cannot reverse payment in status {graph.payment.status!r}; "
                    "only 'executed' payments can be reversed."
                )

            if any(tx.status in _ACTIVE_TX_STATUSES for tx in graph.existing_reversals):
                raise ConflictError(
                    "Payment already has an active or executed reversal transaction."
                )

            original_tx, reversal_source, _reversal_dest, orig_exec, reversal_fp = (
                cls._verify_payment_reversal_evidence(
                    session,
                    graph=graph,
                    reversal_principal=reverser,
                    correlation_id=resolved_corr,
                )
            )

            # Fail closed: high-value reversal dual-control threshold and approval
            # workflow are not approved or configured yet (EXECUTION_AND_RECOVERY.md §6.2).
            _record_dual_control_unconfigured_audit(
                session,
                event_type="payment.reversal.denied",
                actor=reverser,
                correlation_id=resolved_corr,
                account_id=reversal_source.id,
                original_transaction_id=original_tx.id,
                reversal_fingerprint=reversal_fp,
                idempotency_key=data.idempotency_key,
                reversal_reason=data.reversal_reason,
                amount_minor=original_tx.amount_minor,
                currency=original_tx.currency,
                payment_id=graph.payment.id,
                original_execution_id=orig_exec.id,
            )
            raise ReversalPolicyUnavailableError()

    @classmethod
    def reverse_transaction(
        cls,
        session: Session,
        transaction_id: uuid.UUID,
        data: TransactionReverseRequest,
        principal: Principal,
        *,
        correlation_id: str | None = None,
    ) -> TransactionReverseResponse:
        """Validate and gate a generic non-payment transaction reversal (fails closed while dual control is unconfigured)."""
        reverser = _require_reversal_principal(principal)
        resolved_corr = _normalize_correlation_id(correlation_id)

        tx_snapshot = session.get(Transaction, transaction_id)
        if tx_snapshot is None:
            raise NotFoundError(_TRANSACTION_UNAVAILABLE_MESSAGE)
        if (
            tx_snapshot.source_account_id not in reverser.authorized_account_ids
            or tx_snapshot.destination_account_id not in reverser.authorized_account_ids
        ):
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="transaction.reversal.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reverser.principal_type.value,
                    actor_id=reverser.principal_id,
                    correlation_id=resolved_corr,
                    account_id=None,
                    transaction_id=transaction_id,
                    details={
                        "operation": "reverse_transaction",
                        "reason_code": "ACCOUNT_NOT_ACCESSIBLE",
                    },
                ),
            )
            raise NotFoundError(_TRANSACTION_UNAVAILABLE_MESSAGE)

        # Canonical lock slot 1: Accounts in ascending UUID order.
        ordered_account_ids = sorted(
            {tx_snapshot.source_account_id, tx_snapshot.destination_account_id}
        )
        locked_accounts = list(
            session.scalars(
                select(Account)
                .where(Account.id.in_(ordered_account_ids))
                .order_by(Account.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )
        accounts_by_id = {acct.id: acct for acct in locked_accounts}

        # Canonical lock slot 4: Detect any Payment linked to this transaction (anti-bypass).
        linked_payment = session.scalar(
            select(Payment)
            .where(Payment.transaction_id == transaction_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        # Canonical lock slot 8: Original tx + existing reversals in ascending UUID order.
        rev_ids = list(
            session.scalars(
                select(Transaction.id).where(
                    Transaction.reverses_transaction_id == transaction_id
                )
            ).all()
        )
        locked_txs = list(
            session.scalars(
                select(Transaction)
                .where(Transaction.id.in_(sorted({transaction_id, *rev_ids})))
                .order_by(Transaction.id.asc())
                .with_for_update()
                .execution_options(populate_existing=True)
            ).all()
        )
        original_tx = next((tx for tx in locked_txs if tx.id == transaction_id), None)
        if original_tx is None:
            raise NotFoundError(_TRANSACTION_UNAVAILABLE_MESSAGE)
        existing_reversals = [
            tx for tx in locked_txs if tx.reverses_transaction_id == transaction_id
        ]

        # Anti-bypass: payment-linked transactions or simulated payouts MUST use /payments/{id}/reverse.
        if (
            linked_payment is not None
            or original_tx.transaction_type == TransactionType.SIMULATED_PAYOUT.value
        ):
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="transaction.reversal.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reverser.principal_type.value,
                    actor_id=reverser.principal_id,
                    correlation_id=resolved_corr,
                    account_id=original_tx.source_account_id,
                    transaction_id=original_tx.id,
                    payment_id=linked_payment.id if linked_payment is not None else None,
                    details={
                        "operation": "reverse_transaction",
                        "reason_code": "PAYMENT_TRANSACTION_MUST_USE_PAYMENT_ROUTE",
                    },
                ),
            )
            raise AuthorizationRequiredError(
                "Payment-linked transactions must be reversed through "
                "POST /api/v1/payments/{payment_id}/reverse."
            )

        if original_tx.transaction_type in {
            TransactionType.REVERSAL.value,
            TransactionType.OPENING_BALANCE.value,
        }:
            raise LedgerIntegrityError(
                f"Transactions of type {original_tx.transaction_type!r} cannot be reversed."
            )
        if original_tx.status != TransactionStatus.EXECUTED.value:
            raise InvalidStateTransitionError(
                f"Cannot reverse transaction in status {original_tx.status!r}; "
                "only 'executed' transactions can be reversed."
            )

        reversal_source = accounts_by_id.get(original_tx.destination_account_id)
        reversal_destination = accounts_by_id.get(original_tx.source_account_id)
        if reversal_source is None or reversal_destination is None:
            raise LedgerIntegrityError(
                "Original transaction accounts could not be locked for reversal."
            )
        reversal_fp = compute_reversal_fingerprint(
            original_transaction_id=original_tx.id,
            original_payment_id=None,
            source_account_id=reversal_source.id,
            destination_account_id=reversal_destination.id,
            amount_minor=original_tx.amount_minor,
            currency=original_tx.currency,
        )

        # Global idempotency key lookup / replay verification.
        existing_by_key = session.scalar(
            select(Transaction)
            .where(Transaction.idempotency_key == data.idempotency_key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if existing_by_key is not None:
            if (
                existing_by_key.transaction_type == TransactionType.REVERSAL.value
                and existing_by_key.reverses_transaction_id == original_tx.id
                and existing_by_key.status == TransactionStatus.EXECUTED.value
                and existing_by_key.initiated_by == reverser.principal_id
                and existing_by_key.description == data.reversal_reason
                and _sha256_equal(existing_by_key.request_fingerprint, reversal_fp)
            ):
                return TransactionReverseResponse(
                    original_transaction_id=original_tx.id,
                    reversal_transaction_id=existing_by_key.id,
                    reversal_reference_code=existing_by_key.reference_code,
                    transaction_type=TransactionType(existing_by_key.transaction_type),
                    status=TransactionStatus(existing_by_key.status),
                    reversal_fingerprint=reversal_fp,
                    source_account_id=existing_by_key.source_account_id,
                    destination_account_id=existing_by_key.destination_account_id,
                    amount_minor=existing_by_key.amount_minor,
                    currency=existing_by_key.currency,
                    executed_at=_require_utc(existing_by_key.executed_at, label="executed_at"),
                    reversed_by=existing_by_key.initiated_by,
                    replayed=True,
                )
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="transaction.reversal.idempotency_conflict",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reverser.principal_type.value,
                    actor_id=reverser.principal_id,
                    correlation_id=resolved_corr,
                    account_id=original_tx.source_account_id,
                    transaction_id=original_tx.id,
                    details={
                        "operation": "reverse_transaction",
                        "idempotency_key": data.idempotency_key,
                        "reason_code": "IDEMPOTENCY_KEY_REUSED_DIFFERENT_REQUEST",
                    },
                ),
            )
            raise IdempotencyConflictError(
                "idempotency_key has already been used for a different reversal request."
            )

        if any(tx.status in _ACTIVE_TX_STATUSES for tx in existing_reversals):
            _record_separate_audit_event(
                session,
                AuditEventCreate(
                    event_type="transaction.reversal.denied",
                    outcome=AuditOutcome.DENIED,
                    actor_type=reverser.principal_type.value,
                    actor_id=reverser.principal_id,
                    correlation_id=resolved_corr,
                    account_id=original_tx.source_account_id,
                    transaction_id=original_tx.id,
                    details={
                        "operation": "reverse_transaction",
                        "reason_code": "TRANSACTION_ALREADY_REVERSED",
                    },
                ),
            )
            raise ConflictError(
                f"Transaction {original_tx.id} already has an active or executed reversal."
            )

        entries = list(
            session.scalars(
                select(LedgerEntry)
                .where(LedgerEntry.transaction_id == original_tx.id)
                .order_by(LedgerEntry.entry_index.asc())
            ).all()
        )
        entries_ok, _entries_code, entries_msg = _verify_ledger_entries_for_tx(
            tx=original_tx, entries=entries
        )
        if not entries_ok:
            raise LedgerIntegrityError(entries_msg)

        if (
            reversal_source.status != AccountStatus.ACTIVE.value
            or reversal_destination.status != AccountStatus.ACTIVE.value
        ):
            raise LedgerIntegrityError(
                "Both involved accounts must be active to reverse a transaction."
            )
        bal_ok, _bal_code, bal_msg = _verify_account_balance_pair(
            session, first=reversal_source, second=reversal_destination
        )
        if not bal_ok:
            raise LedgerIntegrityError(bal_msg)

        # Fail closed: high-value reversal dual-control threshold and approval
        # workflow are not approved or configured yet (EXECUTION_AND_RECOVERY.md §6.2).
        _record_dual_control_unconfigured_audit(
            session,
            event_type="transaction.reversal.denied",
            actor=reverser,
            correlation_id=resolved_corr,
            account_id=reversal_source.id,
            original_transaction_id=original_tx.id,
            reversal_fingerprint=reversal_fp,
            idempotency_key=data.idempotency_key,
            reversal_reason=data.reversal_reason,
            amount_minor=original_tx.amount_minor,
            currency=original_tx.currency,
        )
        raise ReversalPolicyUnavailableError()
