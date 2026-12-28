"""Live PostgreSQL tests for Stage 3C payment review and reservation foundation.

Verifies against the isolated disposable ``finguard_bank_test`` database:
1. Migration ``0011_payment_reservations`` upgrades cleanly from
   ``0010``, preserves pre-existing data/protections, downgrades cleanly back to
   ``0010`` removing only Stage 3C objects, and re-upgrades cleanly.
2. Payment ``pending_review`` lifecycle: all 9 statuses, all 14 legal
   transitions, all 67 illegal/bogus transitions, terminal-state protection,
   immutable-field protection, timestamp consistency, and active-invoice lock.
3. ``payment_reservations`` schema, lifecycle (``active -> released | consumed``),
   immutability, no-delete/truncate, repeated release/consume rejection,
   expiration behavior (no autonomous TTL expiration in Stage 3), and deferred
   cross-table ``payments <-> payment_reservations`` consistency.
4. POL-004 accounting (executed + reversed + active reservations, no double
   counting after execution or reversal), multi-threaded concurrency boundary
   enforcement (both ``ReservationService`` and direct SQL), and rollback atomicity.
5. Runtime least-privilege grants and preservation of Stage 2 / 3B protections
   (beneficiary ``allowlisted_at``, payment initial-state & active-account
   triggers, ledger reconciliation, append-only triggers, and audit hash chain).
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import hashlib
import os
import threading
import uuid

import psycopg.errors
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.auth import PrincipalType
from app.clock import utc_now
from app.db import create_session_factory
from app.exceptions import ConflictError, InvalidStateTransitionError
from app.models import (
    Account,
    AccountStatus,
    AccountType,
    Approval,
    ApprovalStatus,
    AuditOutcome,
    Beneficiary,
    BeneficiaryStatus,
    Invoice,
    InvoiceStatus,
    LedgerEntry,
    LedgerEntryType,
    NormalBalance,
    Payment,
    PaymentExecution,
    PaymentExecutionStatus,
    PaymentReservation,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearance,
    ReviewClearanceStatus,
    ReviewPhase,
    SigningAlgorithm,
    Transaction,
    TransactionStatus,
    TransactionType,
)
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from app.services.reservation_service import ReservationService
from tests.db_security.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
    UnsafeTestDatabaseError,
)

_POSTGRES_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
)
_MISSING_POSTGRES_TEST_ENV = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)

SYSTEM_SEED_ACTOR = ActorContext.system(actor_id="bank-seeder")
SYSTEM_GATEWAY_ACTOR = ActorContext.system(actor_id="bank-gateway")

ALL_STAGE3_PAYMENT_STATUSES: tuple[str, ...] = tuple(s.value for s in PaymentStatus)
TERMINAL_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {
        PaymentStatus.REJECTED.value,
        PaymentStatus.CANCELLED.value,
        PaymentStatus.FAILED.value,
        PaymentStatus.REVERSED.value,
    }
)
LEGAL_STAGE3_PAYMENT_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        (PaymentStatus.PROPOSED.value, PaymentStatus.PENDING_REVIEW.value),
        (PaymentStatus.PROPOSED.value, PaymentStatus.GATEWAY_APPROVED.value),
        (PaymentStatus.PROPOSED.value, PaymentStatus.REJECTED.value),
        (PaymentStatus.PROPOSED.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.PENDING_REVIEW.value, PaymentStatus.GATEWAY_APPROVED.value),
        (PaymentStatus.PENDING_REVIEW.value, PaymentStatus.REJECTED.value),
        (PaymentStatus.PENDING_REVIEW.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.GATEWAY_APPROVED.value, PaymentStatus.APPROVED.value),
        (PaymentStatus.GATEWAY_APPROVED.value, PaymentStatus.REJECTED.value),
        (PaymentStatus.GATEWAY_APPROVED.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.APPROVED.value, PaymentStatus.EXECUTED.value),
        (PaymentStatus.APPROVED.value, PaymentStatus.FAILED.value),
        (PaymentStatus.APPROVED.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.EXECUTED.value, PaymentStatus.REVERSED.value),
    }
)
# Stage 4 adds Gate B rejection (approved -> rejected) at head (0015/0016).
LEGAL_STAGE4_HEAD_PAYMENT_TRANSITIONS: frozenset[tuple[str, str]] = (
    LEGAL_STAGE3_PAYMENT_TRANSITIONS
    | {(PaymentStatus.APPROVED.value, PaymentStatus.REJECTED.value)}
)

EXPECTED_0011_RESERVATION_TRIGGERS = {
    "trg_payment_reservations_enforce_insert",
    "trg_payment_reservations_enforce_lifecycle",
    "trg_payment_reservations_block_truncate",
    "trg_payment_reservations_reconcile_payment",
}
EXPECTED_0011_FUNCTIONS = {
    "fn_payment_reservations_enforce_insert",
    "fn_payment_reservations_enforce_lifecycle",
    "fn_payment_reservations_block_truncate",
    "fn_validate_payment_reservation_consistency",
    "fn_payments_deferred_reconcile_reservation",
    "fn_payment_reservations_deferred_reconcile_payment",
}


def _create_funded_base_entities(
    session: Session,
    *,
    tag: str,
    operating_balance_minor: int = 1_000_000,
) -> tuple[Account, Account, Beneficiary]:
    """Create active clearing/operating accounts funded via LedgerService + allowlisted payee."""
    clearing = Account(
        account_number=f"CL-{tag}",
        owner_name=f"Clearing {tag}",
        account_type=AccountType.CLEARING.value,
        normal_balance=NormalBalance.DEBIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    operating = Account(
        account_number=f"OP-{tag}",
        owner_name=f"Operating {tag}",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-{tag}",
        legal_name=f"Vendor {tag} Pvt Ltd",
        display_name=f"Vendor {tag}",
        bank_name="Simulated National Bank",
        bank_account_number=f"5010{tag.upper()[:16]}",
        routing_code=f"SBIN0{tag.upper()[:6]}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=utc_now(),
        created_by="admin-root",
    )
    session.add_all([clearing, operating, beneficiary])
    session.commit()

    if operating_balance_minor > 0:
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=f"seed-fund-{tag}-{uuid.uuid4().hex[:8]}",
                source_account_id=clearing.id,
                destination_account_id=operating.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=operating_balance_minor,
                currency="INR",
                description=f"Test opening capitalization {tag}",
            ),
            SYSTEM_SEED_ACTOR,
        )
        session.refresh(clearing)
        session.refresh(operating)

    return clearing, operating, beneficiary


def _create_funded_base_entities_0010(
    session: Session,
    *,
    tag: str,
    operating_balance_minor: int = 1_000_000,
) -> tuple[Account, Account, Beneficiary]:
    """Create and fund accounts using 0010-era SQL (pre-0014 transactions.request_fingerprint)."""
    clearing = Account(
        account_number=f"CL-{tag}",
        owner_name=f"Clearing {tag}",
        account_type=AccountType.CLEARING.value,
        normal_balance=NormalBalance.DEBIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    operating = Account(
        account_number=f"OP-{tag}",
        owner_name=f"Operating {tag}",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-{tag}",
        legal_name=f"Vendor {tag} Pvt Ltd",
        display_name=f"Vendor {tag}",
        bank_name="Simulated National Bank",
        bank_account_number=f"5010{tag.upper()[:16]}",
        routing_code=f"SBIN0{tag.upper()[:6]}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=utc_now(),
        created_by="admin-root",
    )
    session.add_all([clearing, operating, beneficiary])
    session.commit()

    if operating_balance_minor > 0:
        now = utc_now()
        suffix = uuid.uuid4().hex[:8]
        tx_id = uuid.uuid4()
        session.execute(
            text(
                "INSERT INTO public.transactions ("
                "id, reference_code, idempotency_key, current_attempt_id, "
                "source_account_id, destination_account_id, transaction_type, "
                "status, amount_minor, currency, description, initiated_by, created_at"
                ") VALUES ("
                ":id, :ref, :idem, :attempt_id, :src, :dst, 'opening_balance', "
                "'pending', :amt, 'INR', :desc, 'bank-seeder', :created_at"
                ")"
            ),
            {
                "id": tx_id,
                "ref": f"TX-SEED-{suffix}",
                "idem": f"seed-fund-{tag}-{suffix}",
                "attempt_id": uuid.uuid4(),
                "src": clearing.id,
                "dst": operating.id,
                "amt": operating_balance_minor,
                "desc": f"Test opening capitalization {tag}",
                "created_at": now,
            },
        )
        session.execute(
            text("UPDATE public.transactions SET status = 'authorized' WHERE id = :id"),
            {"id": tx_id},
        )
        session.add_all(
            [
                LedgerEntry(
                    transaction_id=tx_id,
                    account_id=clearing.id,
                    entry_index=1,
                    entry_type=LedgerEntryType.DEBIT.value,
                    amount_minor=operating_balance_minor,
                    currency="INR",
                    created_at=now,
                ),
                LedgerEntry(
                    transaction_id=tx_id,
                    account_id=operating.id,
                    entry_index=2,
                    entry_type=LedgerEntryType.CREDIT.value,
                    amount_minor=operating_balance_minor,
                    currency="INR",
                    created_at=now,
                ),
            ]
        )
        clearing.balance_minor = operating_balance_minor
        operating.balance_minor = operating_balance_minor
        clearing.updated_at = now
        operating.updated_at = now
        session.flush()
        session.execute(
            text(
                "UPDATE public.transactions "
                "SET status = 'executed', executed_at = :executed_at WHERE id = :id"
            ),
            {"id": tx_id, "executed_at": now},
        )
        session.commit()
        session.refresh(clearing)
        session.refresh(operating)

    return clearing, operating, beneficiary


def _create_open_invoice(
    session: Session,
    beneficiary_id: uuid.UUID,
    *,
    amount_minor: int = 100_000,
) -> Invoice:
    """Insert an open synthetic invoice and flush."""
    suffix = uuid.uuid4().hex[:10]
    today = utc_now().date()
    invoice = Invoice(
        invoice_number=f"INV-{suffix}",
        beneficiary_id=beneficiary_id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=today,
        due_date=today + timedelta(days=30),
        status=InvoiceStatus.OPEN.value,
        description=f"Invoice {suffix}",
        created_by="admin-root",
    )
    session.add(invoice)
    session.flush()
    return invoice


def _create_proposed_payment(
    session: Session,
    *,
    invoice_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    source_account_id: uuid.UUID,
    amount_minor: int = 100_000,
) -> Payment:
    """Insert a valid initial Payment in ``proposed`` status and flush."""
    suffix = uuid.uuid4().hex[:10]
    payment = Payment(
        payment_reference=f"PAY-{suffix}",
        idempotency_key=f"PAY-IDEM-{suffix}",
        invoice_id=invoice_id,
        beneficiary_id=beneficiary_id,
        source_account_id=source_account_id,
        amount_minor=amount_minor,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type="operator",
        proposed_by_id="op-alice",
        purpose=f"Settle {suffix}",
    )
    session.add(payment)
    session.flush()
    return payment


def _append_gateway_audit(
    session: Session,
    *,
    payment: Payment,
    event_type: str = "gateway.payment.allowed",
    outcome: AuditOutcome = AuditOutcome.ALLOWED,
) -> uuid.UUID:
    """Append a valid hash-chained AuditEvent linked to ``payment.id``."""
    event = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type=event_type,
            outcome=outcome,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=payment.source_account_id,
            payment_id=payment.id,
            details={"payment_reference": payment.payment_reference},
        ),
    )
    return event.id


def _create_stage4_approval_for_payment(
    session: Session,
    *,
    payment: Payment,
) -> Approval:
    """Create a valid active Stage 4 Approval while payment is ``gateway_approved``."""
    assert payment.gateway_decision_audit_id is not None
    now = utc_now()
    payload_hash = hashlib.sha256(
        f"approval:{payment.id}:{payment.payment_reference}".encode("utf-8")
    ).hexdigest()
    signature = hashlib.sha256(f"sig:{payload_hash}".encode("utf-8")).hexdigest()
    approval_audit_id = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="payment.approval.issued",
            outcome=AuditOutcome.ALLOWED,
            actor_type=PrincipalType.APPROVER.value,
            actor_id="appr-bob",
            account_id=payment.source_account_id,
            payment_id=payment.id,
            details={"payment_reference": payment.payment_reference},
        ),
    ).id
    approval = Approval(
        payment_id=payment.id,
        gateway_decision_audit_id=payment.gateway_decision_audit_id,
        canonical_version="finguard.approval.v1",
        canonical_payload_json={
            "payment_id": str(payment.id),
            "amount_minor": payment.amount_minor,
        },
        payload_hash=payload_hash,
        signing_algorithm=SigningAlgorithm.HMAC_SHA256.value,
        key_id="k1",
        signature=signature,
        approver_type=PrincipalType.APPROVER.value,
        approver_id="appr-bob",
        status=ApprovalStatus.ACTIVE.value,
        issued_at=now,
        expires_at=now + timedelta(seconds=900),
        audit_event_id=approval_audit_id,
    )
    session.add(approval)
    session.flush()
    return approval


def _execute_approved_payment(
    session: Session,
    *,
    payment: Payment,
    clearing: Account,
    operating: Account,
) -> Transaction:
    """Atomically satisfy Stage 4 execution invariants, post ledger, and consume hold."""
    assert payment.approval_id is not None
    approval = session.get(Approval, payment.approval_id)
    invoice = session.get(Invoice, payment.invoice_id)
    assert approval is not None and invoice is not None

    now = utc_now()
    suffix = uuid.uuid4().hex
    exec_fingerprint = hashlib.sha256(
        f"exec:{payment.id}:{approval.id}:{suffix}".encode("utf-8")
    ).hexdigest()

    review_audit_id = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="payment.review.cleared",
            outcome=AuditOutcome.ALLOWED,
            actor_type=PrincipalType.APPROVER.value,
            actor_id="rev-gate-b",
            account_id=payment.source_account_id,
            payment_id=payment.id,
            details={"phase": ReviewPhase.PRE_EXECUTION_REVIEW.value},
        ),
    ).id
    review = ReviewClearance(
        payment_id=payment.id,
        review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
        approval_id=approval.id,
        gateway_decision_audit_id=approval.gateway_decision_audit_id,
        bound_payload_hash=approval.payload_hash,
        reviewer_type=PrincipalType.APPROVER.value,
        reviewer_id="rev-gate-b",
        status=ReviewClearanceStatus.CLEARED.value,
        decision_reason="Gate B pre-execution verification complete",
        reviewed_at=now,
        expires_at=min(now + timedelta(seconds=900), approval.expires_at),
        audit_event_id=review_audit_id,
    )
    session.add(review)
    session.flush()

    execution = PaymentExecution(
        payment_id=payment.id,
        approval_id=approval.id,
        review_clearance_id=review.id,
        execution_idempotency_key=f"exec-idem-{suffix[:10]}",
        attempt_number=1,
        execution_fingerprint=exec_fingerprint,
        executor_type=PrincipalType.OPERATOR.value,
        executor_id="exec-carol",
        status=PaymentExecutionStatus.IN_PROGRESS.value,
        started_at=now,
    )
    session.add(execution)
    session.flush()

    tx = Transaction(
        reference_code=f"TX-PAY-{suffix[:10]}",
        idempotency_key=f"TX-PAY-IDEM-{suffix[:10]}",
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=payment.amount_minor,
        currency="INR",
        initiated_by="exec-carol",
        request_fingerprint=exec_fingerprint,
    )
    session.add(tx)
    session.flush()

    tx.status = TransactionStatus.AUTHORIZED.value
    session.flush()

    session.add_all(
        [
            LedgerEntry(
                transaction_id=tx.id,
                account_id=operating.id,
                entry_index=1,
                entry_type=LedgerEntryType.DEBIT.value,
                amount_minor=payment.amount_minor,
                currency="INR",
                created_at=now,
            ),
            LedgerEntry(
                transaction_id=tx.id,
                account_id=clearing.id,
                entry_index=2,
                entry_type=LedgerEntryType.CREDIT.value,
                amount_minor=payment.amount_minor,
                currency="INR",
                created_at=now,
            ),
        ]
    )
    operating.balance_minor -= payment.amount_minor
    clearing.balance_minor -= payment.amount_minor
    tx.status = TransactionStatus.EXECUTED.value
    tx.executed_at = now
    session.flush()

    approval.status = ApprovalStatus.CONSUMED.value
    approval.consumed_at = now
    review.status = ReviewClearanceStatus.CONSUMED.value
    review.consumed_at = now
    execution.status = PaymentExecutionStatus.SUCCEEDED.value
    execution.transaction_id = tx.id
    execution.completed_at = now
    invoice.status = InvoiceStatus.PAID.value
    invoice.updated_at = now

    payment.status = PaymentStatus.EXECUTED.value
    payment.transaction_id = tx.id
    payment.executed_at = now
    ReservationService.consume_reservation(
        session,
        payment_id=payment.id,
        actor=SYSTEM_GATEWAY_ACTOR,
    )
    session.flush()
    return tx


def _reverse_executed_payment(
    session: Session,
    *,
    payment: Payment,
    original_tx: Transaction,
    clearing: Account,
    operating: Account,
) -> Transaction:
    """Post a full mirrored reversal Transaction and transition Payment executed -> reversed."""
    now = utc_now()
    suffix = uuid.uuid4().hex
    rev_fingerprint = hashlib.sha256(
        f"rev:{payment.id}:{original_tx.id}:{suffix}".encode("utf-8")
    ).hexdigest()
    rev_tx = Transaction(
        reference_code=f"TX-REV-{suffix[:10]}",
        idempotency_key=f"TX-REV-IDEM-{suffix[:10]}",
        source_account_id=clearing.id,
        destination_account_id=operating.id,
        reverses_transaction_id=original_tx.id,
        transaction_type=TransactionType.REVERSAL.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=payment.amount_minor,
        currency="INR",
        initiated_by="admin-root",
        request_fingerprint=rev_fingerprint,
    )
    session.add(rev_tx)
    session.flush()

    rev_tx.status = TransactionStatus.AUTHORIZED.value
    session.flush()

    session.add_all(
        [
            LedgerEntry(
                transaction_id=rev_tx.id,
                account_id=clearing.id,
                entry_index=1,
                entry_type=LedgerEntryType.DEBIT.value,
                amount_minor=payment.amount_minor,
                currency="INR",
                created_at=now,
            ),
            LedgerEntry(
                transaction_id=rev_tx.id,
                account_id=operating.id,
                entry_index=2,
                entry_type=LedgerEntryType.CREDIT.value,
                amount_minor=payment.amount_minor,
                currency="INR",
                created_at=now,
            ),
        ]
    )
    clearing.balance_minor += payment.amount_minor
    operating.balance_minor += payment.amount_minor
    rev_tx.status = TransactionStatus.EXECUTED.value
    rev_tx.executed_at = now
    session.flush()

    payment.status = PaymentStatus.REVERSED.value
    payment.reversed_at = now
    session.flush()
    return rev_tx


def _advance_payment_to_status_at_head(
    session: Session,
    *,
    clearing: Account,
    operating: Account,
    beneficiary: Beneficiary,
    target_status: str,
    amount_minor: int = 100_000,
    via_pending_review: bool = False,
) -> Payment:
    """Create a Payment and advance it legally with matching reservation and ledger state."""
    invoice = _create_open_invoice(session, beneficiary.id, amount_minor=amount_minor)
    payment = _create_proposed_payment(
        session,
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=operating.id,
        amount_minor=amount_minor,
    )
    if target_status == PaymentStatus.PROPOSED.value:
        return payment

    if target_status == PaymentStatus.REJECTED.value and not via_pending_review:
        audit_id = _append_gateway_audit(
            session,
            payment=payment,
            event_type="gateway.payment.denied",
            outcome=AuditOutcome.DENIED,
        )
        payment.status = PaymentStatus.REJECTED.value
        payment.gateway_decision_audit_id = audit_id
        payment.rejection_reason = "Gateway denied"
        session.flush()
        return payment

    if target_status == PaymentStatus.CANCELLED.value and not via_pending_review:
        payment.status = PaymentStatus.CANCELLED.value
        payment.cancellation_reason = "Cancelled from proposed"
        session.flush()
        return payment

    if via_pending_review or target_status == PaymentStatus.PENDING_REVIEW.value:
        audit_id = _append_gateway_audit(
            session,
            payment=payment,
            event_type="gateway.payment.review_required",
            outcome=AuditOutcome.INFO,
        )
        payment.status = PaymentStatus.PENDING_REVIEW.value
        payment.gateway_decision_audit_id = audit_id
        ReservationService.create_reservation(
            session,
            payment_id=payment.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.flush()
        if target_status == PaymentStatus.PENDING_REVIEW.value:
            return payment

        if target_status == PaymentStatus.REJECTED.value:
            payment.status = PaymentStatus.REJECTED.value
            payment.rejection_reason = "Review rejected"
            ReservationService.release_reservation(
                session,
                payment_id=payment.id,
                actor=SYSTEM_GATEWAY_ACTOR,
            )
            session.flush()
            return payment

        if target_status == PaymentStatus.CANCELLED.value:
            payment.status = PaymentStatus.CANCELLED.value
            payment.cancellation_reason = "Cancelled while pending review"
            ReservationService.release_reservation(
                session,
                payment_id=payment.id,
                actor=SYSTEM_GATEWAY_ACTOR,
            )
            session.flush()
            return payment

        payment.status = PaymentStatus.GATEWAY_APPROVED.value
        session.flush()
        if target_status == PaymentStatus.GATEWAY_APPROVED.value:
            return payment
    else:
        audit_id = _append_gateway_audit(session, payment=payment)
        payment.status = PaymentStatus.GATEWAY_APPROVED.value
        payment.gateway_decision_audit_id = audit_id
        ReservationService.create_reservation(
            session,
            payment_id=payment.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.flush()
        if target_status == PaymentStatus.GATEWAY_APPROVED.value:
            return payment

    approval = _create_stage4_approval_for_payment(session, payment=payment)
    payment.status = PaymentStatus.APPROVED.value
    payment.approval_id = approval.id
    session.flush()
    if target_status == PaymentStatus.APPROVED.value:
        return payment

    if target_status == PaymentStatus.FAILED.value:
        approval.status = ApprovalStatus.REVOKED.value
        approval.revoked_at = utc_now()
        approval.revocation_reason = "Execution aborted before posting"
        payment.status = PaymentStatus.FAILED.value
        payment.failure_reason = "Execution aborted before posting"
        ReservationService.release_reservation(
            session,
            payment_id=payment.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.flush()
        return payment

    orig_tx = _execute_approved_payment(
        session,
        payment=payment,
        clearing=clearing,
        operating=operating,
    )
    if target_status == PaymentStatus.EXECUTED.value:
        return payment

    if target_status == PaymentStatus.REVERSED.value:
        _reverse_executed_payment(
            session,
            payment=payment,
            original_tx=orig_tx,
            clearing=clearing,
            operating=operating,
        )
        return payment

    raise AssertionError(f"Unsupported target_status {target_status!r}")


# ---------------------------------------------------------------------------
# 1. Migration upgrade / downgrade tests on finguard_bank_test
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_0011_upgrade_downgrade_preserves_0010_data_and_protections(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """0011 upgrades cleanly from 0010, preserves data, and downgrades only 0011 objects."""
    harness = isolated_base_postgres
    harness.upgrade("0010_beneficiary_allowlisted_at")
    migrator_engine = harness.migrator_engine
    runtime_engine = harness.runtime_engine
    runtime_session_factory = create_session_factory(runtime_engine)

    # Seed pre-0011 data at 0010 before upgrading to 0011.
    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities_0010(
            session, tag=f"mig{uuid.uuid4().hex[:6]}", operating_balance_minor=500_000
        )
        invoice = _create_open_invoice(session, beneficiary.id, amount_minor=75_000)
        proposed_payment = _create_proposed_payment(
            session,
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=75_000,
        )
        session.commit()
        beneficiary_id = beneficiary.id
        payment_id = proposed_payment.id
        operating_id = operating.id

    harness.upgrade("0011_payment_reservations")
    with migrator_engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0011_payment_reservations"
        )
        assert (
            conn.execute(
                text("SELECT to_regclass('public.payment_reservations') IS NOT NULL")
            ).scalar_one()
            is True
        )
        res_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid = 'public.payment_reservations'::regclass"
                )
            ).scalars().all()
        )
        assert res_triggers == EXPECTED_0011_RESERVATION_TRIGGERS

        pay_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid = 'public.payments'::regclass"
                )
            ).scalars().all()
        )
        assert "trg_payments_reconcile_reservation" in pay_triggers
        assert "trg_payments_enforce_state_transition" in pay_triggers
        assert "trg_payments_enforce_initial_state" in pay_triggers

        funcs = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(EXPECTED_0011_FUNCTIONS)},
            ).scalars().all()
        )
        assert funcs == EXPECTED_0011_FUNCTIONS

        # Verify pre-existing 0010 data survived intact.
        assert (
            conn.execute(
                text("SELECT status FROM public.payments WHERE id = :id"),
                {"id": payment_id},
            ).scalar_one()
            == "proposed"
        )
        assert (
            conn.execute(
                text("SELECT balance_minor FROM public.accounts WHERE id = :id"),
                {"id": operating_id},
            ).scalar_one()
            == 500_000
        )

        idx_names = set(
            conn.execute(
                text(
                    "SELECT indexname FROM pg_indexes "
                    "WHERE schemaname = 'public' "
                    "AND tablename IN ('payments', 'payment_reservations')"
                )
            ).scalars().all()
        )
        assert {
            "uq_payments_active_invoice",
            "ix_payments_spend_accounting",
            "uq_payment_reservations_payment_id",
            "ix_payment_reservations_source_account_status_created",
            "ix_payment_reservations_status",
        }.issubset(idx_names)

        constraint_names = set(
            conn.execute(
                text(
                    "SELECT conname FROM pg_constraint "
                    "WHERE conrelid IN ('public.payments'::regclass, 'public.payment_reservations'::regclass)"
                )
            ).scalars().all()
        )
        assert {
            "ck_payments_status_valid",
            "uq_payment_reservations_payment_id",
            "ck_payment_reservations_amount_positive",
            "ck_payment_reservations_currency_inr_only",
            "ck_payment_reservations_status_valid",
            "ck_payment_reservations_released_at_consistency",
        }.issubset(constraint_names)

    # Downgrade 0011 -> 0010 removes only 0011 objects and preserves 0010 data & triggers.
    harness.downgrade("0010_beneficiary_allowlisted_at")
    with migrator_engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0010_beneficiary_allowlisted_at"
        )
        assert (
            conn.execute(
                text("SELECT to_regclass('public.payment_reservations') IS NULL")
            ).scalar_one()
            is True
        )
        remaining_0011_funcs = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(EXPECTED_0011_FUNCTIONS)},
            ).scalars().all()
        )
        assert remaining_0011_funcs == set()

        pay_triggers_after = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid = 'public.payments'::regclass"
                )
            ).scalars().all()
        )
        assert "trg_payments_reconcile_reservation" not in pay_triggers_after
        assert "trg_payments_enforce_state_transition" in pay_triggers_after
        assert "trg_payments_enforce_initial_state" in pay_triggers_after

        ben_triggers_after = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid = 'public.beneficiaries'::regclass"
                )
            ).scalars().all()
        )
        assert {
            "trg_beneficiaries_insert_allowlisted_at",
            "trg_beneficiaries_update_lifecycle",
        }.issubset(ben_triggers_after)

        assert (
            conn.execute(
                text("SELECT status FROM public.payments WHERE id = :id"),
                {"id": payment_id},
            ).scalar_one()
            == "proposed"
        )
        assert (
            conn.execute(
                text("SELECT allowlisted_at IS NOT NULL FROM public.beneficiaries WHERE id = :id"),
                {"id": beneficiary_id},
            ).scalar_one()
            is True
        )

        # Downgrading to 0010 restored Stage 2 status validation rejecting pending_review.
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(
                    text(
                        "UPDATE public.payments SET status = 'pending_review' WHERE id = :id"
                    ),
                    {"id": payment_id},
                )

    # Re-upgrade back to 0011 head succeeds cleanly.
    harness.upgrade("0011_payment_reservations")
    with migrator_engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0011_payment_reservations"
        )


# ---------------------------------------------------------------------------
# 2. Payment pending_review lifecycle tests at head
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_payment_pending_review_and_all_legal_transitions_at_head(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """All 15 legal transitions (including pending_review and Gate B reject) pass at head."""
    assert clean_head_postgres.runtime_url is not None
    runtime_session_factory = create_session_factory(pg_harness.runtime_engine)

    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"leg{uuid.uuid4().hex[:6]}", operating_balance_minor=1_500_000
        )

        # Path 1: proposed -> pending_review -> gateway_approved -> approved -> executed -> reversed
        p_rev = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.REVERSED.value,
            amount_minor=100_000,
            via_pending_review=True,
        )
        session.commit()
        assert p_rev.status == PaymentStatus.REVERSED.value
        res_rev = ReservationService.get_by_payment_id(session, p_rev.id)
        assert res_rev is not None
        assert res_rev.status == PaymentReservationStatus.CONSUMED.value

        # Path 2: proposed -> pending_review -> rejected
        p_pr_rej = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.REJECTED.value,
            amount_minor=100_000,
            via_pending_review=True,
        )
        session.commit()
        assert p_pr_rej.status == PaymentStatus.REJECTED.value
        res_pr_rej = ReservationService.get_by_payment_id(session, p_pr_rej.id)
        assert res_pr_rej is not None
        assert res_pr_rej.status == PaymentReservationStatus.RELEASED.value
        assert res_pr_rej.released_at is not None

        # Path 3: proposed -> pending_review -> cancelled
        p_pr_can = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.CANCELLED.value,
            amount_minor=100_000,
            via_pending_review=True,
        )
        session.commit()
        assert p_pr_can.status == PaymentStatus.CANCELLED.value
        res_pr_can = ReservationService.get_by_payment_id(session, p_pr_can.id)
        assert res_pr_can is not None
        assert res_pr_can.status == PaymentReservationStatus.RELEASED.value

        # Path 4: proposed -> pending_review (remains held + locks invoice)
        p_hold = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.PENDING_REVIEW.value,
            amount_minor=100_000,
        )
        session.commit()
        assert p_hold.status == PaymentStatus.PENDING_REVIEW.value

        # Active invoice partial unique index blocks second active proposal while pending_review.
        dup_suffix = uuid.uuid4().hex[:10]
        dup_for_invoice = Payment(
            payment_reference=f"PAY-{dup_suffix}",
            idempotency_key=f"PAY-IDEM-{dup_suffix}",
            invoice_id=p_hold.invoice_id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=100_000,
            currency="INR",
            status=PaymentStatus.PROPOSED.value,
            proposed_by_type="operator",
            proposed_by_id="op-alice",
            purpose="Duplicate while pending_review",
        )
        try:
            with pytest.raises(DBAPIError):
                with session.begin_nested():
                    session.add(dup_for_invoice)
                    session.flush()
        finally:
            if dup_for_invoice in session.new:
                session.expunge(dup_for_invoice)

        # Path 5: proposed -> gateway_approved -> approved -> executed
        p_exec = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.EXECUTED.value,
            amount_minor=100_000,
        )
        session.commit()
        assert p_exec.status == PaymentStatus.EXECUTED.value

        # Path 6: proposed -> rejected (zero reservation)
        p_rej = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.REJECTED.value,
            amount_minor=100_000,
        )
        session.commit()
        assert ReservationService.get_by_payment_id(session, p_rej.id) is None

        # Path 7: proposed -> cancelled (zero reservation)
        p_can = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.CANCELLED.value,
            amount_minor=100_000,
        )
        session.commit()
        assert ReservationService.get_by_payment_id(session, p_can.id) is None

        # Path 8: approved -> failed (released reservation)
        p_fail = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.FAILED.value,
            amount_minor=100_000,
        )
        session.commit()
        res_fail = ReservationService.get_by_payment_id(session, p_fail.id)
        assert res_fail is not None
        assert res_fail.status == PaymentReservationStatus.RELEASED.value

        # Path 9: gateway_approved -> rejected (released reservation)
        p_ga_rej = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.GATEWAY_APPROVED.value,
            amount_minor=50_000,
        )
        p_ga_rej.status = PaymentStatus.REJECTED.value
        p_ga_rej.rejection_reason = "Approver declined after gateway clearance"
        ReservationService.release_reservation(
            session,
            payment_id=p_ga_rej.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.commit()
        res_ga_rej = ReservationService.get_by_payment_id(session, p_ga_rej.id)
        assert res_ga_rej is not None
        assert res_ga_rej.status == PaymentReservationStatus.RELEASED.value

        # Path 10: gateway_approved -> cancelled (released reservation)
        p_ga_can = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.GATEWAY_APPROVED.value,
            amount_minor=50_000,
        )
        p_ga_can.status = PaymentStatus.CANCELLED.value
        p_ga_can.cancellation_reason = "Cancelled prior to approval"
        ReservationService.release_reservation(
            session,
            payment_id=p_ga_can.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.commit()
        res_ga_can = ReservationService.get_by_payment_id(session, p_ga_can.id)
        assert res_ga_can is not None
        assert res_ga_can.status == PaymentReservationStatus.RELEASED.value

        # Path 11: approved -> cancelled (revoked approval + released reservation)
        p_app_can = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.APPROVED.value,
            amount_minor=50_000,
        )
        assert p_app_can.approval_id is not None
        app_can = session.get(Approval, p_app_can.approval_id)
        assert app_can is not None
        app_can.status = ApprovalStatus.REVOKED.value
        app_can.revoked_at = utc_now()
        app_can.revocation_reason = "Cancelled after approval prior to execution"
        p_app_can.status = PaymentStatus.CANCELLED.value
        p_app_can.cancellation_reason = "Cancelled after approval prior to execution"
        ReservationService.release_reservation(
            session,
            payment_id=p_app_can.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.commit()
        res_app_can = ReservationService.get_by_payment_id(session, p_app_can.id)
        assert res_app_can is not None
        assert res_app_can.status == PaymentReservationStatus.RELEASED.value

        # Path 12: approved -> rejected via Gate B (rejected review + revoked approval + released reservation)
        p_app_rej = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.APPROVED.value,
            amount_minor=50_000,
        )
        assert p_app_rej.approval_id is not None
        app_rej = session.get(Approval, p_app_rej.approval_id)
        assert app_rej is not None
        gate_b_rej_now = utc_now()
        gate_b_rej_audit_id = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.review.rejected",
                outcome=AuditOutcome.DENIED,
                actor_type=PrincipalType.APPROVER.value,
                actor_id="rev-gate-b",
                account_id=p_app_rej.source_account_id,
                payment_id=p_app_rej.id,
                details={"phase": ReviewPhase.PRE_EXECUTION_REVIEW.value},
            ),
        ).id
        session.add(
            ReviewClearance(
                payment_id=p_app_rej.id,
                review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
                approval_id=app_rej.id,
                gateway_decision_audit_id=app_rej.gateway_decision_audit_id,
                bound_payload_hash=app_rej.payload_hash,
                reviewer_type=PrincipalType.APPROVER.value,
                reviewer_id="rev-gate-b",
                status=ReviewClearanceStatus.REJECTED.value,
                decision_reason="Gate B reviewer declined before execution",
                reviewed_at=gate_b_rej_now,
                expires_at=min(gate_b_rej_now + timedelta(seconds=900), app_rej.expires_at),
                audit_event_id=gate_b_rej_audit_id,
            )
        )
        # Flush the rejected Gate B review while payment='approved' and approval='active'
        # so fn_review_clearances_enforce_insert sees the required pre-rejection states.
        session.flush()
        app_rej.status = ApprovalStatus.REVOKED.value
        app_rej.revoked_at = gate_b_rej_now
        app_rej.revocation_reason = "Gate B rejection"
        p_app_rej.status = PaymentStatus.REJECTED.value
        p_app_rej.rejection_reason = "Gate B reviewer declined before execution"
        ReservationService.release_reservation(
            session,
            payment_id=p_app_rej.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.commit()
        assert p_app_rej.status == PaymentStatus.REJECTED.value
        res_app_rej = ReservationService.get_by_payment_id(session, p_app_rej.id)
        assert res_app_rej is not None
        assert res_app_rej.status == PaymentReservationStatus.RELEASED.value


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_all_illegal_payment_transitions_and_pending_review_guards_at_head(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """All 66 illegal/bogus transitions and pending_review field guards fail at Stage 4 head."""
    assert clean_head_postgres.migrator_url is not None
    migrator_engine = pg_harness.migrator_engine
    migrator_session_factory = create_session_factory(migrator_engine)

    with migrator_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"ill{uuid.uuid4().hex[:6]}", operating_balance_minor=2_000_000
        )
        dummy_pay = _create_proposed_payment(
            session,
            invoice_id=_create_open_invoice(session, beneficiary.id).id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
        )
        dummy_audit_id = _append_gateway_audit(session, payment=dummy_pay)
        dummy_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=f"dummy-tx-{uuid.uuid4().hex[:8]}",
                source_account_id=clearing.id,
                destination_account_id=operating.id,
                transaction_type=TransactionType.SIMULATED_CREDIT,
                amount_minor=100_000,
                currency="INR",
            ),
            SYSTEM_SEED_ACTOR,
        )
        dummy_tx_id = dummy_tx.id
        clearing_id = clearing.id
        operating_id = operating.id
        beneficiary_id = beneficiary.id
        session.commit()

    illegal_count = 0
    for from_status in ALL_STAGE3_PAYMENT_STATUSES:
        with migrator_session_factory() as session:
            loop_clearing = session.get(Account, clearing_id)
            loop_operating = session.get(Account, operating_id)
            loop_beneficiary = session.get(Beneficiary, beneficiary_id)
            assert loop_clearing is not None
            assert loop_operating is not None
            assert loop_beneficiary is not None
            payment = _advance_payment_to_status_at_head(
                session,
                clearing=loop_clearing,
                operating=loop_operating,
                beneficiary=loop_beneficiary,
                target_status=from_status,
                amount_minor=50_000,
            )
            session.commit()
            payment_id = payment.id

        with migrator_engine.begin() as conn:
            for to_status in (*ALL_STAGE3_PAYMENT_STATUSES, "bogus"):
                if (
                    to_status == from_status
                    or (from_status, to_status) in LEGAL_STAGE4_HEAD_PAYMENT_TRANSITIONS
                ):
                    continue

                illegal_count += 1
                with pytest.raises(DBAPIError) as exc_info:
                    with conn.begin_nested():
                        conn.execute(
                            text(
                                "UPDATE public.payments SET "
                                "status = CAST(:to_status AS VARCHAR(24)), "
                                "gateway_decision_audit_id = COALESCE(gateway_decision_audit_id, :audit_id), "
                                "approval_id = COALESCE(approval_id, :approval_id), "
                                "transaction_id = COALESCE(transaction_id, :tx_id), "
                                "rejection_reason = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'rejected' THEN 'Forced reject' ELSE NULL END, "
                                "failure_reason = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'failed' THEN 'Forced fail' ELSE NULL END, "
                                "cancellation_reason = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'cancelled' THEN 'Forced cancel' ELSE NULL END, "
                                "executed_at = CASE WHEN CAST(:to_status AS VARCHAR(24)) IN ('executed', 'reversed') THEN COALESCE(executed_at, :now_ts) ELSE NULL END, "
                                "reversed_at = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'reversed' THEN :now_ts ELSE NULL END "
                                "WHERE id = :id"
                            ),
                            {
                                "id": payment_id,
                                "to_status": to_status,
                                "audit_id": dummy_audit_id,
                                "approval_id": uuid.uuid4(),
                                "tx_id": dummy_tx_id,
                                "now_ts": utc_now(),
                            },
                        )
                assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
                err_msg = str(exc_info.value)
                if to_status == "bogus":
                    assert 'Invalid target payment status "bogus".' in err_msg
                elif from_status in TERMINAL_PAYMENT_STATUSES:
                    assert (
                        f'Illegal payment status transition from terminal state "{from_status}" to "{to_status}".'
                        in err_msg
                    )
                else:
                    assert (
                        f'Illegal payment status transition from "{from_status}" to "{to_status}".'
                        in err_msg
                    )

    # 9 * 10 - 9 same-status - 15 legal (adds Gate B approved -> rejected) = 66 assertions.
    assert illegal_count == 66

    # pending_review requires gateway_decision_audit_id and forbids approval/reasons/timestamps.
    with migrator_session_factory() as session:
        prop = _create_proposed_payment(
            session,
            invoice_id=_create_open_invoice(session, beneficiary.id).id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=50_000,
        )
        prop_audit_id = _append_gateway_audit(session, payment=prop)
        session.commit()
        prop_id = prop.id

    with migrator_engine.begin() as conn:
        with pytest.raises(DBAPIError) as missing_audit_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "UPDATE public.payments SET status = 'pending_review' WHERE id = :id"
                    ),
                    {"id": prop_id},
                )
        assert isinstance(missing_audit_exc.value.orig, psycopg.errors.RaiseException)
        assert 'requires non-null "gateway_decision_audit_id"' in str(
            missing_audit_exc.value
        )

        with pytest.raises(DBAPIError) as extra_approval_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "UPDATE public.payments SET "
                        "status = 'pending_review', "
                        "gateway_decision_audit_id = :audit_id, "
                        "approval_id = :app_id "
                        "WHERE id = :id"
                    ),
                    {
                        "id": prop_id,
                        "audit_id": prop_audit_id,
                        "app_id": uuid.uuid4(),
                    },
                )
        assert isinstance(extra_approval_exc.value.orig, psycopg.errors.RaiseException)
        assert 'Payment in status "pending_review" cannot carry' in str(
            extra_approval_exc.value
        )


# ---------------------------------------------------------------------------
# 3. Reservation lifecycle, immutability, expiration, & consistency tests
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_reservation_lifecycle_immutability_and_direct_sql_protection(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Direct SQL cannot bypass reservation lifecycle, immutability, or consistency."""
    assert clean_head_postgres.runtime_url is not None
    assert clean_head_postgres.migrator_url is not None

    runtime_session_factory = create_session_factory(pg_harness.runtime_engine)
    migrator_engine = pg_harness.migrator_engine

    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"res{uuid.uuid4().hex[:6]}", operating_balance_minor=1_000_000
        )
        alt_operating = Account(
            account_number=f"OP-ALT-{uuid.uuid4().hex[:6]}",
            owner_name="Alt Operating",
            account_type=AccountType.OPERATING.value,
            normal_balance=NormalBalance.CREDIT.value,
            currency="INR",
            status=AccountStatus.ACTIVE.value,
        )
        session.add(alt_operating)
        session.flush()

        p_active = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.PENDING_REVIEW.value,
            amount_minor=100_000,
        )
        p_released = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.CANCELLED.value,
            amount_minor=100_000,
            via_pending_review=True,
        )
        p_consumed = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.EXECUTED.value,
            amount_minor=100_000,
        )
        p_proposed = _create_proposed_payment(
            session,
            invoice_id=_create_open_invoice(session, beneficiary.id).id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=100_000,
        )
        session.commit()

        res_active = ReservationService.get_by_payment_id(session, p_active.id)
        res_released = ReservationService.get_by_payment_id(session, p_released.id)
        res_consumed = ReservationService.get_by_payment_id(session, p_consumed.id)
        assert res_active is not None
        assert res_released is not None
        assert res_consumed is not None

        res_active_id = res_active.id
        res_released_id = res_released.id
        res_consumed_id = res_consumed.id
        p_active_id = p_active.id
        p_proposed_id = p_proposed.id
        operating_id = operating.id
        alt_operating_id = alt_operating.id

    with migrator_engine.begin() as conn:
        # 1. Immutable fields on payment_reservations cannot be updated even by migrator.
        for col_name, set_clause, params in (
            ("id", "SET id = :v", {"v": uuid.uuid4()}),
            ("payment_id", "SET payment_id = :v", {"v": p_proposed_id}),
            ("source_account_id", "SET source_account_id = :v", {"v": alt_operating_id}),
            ("amount_minor", "SET amount_minor = :v", {"v": 999}),
            ("currency", "SET currency = :v", {"v": "USD"}),
            ("created_at", "SET created_at = :v", {"v": utc_now() - timedelta(days=2)}),
        ):
            with pytest.raises(DBAPIError) as imm_exc:
                with conn.begin_nested():
                    conn.execute(
                        text(
                            f"UPDATE public.payment_reservations {set_clause} WHERE id = :id"
                        ),
                        {"id": res_active_id, **params},
                    )
            assert isinstance(imm_exc.value.orig, psycopg.errors.RaiseException)
            assert (
                f'Immutable reservation field "{col_name}" cannot be modified after insert.'
                in str(imm_exc.value)
            )

        # 2. Released & consumed terminal reservations reject transitions, reuse, and repeats.
        terminal_probes = (
            (
                res_released_id,
                "SET status = 'active', released_at = NULL",
                {},
                'Illegal reservation status transition from terminal state "released" to "active".',
            ),
            (
                res_released_id,
                "SET status = 'consumed', released_at = NULL",
                {},
                'Illegal reservation status transition from terminal state "released" to "consumed".',
            ),
            (
                res_released_id,
                "SET status = 'released', released_at = :ts",
                {"ts": utc_now()},
                'Reservation in terminal state "released" cannot be modified.',
            ),
            (
                res_consumed_id,
                "SET status = 'active'",
                {},
                'Illegal reservation status transition from terminal state "consumed" to "active".',
            ),
            (
                res_consumed_id,
                "SET status = 'released', released_at = :ts",
                {"ts": utc_now()},
                'Illegal reservation status transition from terminal state "consumed" to "released".',
            ),
            (
                res_consumed_id,
                "SET status = 'consumed'",
                {},
                'Reservation in terminal state "consumed" cannot be modified.',
            ),
        )
        for rid, set_sql, extra, expected in terminal_probes:
            with pytest.raises(DBAPIError) as term_exc:
                with conn.begin_nested():
                    conn.execute(
                        text(f"UPDATE public.payment_reservations {set_sql} WHERE id = :id"),
                        {"id": rid, **extra},
                    )
            assert isinstance(term_exc.value.orig, psycopg.errors.RaiseException)
            assert expected in str(term_exc.value)

        # 3. Historical reservation records cannot be deleted or truncated.
        with pytest.raises(DBAPIError) as del_exc:
            with conn.begin_nested():
                conn.execute(
                    text("DELETE FROM public.payment_reservations WHERE id = :id"),
                    {"id": res_released_id},
                )
        assert isinstance(del_exc.value.orig, psycopg.errors.RaiseException)
        assert "DELETE is forbidden" in str(del_exc.value)

        with pytest.raises(DBAPIError) as trunc_exc:
            with conn.begin_nested():
                conn.execute(text("TRUNCATE TABLE public.payment_reservations"))
        assert isinstance(trunc_exc.value.orig, psycopg.errors.RaiseException)
        assert "TRUNCATE is forbidden" in str(trunc_exc.value)

        # 4. Duplicate reservation for existing payment_id rejected.
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(
                    text(
                        "INSERT INTO public.payment_reservations ("
                        "id, payment_id, source_account_id, amount_minor, currency, status"
                        ") VALUES (:id, :pid, :aid, 100000, 'INR', 'active')"
                    ),
                    {"id": uuid.uuid4(), "pid": p_active_id, "aid": operating_id},
                )

        # 5. Initial reservation must start 'active' and match payment terms.
        for bad_insert_sql, bad_params in (
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status, released_at) "
                "VALUES (:id, :pid, :aid, 100000, 'INR', 'released', :ts)",
                {"id": uuid.uuid4(), "pid": p_proposed_id, "aid": operating_id, "ts": utc_now()},
            ),
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status) "
                "VALUES (:id, :pid, :aid, 99999, 'INR', 'active')",
                {"id": uuid.uuid4(), "pid": p_proposed_id, "aid": operating_id},
            ),
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status) "
                "VALUES (:id, :pid, :aid, 100000, 'INR', 'active')",
                {"id": uuid.uuid4(), "pid": p_proposed_id, "aid": alt_operating_id},
            ),
        ):
            with pytest.raises(DBAPIError):
                with conn.begin_nested():
                    conn.execute(text(bad_insert_sql), bad_params)

    # 6. Expiration behavior: Stage 3 has no autonomous TTL expiration; stale active
    #    reservations remain active even with older created_at until explicitly released.
    with migrator_engine.connect() as conn:
        stale_status = conn.execute(
            text("SELECT status FROM public.payment_reservations WHERE id = :id"),
            {"id": res_active_id},
        ).scalar_one()
        assert stale_status == "active"

    # 7. Deferred cross-table consistency rejects mismatched commits & rolls back cleanly.
    with runtime_session_factory() as session:
        p_mismatch = _create_proposed_payment(
            session,
            invoice_id=_create_open_invoice(session, beneficiary.id, amount_minor=50_000).id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=50_000,
        )
        audit_id = _append_gateway_audit(session, payment=p_mismatch)
        session.commit()
        p_mismatch_id = p_mismatch.id

    # Advancing payment to pending_review without creating reservation fails at COMMIT.
    with pytest.raises(DBAPIError) as defer_exc_1:
        with migrator_engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE public.payments "
                    "SET status = 'pending_review', gateway_decision_audit_id = :aid "
                    "WHERE id = :id"
                ),
                {"id": p_mismatch_id, "aid": audit_id},
            )
    assert isinstance(defer_exc_1.value.orig, psycopg.errors.RaiseException)
    assert "Reservation consistency violation" in str(defer_exc_1.value)

    # Inserting active reservation while leaving payment in 'proposed' fails at COMMIT.
    with pytest.raises(DBAPIError) as defer_exc_2:
        with migrator_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO public.payment_reservations "
                    "(id, payment_id, source_account_id, amount_minor, currency, status) "
                    "VALUES (:id, :pid, :aid, 50000, 'INR', 'active')"
                ),
                {"id": uuid.uuid4(), "pid": p_mismatch_id, "aid": operating_id},
            )
    assert isinstance(defer_exc_2.value.orig, psycopg.errors.RaiseException)
    assert "Reservation consistency violation" in str(defer_exc_2.value)

    with migrator_engine.connect() as conn:
        assert (
            conn.execute(
                text("SELECT status FROM public.payments WHERE id = :id"),
                {"id": p_mismatch_id},
            ).scalar_one()
            == "proposed"
        )
        assert (
            conn.execute(
                text("SELECT COUNT(*) FROM public.payment_reservations WHERE payment_id = :id"),
                {"id": p_mismatch_id},
            ).scalar_one()
            == 0
        )


# ---------------------------------------------------------------------------
# 4. POL-004 accounting, concurrency, and rollback consistency tests
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_pol004_accounting_and_rollback_consistency(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify executed, reversed, and active reservations count once without double counting."""
    assert clean_head_postgres.runtime_url is not None
    runtime_session_factory = create_session_factory(pg_harness.runtime_engine)

    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"acc{uuid.uuid4().hex[:6]}", operating_balance_minor=1_000_000
        )
        window_start = utc_now() - timedelta(hours=1)

        # Executed payment: 120,000
        _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.EXECUTED.value,
            amount_minor=120_000,
        )
        # Reversed payment: 80,000 (must stay counted!)
        _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.REVERSED.value,
            amount_minor=80_000,
        )
        # Active reservation (pending_review): 50,000
        _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.PENDING_REVIEW.value,
            amount_minor=50_000,
        )
        # Released reservation (cancelled): 40,000 (must not count)
        _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.CANCELLED.value,
            amount_minor=40_000,
            via_pending_review=True,
        )
        session.commit()

        window_end = utc_now() + timedelta(minutes=1)
        summary = ReservationService.get_account_usage_summary(
            session,
            operating.id,
            window_start=window_start,
            window_end=window_end,
        )
        assert summary.executed_minor == 120_000
        assert summary.reversed_minor == 80_000
        assert summary.active_reserved_minor == 50_000
        assert summary.total_usage_minor == 250_000

        # Transaction rollback preserves consistent payment and reservation state.
        p_roll = _create_proposed_payment(
            session,
            invoice_id=_create_open_invoice(session, beneficiary.id, amount_minor=60_000).id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=60_000,
        )
        session.commit()
        p_roll_id = p_roll.id

        audit_id = _append_gateway_audit(session, payment=p_roll)
        p_roll.status = PaymentStatus.PENDING_REVIEW.value
        p_roll.gateway_decision_audit_id = audit_id
        ReservationService.create_reservation(
            session,
            payment_id=p_roll.id,
            actor=SYSTEM_GATEWAY_ACTOR,
        )
        session.rollback()

        session.expire_all()
        reloaded = session.get(Payment, p_roll_id)
        assert reloaded is not None
        assert reloaded.status == PaymentStatus.PROPOSED.value
        assert ReservationService.get_by_payment_id(session, p_roll_id) is None
        assert ReservationService.get_active_reserved_minor(session, operating.id) == 50_000


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_concurrent_reservations_enforce_accounting_and_balance_boundaries(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Concurrent PostgreSQL reservation attempts serialize and cannot exceed boundaries."""
    assert clean_head_postgres.runtime_url is not None
    runtime_session_factory = create_session_factory(pg_harness.runtime_engine)

    # Part A: Concurrent ReservationService calls against caller-supplied POL-004 limit
    # with an existing reversed payment in window (remaining quota = 200,000).
    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"con{uuid.uuid4().hex[:6]}", operating_balance_minor=1_000_000
        )
        window_start = utc_now() - timedelta(hours=1)
        _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.REVERSED.value,
            amount_minor=100_000,
        )
        candidate_ids: list[uuid.UUID] = []
        for _ in range(4):
            p = _create_proposed_payment(
                session,
                invoice_id=_create_open_invoice(session, beneficiary.id, amount_minor=100_000).id,
                beneficiary_id=beneficiary.id,
                source_account_id=operating.id,
                amount_minor=100_000,
            )
            candidate_ids.append(p.id)
        session.commit()
        operating_id = operating.id

    barrier = threading.Barrier(4)
    window_end = utc_now() + timedelta(minutes=5)

    def _attempt_service_reservation(pid: uuid.UUID) -> str:
        with runtime_session_factory() as worker_session:
            barrier.wait(timeout=10)
            try:
                # Lock Account first before appending audit so lock order matches across threads.
                worker_session.execute(
                    text("SELECT id FROM public.accounts WHERE id = :aid FOR UPDATE"),
                    {"aid": operating_id},
                )
                pay = worker_session.get(Payment, pid)
                assert pay is not None
                audit_id = _append_gateway_audit(
                    worker_session,
                    payment=pay,
                    event_type="gateway.payment.review_required",
                    outcome=AuditOutcome.INFO,
                )
                pay.status = PaymentStatus.PENDING_REVIEW.value
                pay.gateway_decision_audit_id = audit_id
                ReservationService.create_reservation(
                    worker_session,
                    payment_id=pid,
                    actor=SYSTEM_GATEWAY_ACTOR,
                    period_spend_limit_minor=300_000,
                    window_start=window_start,
                    window_end=window_end,
                )
                worker_session.commit()
                return "reserved"
            except ConflictError:
                worker_session.rollback()
                return "rejected"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(_attempt_service_reservation, candidate_ids))

    assert outcomes.count("reserved") == 2
    assert outcomes.count("rejected") == 2

    with runtime_session_factory() as session:
        summary = ReservationService.get_account_usage_summary(
            session,
            operating_id,
            window_start=window_start,
            window_end=window_end,
        )
        assert summary.reversed_minor == 100_000
        assert summary.active_reserved_minor == 200_000
        assert summary.total_usage_minor == 300_000

    # Part B: Concurrent direct SQL inserts (bypassing Python) still serialized by trigger.
    with runtime_session_factory() as session:
        clearing_b, operating_b, beneficiary_b = _create_funded_base_entities(
            session, tag=f"sql{uuid.uuid4().hex[:6]}", operating_balance_minor=200_000
        )
        sql_candidates: list[tuple[uuid.UUID, uuid.UUID]] = []
        for _ in range(3):
            p = _create_proposed_payment(
                session,
                invoice_id=_create_open_invoice(
                    session, beneficiary_b.id, amount_minor=100_000
                ).id,
                beneficiary_id=beneficiary_b.id,
                source_account_id=operating_b.id,
                amount_minor=100_000,
            )
            audit_id = _append_gateway_audit(session, payment=p)
            sql_candidates.append((p.id, audit_id))
        session.commit()
        operating_b_id = operating_b.id

    sql_barrier = threading.Barrier(3)

    def _attempt_direct_sql_reservation(pair: tuple[uuid.UUID, uuid.UUID]) -> str:
        pid, audit_id = pair
        with runtime_session_factory() as worker_session:
            sql_barrier.wait(timeout=10)
            try:
                worker_session.execute(
                    text(
                        "UPDATE public.payments "
                        "SET status = 'gateway_approved', gateway_decision_audit_id = :aid "
                        "WHERE id = :pid"
                    ),
                    {"pid": pid, "aid": audit_id},
                )
                worker_session.execute(
                    text(
                        "INSERT INTO public.payment_reservations ("
                        "id, payment_id, source_account_id, amount_minor, currency, status"
                        ") VALUES (:rid, :pid, :oid, 100000, 'INR', 'active')"
                    ),
                    {"rid": uuid.uuid4(), "pid": pid, "oid": operating_b_id},
                )
                worker_session.commit()
                return "reserved"
            except DBAPIError:
                worker_session.rollback()
                return "rejected"

    with ThreadPoolExecutor(max_workers=3) as pool:
        sql_outcomes = list(pool.map(_attempt_direct_sql_reservation, sql_candidates))

    assert sql_outcomes.count("reserved") == 2
    assert sql_outcomes.count("rejected") == 1

    with runtime_session_factory() as session:
        assert ReservationService.get_active_reserved_minor(session, operating_b_id) == 200_000


# ---------------------------------------------------------------------------
# 5. Stage 2 & Stage 3B protection regression at head
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_head_preserves_stage2_and_stage3b_protections(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Beneficiary 0010, initial-state 0009, append-only 0004, and runtime grants hold at head."""
    assert clean_head_postgres.runtime_url is not None
    assert clean_head_postgres.migrator_url is not None
    runtime_engine = pg_harness.runtime_engine
    migrator_engine = pg_harness.migrator_engine
    runtime_session_factory = create_session_factory(runtime_engine)

    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"reg{uuid.uuid4().hex[:6]}", operating_balance_minor=300_000
        )
        frozen_ben = Beneficiary(
            beneficiary_code=f"BEN-UNALLOW-{uuid.uuid4().hex[:6]}",
            legal_name="Unallowlisted Vendor",
            display_name="Unallowlisted",
            bank_name="Simulated Bank",
            bank_account_number=f"9900{uuid.uuid4().hex[:10]}",
            routing_code=f"SIMB{uuid.uuid4().hex[:6].upper()}",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=False,
            allowlisted_at=None,
            created_by="admin-root",
        )
        session.add(frozen_ben)
        session.flush()

        p_exec = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.EXECUTED.value,
            amount_minor=100_000,
        )
        p_released = _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.CANCELLED.value,
            amount_minor=50_000,
            via_pending_review=True,
        )
        p_prop = _create_proposed_payment(
            session,
            invoice_id=_create_open_invoice(session, beneficiary.id, amount_minor=50_000).id,
            beneficiary_id=beneficiary.id,
            source_account_id=operating.id,
            amount_minor=50_000,
        )
        session.commit()

        # Verify ledger balance reconciliation and audit hash-chain hold intact at head.
        assert LedgerService.verify_reconciliation(session).is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True

        # Service-level repeated/cross-terminal release & consume raise InvalidStateTransitionError.
        with pytest.raises(InvalidStateTransitionError):
            ReservationService.release_reservation(
                session, payment_id=p_released.id, actor=SYSTEM_GATEWAY_ACTOR
            )
        with pytest.raises(InvalidStateTransitionError):
            ReservationService.consume_reservation(
                session, payment_id=p_released.id, actor=SYSTEM_GATEWAY_ACTOR
            )
        with pytest.raises(InvalidStateTransitionError):
            ReservationService.consume_reservation(
                session, payment_id=p_exec.id, actor=SYSTEM_GATEWAY_ACTOR
            )
        with pytest.raises(InvalidStateTransitionError):
            ReservationService.release_reservation(
                session, payment_id=p_exec.id, actor=SYSTEM_GATEWAY_ACTOR
            )

        res_exec = ReservationService.get_by_payment_id(session, p_exec.id)
        assert isinstance(res_exec, PaymentReservation)
        tx_id_for_ledger_probe = p_exec.transaction_id
        assert tx_id_for_ledger_probe is not None

        beneficiary_id = beneficiary.id
        frozen_ben_id = frozen_ben.id
        operating_id = operating.id
        p_exec_id = p_exec.id
        p_prop_id = p_prop.id

    # Runtime role cannot DELETE or TRUNCATE payment_reservations or update immutable columns.
    with runtime_engine.begin() as conn:
        for forbidden_sql in (
            "UPDATE public.payment_reservations SET amount_minor = 1",
            "DELETE FROM public.payment_reservations",
            "TRUNCATE TABLE public.payment_reservations",
        ):
            with pytest.raises(DBAPIError) as exc_info:
                with conn.begin_nested():
                    conn.execute(text(forbidden_sql))
            assert isinstance(exc_info.value.orig, psycopg.errors.InsufficientPrivilege)

    # Stage 2 (0009, 0005, 0004) & Stage 3B (0010) & invalid reservation constraints hold at head.
    with migrator_engine.begin() as conn:
        with pytest.raises(DBAPIError) as init_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "INSERT INTO public.payments ("
                        "id, payment_reference, idempotency_key, invoice_id, beneficiary_id, "
                        "source_account_id, amount_minor, currency, status, "
                        "proposed_by_type, proposed_by_id"
                        ") VALUES ("
                        ":id, 'PAY-BYPASS', 'IDEM-BYPASS', :iid, :bid, :aid, 1000, 'INR', "
                        "'pending_review', 'operator', 'op-1'"
                        ")"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "iid": uuid.uuid4(),
                        "bid": beneficiary_id,
                        "aid": operating_id,
                    },
                )
        assert isinstance(init_exc.value.orig, psycopg.errors.RaiseException)
        assert "Invalid initial payment status" in str(init_exc.value)

        # Payment immutable fields & settlement timestamps remain protected at head.
        with pytest.raises(DBAPIError) as pay_imm_exc:
            with conn.begin_nested():
                conn.execute(
                    text("UPDATE public.payments SET amount_minor = 1 WHERE id = :id"),
                    {"id": p_exec_id},
                )
        assert isinstance(pay_imm_exc.value.orig, psycopg.errors.RaiseException)
        assert 'Immutable payment field "amount_minor" cannot be modified after insert.' in str(
            pay_imm_exc.value
        )

        with pytest.raises(DBAPIError) as pay_ts_exc:
            with conn.begin_nested():
                conn.execute(
                    text("UPDATE public.payments SET executed_at = NULL WHERE id = :id"),
                    {"id": p_exec_id},
                )
        assert isinstance(pay_ts_exc.value.orig, psycopg.errors.RaiseException)
        assert 'Lifecycle-protected payment field "executed_at" cannot be modified once set.' in str(
            pay_ts_exc.value
        )

        # Invalid reservation amounts, currencies, and statuses are rejected on PostgreSQL.
        for bad_res_sql, bad_res_params in (
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status) "
                "VALUES (:id, :pid, :oid, 0, 'INR', 'active')",
                {"id": uuid.uuid4(), "pid": p_prop_id, "oid": operating_id},
            ),
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status) "
                "VALUES (:id, :pid, :oid, -500, 'INR', 'active')",
                {"id": uuid.uuid4(), "pid": p_prop_id, "oid": operating_id},
            ),
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status) "
                "VALUES (:id, :pid, :oid, 50000, 'USD', 'active')",
                {"id": uuid.uuid4(), "pid": p_prop_id, "oid": operating_id},
            ),
            (
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status) "
                "VALUES (:id, :pid, :oid, 50000, 'INR', 'expired')",
                {"id": uuid.uuid4(), "pid": p_prop_id, "oid": operating_id},
            ),
        ):
            with pytest.raises(DBAPIError) as bad_res_exc:
                with conn.begin_nested():
                    conn.execute(text(bad_res_sql), bad_res_params)
            assert isinstance(
                bad_res_exc.value.orig,
                (psycopg.errors.RaiseException, psycopg.errors.CheckViolation),
            )

        # Append-only protections on ledger_entries and audit_events remain intact at head.
        latest_audit_id = conn.execute(
            text("SELECT id FROM public.audit_events ORDER BY seq DESC LIMIT 1")
        ).scalar_one()
        for app_table, app_col, app_val, where_col, where_val in (
            ("ledger_entries", "amount_minor", 1, "transaction_id", tx_id_for_ledger_probe),
            ("audit_events", "outcome", "denied", "id", latest_audit_id),
        ):
            with pytest.raises(DBAPIError) as app_upd_exc:
                with conn.begin_nested():
                    conn.execute(
                        text(
                            f"UPDATE public.{app_table} SET {app_col} = :v WHERE {where_col} = :w"
                        ),
                        {"v": app_val, "w": where_val},
                    )
            assert isinstance(app_upd_exc.value.orig, psycopg.errors.RaiseException)
            assert f'Append-only violation on table "{app_table}": UPDATE is forbidden.' in str(
                app_upd_exc.value
            )

            with pytest.raises(DBAPIError) as app_del_exc:
                with conn.begin_nested():
                    conn.execute(
                        text(f"DELETE FROM public.{app_table} WHERE {where_col} = :w"),
                        {"w": where_val},
                    )
            assert isinstance(app_del_exc.value.orig, psycopg.errors.RaiseException)
            assert f'Append-only violation on table "{app_table}": DELETE is forbidden.' in str(
                app_del_exc.value
            )

        with pytest.raises(DBAPIError) as ben_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "UPDATE public.beneficiaries SET allowlisted_at = :ts WHERE id = :id"
                    ),
                    {"id": beneficiary_id, "ts": utc_now() - timedelta(days=5)},
                )
        assert isinstance(ben_exc.value.orig, psycopg.errors.RaiseException)
        assert "allowlisted_at cannot be modified while is_allowlisted remains true" in str(
            ben_exc.value
        )

        with pytest.raises(DBAPIError) as ben_null_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "UPDATE public.beneficiaries SET is_allowlisted = true, allowlisted_at = NULL WHERE id = :id"
                    ),
                    {"id": frozen_ben_id},
                )
        assert isinstance(ben_null_exc.value.orig, psycopg.errors.RaiseException)
        assert "allowlisted_at is required when allowlisting a beneficiary" in str(
            ben_null_exc.value
        )


# ---------------------------------------------------------------------------
# 6. Dedicated PostgreSQL test-database reset regression tests
# ---------------------------------------------------------------------------


def test_reset_test_database_refuses_non_test_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """reset_test_database fails closed on protected/non-test URLs and current_database()."""
    harness = PostgresDbTestHarness()
    monkeypatch.setenv(
        TEST_POSTGRES_URL_ENV,
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/finguard_bank",
    )
    monkeypatch.setenv(
        TEST_MIGRATOR_URL_ENV,
        "postgresql+psycopg://mig:pw@127.0.0.1:5432/finguard_bank_test",
    )
    monkeypatch.setenv(
        TEST_RUNTIME_URL_ENV,
        "postgresql+psycopg://rt:pw@127.0.0.1:5432/finguard_bank_test",
    )
    with pytest.raises(UnsafeTestDatabaseError, match="finguard_bank"):
        harness.reset_test_database()

    # Even if URLs pass guard, connected current_database() != finguard_bank_test must fail closed.
    monkeypatch.setenv(
        TEST_POSTGRES_URL_ENV,
        "postgresql+psycopg://admin:pw@127.0.0.1:5432/finguard_bank_test",
    )

    class _FakeScalar:
        def scalar_one(self) -> str:
            return "finguard_bank"

    class _FakeConn:
        def __enter__(self) -> "_FakeConn":
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

        def execute(self, *_args: object, **_kwargs: object) -> _FakeScalar:
            return _FakeScalar()

    class _FakeAdminEngine:
        def begin(self) -> _FakeConn:
            return _FakeConn()

        def dispose(self) -> None:
            return None

    monkeypatch.setattr(PostgresDbTestHarness, "admin_engine", property(lambda _self: _FakeAdminEngine()))
    with pytest.raises(UnsafeTestDatabaseError, match="current_database|not 'finguard_bank_test'"):
        harness.reset_test_database()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_reset_test_database_clears_pending_review_preserves_privileges_and_reupgrades(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """reset_test_database clears pending_review rows, keeps plpgsql/grants, and re-upgrades."""
    assert clean_head_postgres.runtime_url is not None
    runtime_session_factory = create_session_factory(pg_harness.runtime_engine)

    # 1. Commit a pending_review payment that blocks 0011 -> 0010 Alembic downgrade.
    with runtime_session_factory() as session:
        clearing, operating, beneficiary = _create_funded_base_entities(
            session, tag=f"rst{uuid.uuid4().hex[:6]}", operating_balance_minor=500_000
        )
        _advance_payment_to_status_at_head(
            session,
            clearing=clearing,
            operating=operating,
            beneficiary=beneficiary,
            target_status=PaymentStatus.PENDING_REVIEW.value,
            amount_minor=100_000,
        )
        session.commit()

    # 2. Reset succeeds cleanly without weakening migration 0011.
    pg_harness.reset_test_database()
    assert pg_harness.current_revision() is None

    # 3. Verify plpgsql preserved, ownership/grants restored, and default privileges work.
    probe_table = f"finguard_reset_probe_{uuid.uuid4().hex[:8]}"
    try:
        with pg_harness.admin_engine.connect() as conn:
            has_plpgsql = conn.execute(
                text("SELECT COUNT(*) FROM pg_extension WHERE extname = 'plpgsql'")
            ).scalar_one()
            db_owner = conn.execute(
                text(
                    "SELECT pg_get_userbyid(datdba) FROM pg_database "
                    "WHERE datname = current_database()"
                )
            ).scalar_one()
            schema_owner = conn.execute(
                text(
                    "SELECT pg_get_userbyid(nspowner) FROM pg_namespace "
                    "WHERE nspname = 'public'"
                )
            ).scalar_one()
            privs = conn.execute(
                text(
                    "SELECT "
                    "has_schema_privilege('finguard_bank_runtime', 'public', 'USAGE') AS rt_usage, "
                    "has_schema_privilege('finguard_bank_runtime', 'public', 'CREATE') AS rt_create, "
                    "has_schema_privilege('finguard_migrator', 'public', 'USAGE') AS mig_usage, "
                    "has_schema_privilege('finguard_migrator', 'public', 'CREATE') AS mig_create, "
                    "has_schema_privilege('public', 'public', 'CREATE') AS pub_create"
                )
            ).mappings().one()

        assert has_plpgsql == 1
        assert db_owner == "finguard_db_owner"
        assert schema_owner == "finguard_db_owner"
        assert privs["rt_usage"] is True
        assert privs["rt_create"] is False
        assert privs["mig_usage"] is True
        assert privs["mig_create"] is True
        assert privs["pub_create"] is False

        with pg_harness.migrator_engine.begin() as conn:
            conn.execute(text(f"CREATE TABLE public.{probe_table} (id SERIAL PRIMARY KEY)"))
            table_privs = set(
                conn.execute(
                    text(
                        "SELECT privilege_type FROM information_schema.role_table_grants "
                        "WHERE grantee = 'finguard_bank_runtime' "
                        "AND table_schema = 'public' AND table_name = :tbl"
                    ),
                    {"tbl": probe_table},
                ).scalars().all()
            )
            seq_usage = conn.execute(
                text(
                    "SELECT has_sequence_privilege('finguard_bank_runtime', "
                    f"pg_get_serial_sequence('public.{probe_table}', 'id'), 'USAGE, SELECT')"
                )
            ).scalar_one()
        assert table_privs == {"SELECT", "INSERT"}
        assert seq_usage is True
    finally:
        with pg_harness.migrator_engine.begin() as conn:
            conn.execute(text(f"DROP TABLE IF EXISTS public.{probe_table}"))

    # 4. Upgrade empty reset DB back to head cleanly.
    pg_harness.upgrade("head")
    assert pg_harness.current_revision() == "0016_approval_grants"
