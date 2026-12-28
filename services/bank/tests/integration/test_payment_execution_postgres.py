"""Live PostgreSQL integration & concurrency tests for Stage 4E execution.

Skipped unless ``FINGUARD_BANK_TEST_POSTGRES_URL``,
``FINGUARD_BANK_TEST_MIGRATOR_URL``, and ``FINGUARD_BANK_TEST_RUNTIME_URL``
are configured targeting ``finguard_bank_test``.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import Principal, PrincipalType
from app.db import create_session_factory
from app.exceptions import (
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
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
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentExecutionStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    SigningAlgorithm,
    SigningKeyStatus,
    TransactionStatus,
    TransactionType,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.approval import (
    ApprovalRevokeRequest,
    PaymentApproveRequest,
    PaymentReviewRequest,
)
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.execution import PaymentExecuteRequest
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.execution_service import (
    DEFAULT_CLEARING_ACCOUNT_NUMBER,
    ExecutionService,
)
from app.services.ledger_service import LedgerService
from tests.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

_PG_SECRET_HEX = "cc" * 32
_PG_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test."
)
_SKIP_PG = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)


def _make_keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="pg4e-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_PG_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="pg4e-k1",
    )


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="pg4e-policy-v1",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_000,
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=50_000_000,
        spend_window_seconds=86400,
        min_account_balance_minor=0,
        velocity_max_count=10,
        velocity_window_seconds=3600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _seed_pg_ready_payment(
    session: Session,
    keyring: ApprovalKeyring,
    *,
    with_gate_a: bool = False,
    proposed_by_id: str = "pg4e-op-p",
    clearing_account_number: str = DEFAULT_CLEARING_ACCOUNT_NUMBER,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    cfg = _policy_config()
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    clearing = session.scalar(
        select(Account).where(Account.account_number == clearing_account_number)
    )
    if clearing is None:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=clearing_account_number,
                owner_name="PG 4E Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
    suffix = uuid.uuid4().hex[:8]
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-4E-{suffix}",
            owner_name="PG 4E Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-4e-fund-{uuid.uuid4().hex[:10]}",
            source_account_id=clearing.id,
            destination_account_id=account.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=5_000_000,
            currency="INR",
            description="PG Stage 4E opening balance funding",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-4E-{suffix}",
        legal_name="PG 4E Vendor Pvt Ltd",
        display_name="PG 4E Vendor",
        bank_name="Synthetic PG Bank",
        bank_account_number=f"7722{suffix}",
        routing_code=f"SP4E{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now,
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    invoice = Invoice(
        invoice_number=f"INV-4E-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=200_000,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="PG Stage 4E invoice",
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    session.add_all([beneficiary, invoice])
    session.flush()
    payment = Payment(
        payment_reference=f"PAY-4E-{suffix}",
        idempotency_key=f"idem-4e-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=200_000,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id=proposed_by_id,
        purpose="PG Stage 4E payout",
        created_at=now,
        updated_at=now,
    )
    session.add(payment)
    session.flush()
    gw_audit = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type=(
                "gateway.payment.review_required"
                if with_gate_a
                else "gateway.payment.allowed"
            ),
            outcome=AuditOutcome.INFO if with_gate_a else AuditOutcome.ALLOWED,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=account.id,
            payment_id=payment.id,
            details={
                "policy_config_version": cfg.config_version,
                "policy_config_hash": cfg.compute_hash(),
                "reason_codes": (
                    ["GATEWAY_REVIEW_REQUIRED"] if with_gate_a else ["GATEWAY_ALLOW"]
                ),
            },
        ),
    )
    payment.status = (
        PaymentStatus.PENDING_REVIEW.value
        if with_gate_a
        else PaymentStatus.GATEWAY_APPROVED.value
    )
    payment.gateway_decision_audit_id = gw_audit.id
    payment.updated_at = now
    session.flush()
    session.add(
        PaymentReservation(
            payment_id=payment.id,
            source_account_id=account.id,
            amount_minor=200_000,
            currency="INR",
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=now,
            released_at=None,
        )
    )
    session.commit()

    if with_gate_a:
        ga = Principal(principal_id="pg4e-appr-ga", principal_type=PrincipalType.APPROVER)
        pkg_a = ApprovalService.get_gate_a_review_package(session, payment.id, ga)
        ApprovalService.submit_gate_a_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="PG 4E GA clear",
                expected_payload_hash=pkg_a.bound_payload_hash,
            ),
            ga,
        )

    approver = Principal(principal_id="pg4e-appr-a", principal_type=PrincipalType.APPROVER)
    appr_resp = ApprovalService.approve_payment(
        session,
        payment.id,
        PaymentApproveRequest(),
        approver,
        approval_keyring=keyring,
        policy_config=cfg,
    )
    reviewer = Principal(principal_id="pg4e-appr-r", principal_type=PrincipalType.APPROVER)
    gb_resp = ApprovalService.submit_gate_b_review(
        session,
        payment.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="PG 4E GB clear",
            expected_payload_hash=appr_resp.approval.payload_hash,
        ),
        reviewer,
        approval_keyring=keyring,
        policy_config=cfg,
    )
    return clearing.id, account.id, payment.id, appr_resp.approval.id, gb_resp.review_clearance.id


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_full_gate_a_approval_gate_b_and_single_atomic_execution(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """5 distinct actors (P, GA, A, R, E) execute once with exact 2 ledger rows and valid chain."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    with sf() as session:
        _cl_id, acct_id, payment_id, approval_id, gb_id = _seed_pg_ready_payment(
            session, keyring, with_gate_a=True
        )
        executor = Principal(
            principal_id="pg4e-op-e",
            principal_type=PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({acct_id}),
        )
        resp = ExecutionService.execute_payment(
            session,
            payment_id,
            PaymentExecuteRequest(execution_idempotency_key=f"pg4e-full-{uuid.uuid4().hex[:8]}"),
            executor,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert resp.replayed is False
        assert resp.payment_status == PaymentStatus.EXECUTED
        assert resp.invoice_status == InvoiceStatus.PAID
        assert resp.approval_status == ApprovalStatus.CONSUMED
        assert resp.review_clearance_status == ReviewClearanceStatus.CONSUMED

        payment = session.get(Payment, payment_id)
        approval = session.get(Approval, approval_id)
        gb = session.get(ReviewClearance, gb_id)
        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        tx = session.get(Transaction, resp.transaction_id)
        entries = list(
            session.scalars(
                select(LedgerEntry).where(LedgerEntry.transaction_id == resp.transaction_id)
            ).all()
        )
        assert payment is not None and payment.status == PaymentStatus.EXECUTED.value
        assert approval is not None and approval.status == ApprovalStatus.CONSUMED.value
        assert gb is not None and gb.status == ReviewClearanceStatus.CONSUMED.value
        assert res is not None and res.status == PaymentReservationStatus.CONSUMED.value
        assert tx is not None and tx.status == TransactionStatus.EXECUTED.value
        assert tx.request_fingerprint == resp.execution.execution_fingerprint
        assert len(entries) == 2
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_concurrent_identical_and_conflicting_executions(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Concurrent identical or conflicting requests produce exactly 1 payout transaction."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    # 1. Identical concurrent keys.
    with sf() as session:
        _cl_id, acct_id, payment_id, _appr_id, _gb_id = _seed_pg_ready_payment(
            session, keyring
        )
    shared_key = f"pg4e-race-same-{uuid.uuid4().hex[:8]}"
    executor = Principal(
        principal_id="pg4e-op-e",
        principal_type=PrincipalType.OPERATOR,
        authorized_account_ids=frozenset({acct_id}),
    )

    def _run_same(_idx: int) -> tuple[str, uuid.UUID | None]:
        with sf() as worker_session:
            try:
                out = ExecutionService.execute_payment(
                    worker_session,
                    payment_id,
                    PaymentExecuteRequest(execution_idempotency_key=shared_key),
                    executor,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return ("replay" if out.replayed else "executed", out.transaction_id)
            except (ConflictError, IdempotencyConflictError):
                return ("conflict", None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(_run_same, [0, 1]))

    assert sum(1 for tag, _ in outcomes if tag == "executed") == 1
    with sf() as session:
        payouts = list(
            session.scalars(
                select(Transaction).where(
                    Transaction.idempotency_key == shared_key,
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value,
                )
            ).all()
        )
        assert len(payouts) == 1
        assert len(
            list(
                session.scalars(
                    select(LedgerEntry).where(LedgerEntry.transaction_id == payouts[0].id)
                ).all()
            )
        ) == 2

    # 2. Conflicting concurrent keys on same payment.
    with sf() as session:
        _cl2, acct2, payment2, _a2, _g2 = _seed_pg_ready_payment(session, keyring)
    executor2 = Principal(
        principal_id="pg4e-op-e",
        principal_type=PrincipalType.OPERATOR,
        authorized_account_ids=frozenset({acct2}),
    )

    def _run_diff(idx: int) -> str:
        with sf() as worker_session:
            try:
                ExecutionService.execute_payment(
                    worker_session,
                    payment2,
                    PaymentExecuteRequest(
                        execution_idempotency_key=f"pg4e-race-diff-{idx}-{uuid.uuid4().hex[:6]}"
                    ),
                    executor2,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return "executed"
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        diff_outcomes = sorted(pool.map(_run_diff, [0, 1]))

    assert diff_outcomes == ["conflict", "executed"]
    with sf() as session:
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_concurrent_revocation_vs_execution_is_deterministic(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Racing approval revocation against execution yields a single consistent outcome."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    with sf() as session:
        _cl_id, acct_id, payment_id, approval_id, gb_id = _seed_pg_ready_payment(
            session, keyring
        )

    executor = Principal(
        principal_id="pg4e-op-e",
        principal_type=PrincipalType.OPERATOR,
        authorized_account_ids=frozenset({acct_id}),
    )
    approver = Principal(principal_id="pg4e-appr-a", principal_type=PrincipalType.APPROVER)

    def _do_exec() -> str:
        with sf() as s:
            try:
                ExecutionService.execute_payment(
                    s,
                    payment_id,
                    PaymentExecuteRequest(execution_idempotency_key=f"pg4e-revrace-{uuid.uuid4().hex[:8]}"),
                    executor,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return "executed"
            except (ConflictError, InvalidStateTransitionError):
                return "blocked"

    def _do_revoke() -> str:
        with sf() as s:
            try:
                ApprovalService.revoke_approval(
                    s,
                    approval_id,
                    ApprovalRevokeRequest(revocation_reason="Race revoke"),
                    approver,
                )
                return "revoked"
            except (ConflictError, InvalidStateTransitionError):
                return "blocked"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_exec = pool.submit(_do_exec)
        f_rev = pool.submit(_do_revoke)
        _ = f_exec.result()
        _ = f_rev.result()

    with sf() as session:
        payment = session.get(Payment, payment_id)
        approval = session.get(Approval, approval_id)
        gb = session.get(ReviewClearance, gb_id)
        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        assert payment is not None and approval is not None and gb is not None and res is not None
        if payment.status == PaymentStatus.EXECUTED.value:
            assert approval.status == ApprovalStatus.CONSUMED.value
            assert gb.status == ReviewClearanceStatus.CONSUMED.value
            assert res.status == PaymentReservationStatus.CONSUMED.value
        else:
            assert payment.status == PaymentStatus.CANCELLED.value
            assert approval.status == ApprovalStatus.REVOKED.value
            assert gb.status == ReviewClearanceStatus.INVALIDATED.value
            assert res.status == PaymentReservationStatus.RELEASED.value
            assert payment.transaction_id is None

        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_tx1_rollback_leaves_no_partial_updates_and_triggers_enforce_sod(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Simulated Tx1 failure rolls back ledger/payment cleanly; DB triggers block direct bad writes."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    with sf() as session:
        _cl_id, acct_id, payment_id, approval_id, gb_id = _seed_pg_ready_payment(
            session, keyring, with_gate_a=True
        )
        executor = Principal(
            principal_id="pg4e-op-e",
            principal_type=PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({acct_id}),
        )

        # Simulated failure during Tx1 posting -> Payment='failed', 0 ledger payout tx.
        def _boom(*_args: object, **_kwargs: object) -> None:
            raise LedgerIntegrityError("PG simulated mid-Tx1 failure")

        monkeypatch.setattr(LedgerService, "post_simulated_payout_flush_only", _boom)
        try:
            with pytest.raises(LedgerIntegrityError):
                ExecutionService.execute_payment(
                    session,
                    payment_id,
                    PaymentExecuteRequest(execution_idempotency_key="pg4e-rollback-k"),
                    executor,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
        finally:
            monkeypatch.undo()

        session.expire_all()
        p = session.get(Payment, payment_id)
        a = session.get(Approval, approval_id)
        gb = session.get(ReviewClearance, gb_id)
        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        e = session.scalar(
            select(PaymentExecution).where(PaymentExecution.payment_id == payment_id)
        )
        tx_missing = session.scalar(
            select(Transaction).where(Transaction.idempotency_key == "pg4e-rollback-k")
        )
        assert p is not None and p.status == PaymentStatus.FAILED.value
        assert p.transaction_id is None
        assert a is not None and a.status == ApprovalStatus.REVOKED.value
        assert gb is not None and gb.status == ReviewClearanceStatus.INVALIDATED.value
        assert res is not None and res.status == PaymentReservationStatus.RELEASED.value
        assert e is not None and e.status == PaymentExecutionStatus.FAILED_TERMINAL.value
        assert tx_missing is None
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True

    # Direct SQL trigger probes on a fresh ready payment.
    with sf() as session:
        _cl2, acct2, pay2, appr2, gb2 = _seed_pg_ready_payment(
            session, keyring, with_gate_a=True, proposed_by_id="pg4e-prop-t"
        )
        now = clock.utc_now()
        # Trigger blocks SoD violations E == P, A, R, GA.
        for bad_exec_id in ("pg4e-prop-t", "pg4e-appr-a", "pg4e-appr-r", "pg4e-appr-ga"):
            with pytest.raises(DBAPIError):
                session.add(
                    PaymentExecution(
                        payment_id=pay2,
                        approval_id=appr2,
                        review_clearance_id=gb2,
                        execution_idempotency_key=f"trig-sod-{uuid.uuid4().hex[:8]}",
                        attempt_number=1,
                        execution_fingerprint="d" * 64,
                        transaction_id=None,
                        executor_type=PrincipalType.ADMIN.value,
                        executor_id=bad_exec_id,
                        status=PaymentExecutionStatus.IN_PROGRESS.value,
                        started_at=now,
                        updated_at=now,
                    )
                )
                session.flush()
            session.rollback()

        # Trigger blocks idempotency key reuse across different payment/fingerprint/executor.
        with pytest.raises(DBAPIError):
            session.add(
                PaymentExecution(
                    payment_id=pay2,
                    approval_id=appr2,
                    review_clearance_id=gb2,
                    execution_idempotency_key="pg4e-rollback-k",
                    attempt_number=1,
                    execution_fingerprint="e" * 64,
                    transaction_id=None,
                    executor_type=PrincipalType.OPERATOR.value,
                    executor_id="pg4e-op-e",
                    status=PaymentExecutionStatus.IN_PROGRESS.value,
                    started_at=now,
                    updated_at=now,
                )
            )
            session.flush()
        session.rollback()

        # Runtime DELETE privilege / append-only trigger blocks deleting payment_executions.
        existing_exec = session.scalar(
            select(PaymentExecution).where(PaymentExecution.payment_id == payment_id)
        )
        assert existing_exec is not None
        with pytest.raises(DBAPIError):
            session.delete(existing_exec)
            session.flush()
        session.rollback()

        # Trigger blocks simulated_payout without request_fingerprint.
        with pytest.raises(DBAPIError):
            session.add(
                Transaction(
                    reference_code=f"TX-BAD-{uuid.uuid4().hex[:8]}",
                    idempotency_key=f"tx-nofp-{uuid.uuid4().hex[:8]}",
                    current_attempt_id=uuid.uuid4(),
                    source_account_id=acct2,
                    destination_account_id=_cl2,
                    transaction_type=TransactionType.SIMULATED_PAYOUT.value,
                    status=TransactionStatus.PENDING.value,
                    amount_minor=1_000,
                    currency="INR",
                    initiated_by="pg4e-op-e",
                    request_fingerprint=None,
                    created_at=now,
                )
            )
            session.flush()
        session.rollback()
