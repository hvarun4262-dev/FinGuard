"""Live PostgreSQL integration & concurrency tests for Stage 4F Phase 2 reconciliation.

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
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import Principal, PrincipalType
from app.db import create_session_factory
from app.exceptions import (
    ConflictError,
    ExecutionOutcomeUncertainError,
    InvalidStateTransitionError,
)
from app.models import (
    Account,
    Approval,
    AuditEvent,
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
    TransactionType,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.approval import PaymentApproveRequest, PaymentReviewRequest
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.execution import PaymentExecuteRequest, PaymentReconcileRequest
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.execution_service import (
    DEFAULT_CLEARING_ACCOUNT_NUMBER,
    ExecutionService,
    compute_execution_fingerprint,
)
from app.services.ledger_service import LedgerService
from tests.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

_PG_SECRET_HEX = "dd" * 32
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
                key_id="pg4f-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_PG_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="pg4f-k1",
    )


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="pg4f-policy-v1",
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
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    cfg = _policy_config()
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    clearing = session.scalar(
        select(Account).where(Account.account_number == DEFAULT_CLEARING_ACCOUNT_NUMBER)
    )
    if clearing is None:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="PG 4F Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
    suffix = uuid.uuid4().hex[:8]
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-4F-{suffix}",
            owner_name="PG 4F Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-4f-fund-{uuid.uuid4().hex[:10]}",
            source_account_id=clearing.id,
            destination_account_id=account.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=5_000_000,
            currency="INR",
            description="PG Stage 4F opening balance",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-4F-{suffix}",
        legal_name="PG 4F Vendor Pvt Ltd",
        display_name="PG 4F Vendor",
        bank_name="Synthetic PG Bank",
        bank_account_number=f"7744{suffix}",
        routing_code=f"SP4F{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now,
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    invoice = Invoice(
        invoice_number=f"INV-4F-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=200_000,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="PG Stage 4F invoice",
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    session.add_all([beneficiary, invoice])
    session.flush()
    payment = Payment(
        payment_reference=f"PAY-4F-{suffix}",
        idempotency_key=f"idem-4f-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=200_000,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id="pg4f-op-p",
        purpose="PG Stage 4F payout",
        created_at=now,
        updated_at=now,
    )
    session.add(payment)
    session.flush()
    gw_audit = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="gateway.payment.allowed",
            outcome=AuditOutcome.ALLOWED,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=account.id,
            payment_id=payment.id,
            details={
                "policy_config_version": cfg.config_version,
                "policy_config_hash": cfg.compute_hash(),
                "reason_codes": ["GATEWAY_ALLOW"],
            },
        ),
    )
    payment.status = PaymentStatus.GATEWAY_APPROVED.value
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
        )
    )
    session.commit()

    appr = ApprovalService.approve_payment(
        session,
        payment.id,
        PaymentApproveRequest(),
        Principal(principal_id="pg4f-appr-a", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    gb = ApprovalService.submit_review(
        session,
        payment.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="PG 4F Gate B clearance",
            expected_payload_hash=appr.approval.payload_hash,
        ),
        Principal(principal_id="pg4f-appr-r", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    return (
        clearing.id,
        account.id,
        beneficiary.id,
        invoice.id,
        payment.id,
        appr.approval.id,
        gb.review_clearance.id,
    )


def _insert_pg_stale_in_progress(
    session: Session,
    *,
    clearing_id: uuid.UUID,
    account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    invoice_id: uuid.UUID,
    payment_id: uuid.UUID,
    approval_id: uuid.UUID,
    gb_id: uuid.UUID,
    key: str,
    executor_id: str = "pg4f-op-e",
) -> uuid.UUID:
    payment = session.get(Payment, payment_id)
    approval = session.get(Approval, approval_id)
    gb = session.get(ReviewClearance, gb_id)
    assert payment is not None and approval is not None and gb is not None
    assert payment.gateway_decision_audit_id is not None
    fp = compute_execution_fingerprint(
        payment_id=payment_id,
        invoice_id=invoice_id,
        source_account_id=account_id,
        destination_account_id=clearing_id,
        beneficiary_id=beneficiary_id,
        amount_minor=payment.amount_minor,
        currency=payment.currency,
        approval_id=approval_id,
        approval_payload_hash=approval.payload_hash,
        review_clearance_id=gb_id,
        review_bound_payload_hash=gb.bound_payload_hash,
        gateway_decision_audit_id=payment.gateway_decision_audit_id,
    )
    now = clock.utc_now()
    exec_id = uuid.uuid4()
    ev = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="payment.execution.started",
            outcome=AuditOutcome.INFO,
            actor_type=PrincipalType.OPERATOR.value,
            actor_id=executor_id,
            account_id=account_id,
            payment_id=payment_id,
            attempt_id=exec_id,
            details={"execution_id": exec_id, "execution_fingerprint": fp},
        ),
    )
    session.add(
        PaymentExecution(
            id=exec_id,
            payment_id=payment_id,
            approval_id=approval_id,
            review_clearance_id=gb_id,
            execution_idempotency_key=key,
            attempt_number=1,
            execution_fingerprint=fp,
            transaction_id=None,
            executor_type=PrincipalType.OPERATOR.value,
            executor_id=executor_id,
            status=PaymentExecutionStatus.IN_PROGRESS.value,
            started_at=now,
            updated_at=now,
            audit_event_id=ev.id,
        )
    )
    session.commit()
    return exec_id


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_reconcile_succeeded_non_posting_and_retry_history(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify PostgreSQL reconciliation for succeeded, stale non-posting, and safe retry."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    # 1. Reconcile successfully posted execution (idempotent, no second posting).
    with sf() as session:
        _cl, acct_id, _b, _i, pay_id, _a, _gb = _seed_pg_ready_payment(session, keyring)
        exec_p = Principal(
            principal_id="pg4f-op-e",
            principal_type=PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({acct_id}),
        )
        ex = ExecutionService.execute_payment(
            session, pay_id, PaymentExecuteRequest(execution_idempotency_key="pg4f-ok-1"),
            exec_p, approval_keyring=keyring, policy_config=cfg,
        )
        rec = ExecutionService.reconcile_payment_execution(
            session, pay_id, PaymentReconcileRequest(),
            Principal(
                principal_id="pg4f-admin",
                principal_type=PrincipalType.ADMIN,
                authorized_account_ids=frozenset({acct_id}),
            ),
            approval_keyring=keyring, policy_config=cfg,
        )
        assert rec.outcome == PaymentExecutionStatus.SUCCEEDED
        assert rec.already_resolved is True
        assert rec.transaction_id == ex.transaction_id

    # 2. Reconcile stale in_progress -> failed_retryable, retry increments attempt_number to 2.
    with sf() as session:
        cl_id, acct_id, ben_id, inv_id, pay_id, appr_id, gb_id = _seed_pg_ready_payment(session, keyring)
        exec_id = _insert_pg_stale_in_progress(
            session,
            clearing_id=cl_id,
            account_id=acct_id,
            beneficiary_id=ben_id,
            invoice_id=inv_id,
            payment_id=pay_id,
            approval_id=appr_id,
            gb_id=gb_id,
            key="pg4f-stale-1",
        )
        rec_p = Principal(
            principal_id="pg4f-op-r",
            principal_type=PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({acct_id}),
        )
        rec_res = ExecutionService.reconcile_payment_execution(
            session, pay_id, PaymentReconcileRequest(), rec_p,
            approval_keyring=keyring, policy_config=cfg,
        )
        assert rec_res.outcome == PaymentExecutionStatus.FAILED_RETRYABLE
        assert rec_res.safe_to_retry is True
        assert rec_res.payment_status == PaymentStatus.APPROVED

        retried = ExecutionService.execute_payment(
            session, pay_id, PaymentExecuteRequest(execution_idempotency_key="pg4f-stale-1"),
            Principal(
                principal_id="pg4f-op-e",
                principal_type=PrincipalType.OPERATOR,
                authorized_account_ids=frozenset({acct_id}),
            ),
            approval_keyring=keyring, policy_config=cfg,
        )
        assert retried.payment_status == PaymentStatus.EXECUTED
        assert retried.execution.attempt_number == 2
        assert retried.execution.id != exec_id

        attempt1 = session.get(PaymentExecution, exec_id)
        assert attempt1 is not None
        assert attempt1.status == PaymentExecutionStatus.FAILED_RETRYABLE.value
        assert attempt1.attempt_number == 1

        # Trigger blocks mutating resolved attempt1 outcome fields.
        with pytest.raises(DBAPIError):
            attempt1.failure_code = "TAMPERED_CODE"
            session.flush()
        session.rollback()

        with pytest.raises(DBAPIError):
            attempt1.status = PaymentExecutionStatus.SUCCEEDED.value
            attempt1.transaction_id = retried.transaction_id
            session.flush()
        session.rollback()

        payouts = list(
            session.scalars(
                select(Transaction).where(
                    Transaction.idempotency_key == "pg4f-stale-1",
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value,
                )
            ).all()
        )
        assert len(payouts) == 1
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_reconcile_terminal_and_uncertain_missing_keyring(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify frozen account reconciles to failed_terminal and missing keyring fails closed 503."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    # Missing keyring during reconciliation -> uncertain (503), payment stays approved.
    with sf() as session:
        cl_id, acct_id, ben_id, inv_id, pay_id, appr_id, gb_id = _seed_pg_ready_payment(session, keyring)
        _insert_pg_stale_in_progress(
            session,
            clearing_id=cl_id,
            account_id=acct_id,
            beneficiary_id=ben_id,
            invoice_id=inv_id,
            payment_id=pay_id,
            approval_id=appr_id,
            gb_id=gb_id,
            key="pg4f-nokey-1",
        )
        with pytest.raises(ExecutionOutcomeUncertainError):
            ExecutionService.reconcile_payment_execution(
                session,
                pay_id,
                PaymentReconcileRequest(),
                Principal(
                    principal_id="pg4f-admin",
                    principal_type=PrincipalType.ADMIN,
                    authorized_account_ids=frozenset({acct_id}),
                ),
                approval_keyring=None,
                policy_config=cfg,
            )
        session.expire_all()
        assert session.get(Payment, pay_id).status == PaymentStatus.APPROVED.value  # type: ignore[union-attr]
        exec_row = session.scalar(select(PaymentExecution).where(PaymentExecution.payment_id == pay_id))
        assert exec_row is not None and exec_row.status == PaymentExecutionStatus.UNCERTAIN.value

        # Freeze account, then reconcile with keyring -> failed_terminal + Payment='failed' + hold released.
        acct = session.get(Account, acct_id)
        assert acct is not None
        acct.status = AccountStatus.FROZEN.value
        session.commit()

        term = ExecutionService.reconcile_payment_execution(
            session,
            pay_id,
            PaymentReconcileRequest(),
            Principal(
                principal_id="pg4f-admin",
                principal_type=PrincipalType.ADMIN,
                authorized_account_ids=frozenset({acct_id}),
            ),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert term.outcome == PaymentExecutionStatus.FAILED_TERMINAL
        assert term.payment_status == PaymentStatus.FAILED
        session.expire_all()
        assert session.get(Approval, appr_id).status == ApprovalStatus.REVOKED.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb_id).status == ReviewClearanceStatus.INVALIDATED.value  # type: ignore[union-attr]
        res = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay_id))
        assert res is not None and res.status == PaymentReservationStatus.RELEASED.value
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_concurrent_reconcile_and_execute_races(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Serialize concurrent reconcile-vs-reconcile and reconcile-vs-execute safely."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    cfg = _policy_config()

    # Race 1: Two concurrent identical reconciliation requests -> single resolution audit.
    with sf() as session:
        cl_id, acct_id, ben_id, inv_id, pay_id, appr_id, gb_id = _seed_pg_ready_payment(session, keyring)
        _insert_pg_stale_in_progress(
            session,
            clearing_id=cl_id,
            account_id=acct_id,
            beneficiary_id=ben_id,
            invoice_id=inv_id,
            payment_id=pay_id,
            approval_id=appr_id,
            gb_id=gb_id,
            key="pg4f-race-rec",
        )

    def _run_rec(idx: int) -> tuple[str, bool]:
        with sf() as s:
            r = ExecutionService.reconcile_payment_execution(
                s,
                pay_id,
                PaymentReconcileRequest(),
                Principal(
                    principal_id=f"pg4f-rec-{idx}",
                    principal_type=PrincipalType.OPERATOR,
                    authorized_account_ids=frozenset({acct_id}),
                ),
                approval_keyring=keyring,
                policy_config=cfg,
            )
            return r.outcome.value, r.already_resolved

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_run_rec, [1, 2]))

    assert all(outcome == "failed_retryable" for outcome, _ in results)
    assert sorted(already for _, already in results) == [False, True]

    with sf() as session:
        rec_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == pay_id,
                    AuditEvent.event_type == "payment.execution.reconciled",
                )
            ).all()
        )
        assert len(rec_events) == 1

    # Race 2: Concurrent reconcile and retry execute after failed_retryable.
    def _run_retry() -> str:
        with sf() as s:
            try:
                res = ExecutionService.execute_payment(
                    s,
                    pay_id,
                    PaymentExecuteRequest(execution_idempotency_key="pg4f-race-rec"),
                    Principal(
                        principal_id="pg4f-op-e",
                        principal_type=PrincipalType.OPERATOR,
                        authorized_account_ids=frozenset({acct_id}),
                    ),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return f"exec:{res.payment_status.value}"
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    def _run_rec_after() -> str:
        with sf() as s:
            try:
                r = ExecutionService.reconcile_payment_execution(
                    s,
                    pay_id,
                    PaymentReconcileRequest(),
                    Principal(
                        principal_id="pg4f-admin",
                        principal_type=PrincipalType.ADMIN,
                        authorized_account_ids=frozenset({acct_id}),
                    ),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return f"rec:{r.outcome.value}"
            except ConflictError:
                return "rec:conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_exec = pool.submit(_run_retry)
        f_rec = pool.submit(_run_rec_after)
        exec_outcome = f_exec.result()
        rec_outcome = f_rec.result()
        # Possible serializations:
        # 1) rec before Tx0 -> ("exec:executed", "rec:failed_retryable")
        # 2) rec after Tx1  -> ("exec:executed", "rec:succeeded")
        # 3) rec between Tx0 and Tx1 -> ("conflict", "rec:failed_retryable"), safe non-posting
        # 4) rec arrives while exec holds payment advisory guard -> ("exec:executed", "rec:conflict")
        assert (exec_outcome, rec_outcome) in {
            ("exec:executed", "rec:failed_retryable"),
            ("exec:executed", "rec:succeeded"),
            ("conflict", "rec:failed_retryable"),
            ("exec:executed", "rec:conflict"),
        }

    # Race 3: Concurrent reconcile and execute on a fresh stale in_progress execution.
    with sf() as session:
        cl2, acct2, ben2, inv2, pay2, appr2, gb2 = _seed_pg_ready_payment(session, keyring)
        _insert_pg_stale_in_progress(
            session,
            clearing_id=cl2,
            account_id=acct2,
            beneficiary_id=ben2,
            invoice_id=inv2,
            payment_id=pay2,
            approval_id=appr2,
            gb_id=gb2,
            key="pg4f-race-ex",
        )

    def _race_ex() -> str:
        with sf() as s:
            try:
                ExecutionService.execute_payment(
                    s,
                    pay2,
                    PaymentExecuteRequest(execution_idempotency_key="pg4f-race-ex"),
                    Principal(
                        principal_id="pg4f-op-e",
                        principal_type=PrincipalType.OPERATOR,
                        authorized_account_ids=frozenset({acct2}),
                    ),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return "executed"
            except ConflictError:
                return "reconciled_conflict"

    def _race_re() -> str:
        with sf() as s:
            try:
                r = ExecutionService.reconcile_payment_execution(
                    s,
                    pay2,
                    PaymentReconcileRequest(),
                    Principal(
                        principal_id="pg4f-admin",
                        principal_type=PrincipalType.ADMIN,
                        authorized_account_ids=frozenset({acct2}),
                    ),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
                return r.outcome.value
            except ConflictError:
                return "rec_conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        fe = pool.submit(_race_ex)
        fr = pool.submit(_race_re)
        fe_res = fe.result()
        fr_res = fr.result()
        # Possible serializations:
        # 1) execute reconciled first -> ("reconciled_conflict", "failed_retryable")
        # 2) reconcile won first, then execute ran attempt 2 -> ("executed", "failed_retryable")
        # 3) reconcile arrived while execute held payment advisory guard -> ("reconciled_conflict", "rec_conflict")
        assert (fe_res, fr_res) in {
            ("reconciled_conflict", "failed_retryable"),
            ("executed", "failed_retryable"),
            ("reconciled_conflict", "rec_conflict"),
        }

    with sf() as session:
        payouts_race2 = list(
            session.scalars(
                select(Transaction).where(
                    Transaction.idempotency_key == "pg4f-race-rec",
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value,
                )
            ).all()
        )
        assert len(payouts_race2) == (1 if exec_outcome == "exec:executed" else 0)
        if payouts_race2:
            assert (
                len(
                    list(
                        session.scalars(
                            select(LedgerEntry).where(
                                LedgerEntry.transaction_id == payouts_race2[0].id
                            )
                        ).all()
                    )
                )
                == 2
            )
        payouts_race3 = list(
            session.scalars(
                select(Transaction).where(
                    Transaction.idempotency_key == "pg4f-race-ex",
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value,
                )
            ).all()
        )
        assert len(payouts_race3) == (1 if fe_res == "executed" else 0)
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_direct_sql_execution_lifecycle_constraints(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Direct SQL cannot bypass payment_executions lifecycle, DELETE, TRUNCATE, or check constraints."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()

    with sf() as session:
        cl_id, acct_id, ben_id, inv_id, pay_id, appr_id, gb_id = _seed_pg_ready_payment(session, keyring)
        exec_id = _insert_pg_stale_in_progress(
            session,
            clearing_id=cl_id,
            account_id=acct_id,
            beneficiary_id=ben_id,
            invoice_id=inv_id,
            payment_id=pay_id,
            approval_id=appr_id,
            gb_id=gb_id,
            key="pg4f-sql-1",
        )

        # Illegal status transition: in_progress -> failed_retryable without completed_at.
        with pytest.raises(DBAPIError):
            session.execute(
                text(
                    "UPDATE public.payment_executions "
                    "SET status = 'failed_retryable', completed_at = NULL "
                    "WHERE id = :id"
                ),
                {"id": exec_id},
            )
            session.flush()
        session.rollback()

        # Blank reconciled_by rejected by CHECK.
        with pytest.raises(DBAPIError):
            session.execute(
                text(
                    "UPDATE public.payment_executions "
                    "SET reconciled_by = '   ' "
                    "WHERE id = :id"
                ),
                {"id": exec_id},
            )
            session.flush()
        session.rollback()

        # DELETE and TRUNCATE rejected for runtime role.
        with pytest.raises(DBAPIError):
            session.execute(
                text("DELETE FROM public.payment_executions WHERE id = :id"),
                {"id": exec_id},
            )
        session.rollback()

        with pytest.raises(DBAPIError):
            session.execute(text("TRUNCATE TABLE public.payment_executions"))
        session.rollback()

        # Illegal transition out of uncertain: uncertain -> in_progress rejected by trigger.
        session.execute(
            text(
                "UPDATE public.payment_executions "
                "SET status = 'uncertain', failure_code = 'TEST_UNC' "
                "WHERE id = :id"
            ),
            {"id": exec_id},
        )
        session.commit()

        with pytest.raises(DBAPIError):
            session.execute(
                text(
                    "UPDATE public.payment_executions "
                    "SET status = 'in_progress' "
                    "WHERE id = :id"
                ),
                {"id": exec_id},
            )
            session.flush()
        session.rollback()
