"""Unit tests for Stage 4F Phase 2 execution reconciliation and safe recovery."""

from collections.abc import Generator
from contextlib import contextmanager
from datetime import timedelta, timezone
from typing import Any
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import Principal, PrincipalType
from app.config import Settings
from app.db import Base, create_db_engine, create_session_factory
from app.exceptions import (
    ConflictError,
    ExecutionOutcomeUncertainError,
    IdempotencyConflictError,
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
    LedgerEntryType,
    PaymentExecutionStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    SigningAlgorithm,
    SigningKeyStatus,
    TransactionStatus,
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

_KEY_HEX = "55" * 32


def _make_keyring(*, key_id: str = "rec-k1") -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id=key_id,
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_KEY_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id=key_id,
    )


def _make_policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="rec-policy-v1",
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


def _principal(
    principal_id: str,
    ptype: PrincipalType,
    *,
    authorized_account_ids: frozenset[uuid.UUID] = frozenset(),
) -> Principal:
    return Principal(
        principal_id=principal_id,
        principal_type=ptype,
        authorized_account_ids=authorized_account_ids,
    )


@pytest.fixture
def db_factory() -> Generator[sessionmaker[Session], None, None]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    try:
        yield factory
    finally:
        engine.dispose()


def _prepare_ready_payment(
    session: Session,
    keyring: ApprovalKeyring,
    *,
    amount_minor: int = 200_000,
    funding_minor: int = 1_000_000,
    approval_ttl_seconds: int = 900,
    review_ttl_seconds: int = 900,
    policy_config: PolicyConfiguration | None = None,
) -> tuple[Account, Account, Beneficiary, Invoice, Payment, Approval, ReviewClearance]:
    cfg = policy_config or _make_policy_config()
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    clearing = session.scalar(
        select(Account).where(Account.account_number == DEFAULT_CLEARING_ACCOUNT_NUMBER)
    )
    if clearing is None:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="Test Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
    suffix = uuid.uuid4().hex[:8]
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-REC-{suffix}",
            owner_name="Rec Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-rec-{uuid.uuid4().hex[:10]}",
            source_account_id=clearing.id,
            destination_account_id=account.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=funding_minor,
            currency="INR",
            description="Stage 4F reconciliation unit test funding",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-RC-{suffix}",
        legal_name="Rec Vendor Pvt Ltd",
        display_name="Rec Vendor",
        bank_name="Synthetic Bank",
        bank_account_number=f"9922{suffix}",
        routing_code=f"SYRC{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(days=2),
        created_by="admin-seed",
        created_at=now - timedelta(days=2),
        updated_at=now - timedelta(days=2),
    )
    invoice = Invoice(
        invoice_number=f"INV-RC-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=now.date() - timedelta(days=3),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="Stage 4F unit test invoice",
        created_by="admin-seed",
        created_at=now - timedelta(days=1),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([beneficiary, invoice])
    session.flush()

    payment = Payment(
        payment_reference=f"PAY-RC-{suffix}",
        idempotency_key=f"idem-rc-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=amount_minor,
        currency="INR",
        status=PaymentStatus.GATEWAY_APPROVED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id="rec-op-p",
        purpose="Stage 4F reconciliation payout",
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
    payment.gateway_decision_audit_id = gw_audit.id
    session.add(
        PaymentReservation(
            payment_id=payment.id,
            source_account_id=account.id,
            amount_minor=amount_minor,
            currency="INR",
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=now,
        )
    )
    session.commit()

    appr_resp = ApprovalService.approve_payment(
        session,
        payment.id,
        PaymentApproveRequest(),
        _principal("rec-appr-a", PrincipalType.APPROVER),
        approval_keyring=keyring,
        approval_ttl_seconds=approval_ttl_seconds,
        policy_config=cfg,
    )
    gb_resp = ApprovalService.submit_review(
        session,
        payment.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="Cleared for Stage 4F unit test",
            expected_payload_hash=appr_resp.approval.payload_hash,
        ),
        _principal("rec-appr-r", PrincipalType.APPROVER),
        approval_keyring=keyring,
        review_ttl_seconds=review_ttl_seconds,
        policy_config=cfg,
    )
    session.expire_all()
    p_row = session.get(Payment, payment.id)
    a_row = session.get(Approval, appr_resp.approval.id)
    gb_row = session.get(ReviewClearance, gb_resp.review_clearance.id)
    assert p_row is not None and a_row is not None and gb_row is not None
    return clearing, account, beneficiary, invoice, p_row, a_row, gb_row


def _insert_stale_execution(
    session: Session,
    *,
    clearing: Account,
    account: Account,
    beneficiary: Beneficiary,
    invoice: Invoice,
    payment: Payment,
    approval: Approval,
    gate_b: ReviewClearance,
    idempotency_key: str,
    status: PaymentExecutionStatus = PaymentExecutionStatus.IN_PROGRESS,
    attempt_number: int = 1,
    executor_type: PrincipalType = PrincipalType.OPERATOR,
    executor_id: str = "rec-op-e",
    failure_code: str | None = None,
    failure_reason: str | None = None,
    fingerprint_override: str | None = None,
) -> PaymentExecution:
    assert payment.gateway_decision_audit_id is not None
    fp = fingerprint_override or compute_execution_fingerprint(
        payment_id=payment.id,
        invoice_id=invoice.id,
        source_account_id=account.id,
        destination_account_id=clearing.id,
        beneficiary_id=beneficiary.id,
        amount_minor=payment.amount_minor,
        currency=payment.currency,
        approval_id=approval.id,
        approval_payload_hash=approval.payload_hash,
        review_clearance_id=gate_b.id,
        review_bound_payload_hash=gate_b.bound_payload_hash,
        gateway_decision_audit_id=payment.gateway_decision_audit_id,
    )
    now = clock.utc_now()
    exec_id = uuid.uuid4()
    started_audit = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="payment.execution.started",
            outcome=AuditOutcome.INFO,
            actor_type=executor_type.value,
            actor_id=executor_id,
            account_id=account.id,
            payment_id=payment.id,
            attempt_id=exec_id,
            details={"execution_id": exec_id, "execution_fingerprint": fp},
        ),
    )
    row = PaymentExecution(
        id=exec_id,
        payment_id=payment.id,
        approval_id=approval.id,
        review_clearance_id=gate_b.id,
        execution_idempotency_key=idempotency_key,
        attempt_number=attempt_number,
        execution_fingerprint=fp,
        transaction_id=None,
        executor_type=executor_type.value,
        executor_id=executor_id,
        status=status.value,
        failure_code=failure_code,
        failure_reason=failure_reason,
        started_at=now,
        updated_at=now,
        completed_at=None,
        reconciled_at=None,
        reconciled_by=None,
        audit_event_id=started_audit.id,
    )
    session.add(row)
    session.commit()
    return row


def test_reconcile_successful_execution_and_idempotent_already_resolved(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        op_exec = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        op_rec = _principal("rec-op-r", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))

        exec_resp = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="rec-ok-1"),
            op_exec,
            approval_keyring=keyring,
            policy_config=cfg,
        )

        # Simulate stale in_progress execution row when Tx1 actually committed.
        exec_row = session.get(PaymentExecution, exec_resp.execution.id)
        assert exec_row is not None
        exec_row.status = PaymentExecutionStatus.IN_PROGRESS.value
        exec_row.transaction_id = None
        exec_row.completed_at = None
        session.commit()

        rec_resp = ExecutionService.reconcile_payment_execution(
            session,
            pay.id,
            PaymentReconcileRequest(execution_idempotency_key="rec-ok-1"),
            op_rec,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert rec_resp.outcome == PaymentExecutionStatus.SUCCEEDED
        assert rec_resp.already_resolved is False
        assert rec_resp.safe_to_retry is False
        assert rec_resp.transaction_id == exec_resp.transaction_id
        assert rec_resp.reconciled_by == "rec-op-r"
        assert rec_resp.reconciled_at is not None

        # Repeated reconciliation is idempotent and emits zero duplicate resolution audits.
        audit_count_before = len(
            list(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.payment_id == pay.id,
                        AuditEvent.event_type == "payment.execution.reconciled",
                    )
                ).all()
            )
        )
        assert audit_count_before == 1

        rec_repeat = ExecutionService.reconcile_payment_execution(
            session,
            pay.id,
            PaymentReconcileRequest(),
            op_rec,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert rec_repeat.outcome == PaymentExecutionStatus.SUCCEEDED
        assert rec_repeat.already_resolved is True
        assert rec_repeat.transaction_id == exec_resp.transaction_id
        audit_count_after = len(
            list(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.payment_id == pay.id,
                        AuditEvent.event_type == "payment.execution.reconciled",
                    )
                ).all()
            )
        )
        assert audit_count_after == 1

        # Zero duplicate payout transactions posted.
        payout_txs = list(
            session.scalars(
                select(Transaction).where(
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                )
            ).all()
        )
        assert len(payout_txs) == 1
        assert AuditService.verify_chain(session).is_valid is True


def test_reconcile_proven_non_posting_retryable_and_safe_retry_attempt_numbering(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        cl, acc, ben, inv, pay, appr, gb = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        stale = _insert_stale_execution(
            session,
            clearing=cl,
            account=acc,
            beneficiary=ben,
            invoice=inv,
            payment=pay,
            approval=appr,
            gate_b=gb,
            idempotency_key="rec-nonpost-1",
            status=PaymentExecutionStatus.IN_PROGRESS,
        )
        op_exec = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        op_rec = _principal("rec-op-2", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))

        rec_resp = ExecutionService.reconcile_payment_execution(
            session,
            pay.id,
            PaymentReconcileRequest(),
            op_rec,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert rec_resp.outcome == PaymentExecutionStatus.FAILED_RETRYABLE
        assert rec_resp.safe_to_retry is True
        assert rec_resp.already_resolved is False
        assert rec_resp.payment_status == PaymentStatus.APPROVED

        session.expire_all()
        assert session.get(Approval, appr.id).status == ApprovalStatus.ACTIVE.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb.id).status == ReviewClearanceStatus.CLEARED.value  # type: ignore[union-attr]
        res_row = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == pay.id)
        )
        assert res_row is not None and res_row.status == PaymentReservationStatus.ACTIVE.value

        # Retry eligibility & reconciliation audit events recorded.
        ev_types = set(
            session.scalars(
                select(AuditEvent.event_type).where(AuditEvent.payment_id == pay.id)
            ).all()
        )
        assert "payment.execution.reconciliation_started" in ev_types
        assert "payment.execution.interrupted" in ev_types
        assert "payment.execution.retry_eligible" in ev_types
        assert "payment.execution.reconciled" in ev_types

        # Safe retry creates attempt_number=2 and preserves attempt 1 intact.
        exec_resp = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="rec-nonpost-1"),
            op_exec,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert exec_resp.payment_status == PaymentStatus.EXECUTED
        assert exec_resp.execution.attempt_number == 2
        assert exec_resp.execution.id != stale.id

        attempt1 = session.get(PaymentExecution, stale.id)
        assert attempt1 is not None
        assert attempt1.status == PaymentExecutionStatus.FAILED_RETRYABLE.value
        assert attempt1.attempt_number == 1
        assert attempt1.reconciled_by == "rec-op-2"
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


def test_reconcile_non_posting_terminal_cases(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()

    # Expired approval -> failed_terminal (approval=expired, payment=failed, reservation=released).
    with db_factory() as session:
        cl, acc, ben, inv, pay, appr, gb = _prepare_ready_payment(
            session, keyring, policy_config=cfg, approval_ttl_seconds=60, review_ttl_seconds=60
        )
        _insert_stale_execution(
            session,
            clearing=cl,
            account=acc,
            beneficiary=ben,
            invoice=inv,
            payment=pay,
            approval=appr,
            gate_b=gb,
            idempotency_key="rec-term-exp-a",
            status=PaymentExecutionStatus.UNCERTAIN,
        )
        future = clock.utc_now() + timedelta(seconds=120)
        monkeypatch.setattr(clock, "utc_now", lambda: future.replace(tzinfo=timezone.utc))
        try:
            resp = ExecutionService.reconcile_payment_execution(
                session,
                pay.id,
                PaymentReconcileRequest(),
                _principal("rec-admin", PrincipalType.ADMIN, authorized_account_ids=frozenset({acc.id})),
                approval_keyring=keyring,
                policy_config=cfg,
            )
        finally:
            monkeypatch.undo()

        assert resp.outcome == PaymentExecutionStatus.FAILED_TERMINAL
        assert resp.safe_to_retry is False
        assert resp.payment_status == PaymentStatus.FAILED
        session.expire_all()
        assert session.get(Approval, appr.id).status == ApprovalStatus.EXPIRED.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb.id).status == ReviewClearanceStatus.EXPIRED.value  # type: ignore[union-attr]
        res = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay.id))
        assert res is not None and res.status == PaymentReservationStatus.RELEASED.value

    # Expired Gate B clearance while approval still active -> failed_terminal (approval=revoked, gb=expired).
    with db_factory() as session:
        cl, acc, ben, inv, pay, appr, gb = _prepare_ready_payment(
            session, keyring, policy_config=cfg, approval_ttl_seconds=900, review_ttl_seconds=60
        )
        _insert_stale_execution(
            session,
            clearing=cl,
            account=acc,
            beneficiary=ben,
            invoice=inv,
            payment=pay,
            approval=appr,
            gate_b=gb,
            idempotency_key="rec-term-exp-gb",
            status=PaymentExecutionStatus.IN_PROGRESS,
        )
        future = clock.utc_now() + timedelta(seconds=120)
        monkeypatch.setattr(clock, "utc_now", lambda: future.replace(tzinfo=timezone.utc))
        try:
            resp = ExecutionService.reconcile_payment_execution(
                session,
                pay.id,
                PaymentReconcileRequest(),
                _principal("rec-admin", PrincipalType.ADMIN, authorized_account_ids=frozenset({acc.id})),
                approval_keyring=keyring,
                policy_config=cfg,
            )
        finally:
            monkeypatch.undo()

        assert resp.outcome == PaymentExecutionStatus.FAILED_TERMINAL
        session.expire_all()
        assert session.get(Approval, appr.id).status == ApprovalStatus.REVOKED.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb.id).status == ReviewClearanceStatus.EXPIRED.value  # type: ignore[union-attr]

    # Frozen source account -> failed_terminal.
    with db_factory() as session:
        cl, acc, ben, inv, pay, appr, gb = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        _insert_stale_execution(
            session,
            clearing=cl,
            account=acc,
            beneficiary=ben,
            invoice=inv,
            payment=pay,
            approval=appr,
            gate_b=gb,
            idempotency_key="rec-term-frozen",
            status=PaymentExecutionStatus.IN_PROGRESS,
        )
        acc.status = AccountStatus.FROZEN.value
        session.commit()

        resp = ExecutionService.reconcile_payment_execution(
            session,
            pay.id,
            PaymentReconcileRequest(),
            _principal("rec-admin", PrincipalType.ADMIN, authorized_account_ids=frozenset({acc.id})),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert resp.outcome == PaymentExecutionStatus.FAILED_TERMINAL
        assert resp.payment_status == PaymentStatus.FAILED

    # Mismatched execution fingerprint on non-posted execution -> failed_terminal.
    with db_factory() as session:
        cl, acc, ben, inv, pay, appr, gb = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        _insert_stale_execution(
            session,
            clearing=cl,
            account=acc,
            beneficiary=ben,
            invoice=inv,
            payment=pay,
            approval=appr,
            gate_b=gb,
            idempotency_key="rec-term-fp",
            status=PaymentExecutionStatus.IN_PROGRESS,
            fingerprint_override="f" * 64,
        )
        resp = ExecutionService.reconcile_payment_execution(
            session,
            pay.id,
            PaymentReconcileRequest(),
            _principal("rec-admin", PrincipalType.ADMIN, authorized_account_ids=frozenset({acc.id})),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert resp.outcome == PaymentExecutionStatus.FAILED_TERMINAL
        assert resp.reason_code == "EXECUTION_FINGERPRINT_MISMATCH"


@contextmanager
def _isolated_sqlite_session() -> Generator[Session, None, None]:
    """Provide a fresh in-memory SQLite session so corrupted fixtures do not bleed across sub-cases."""
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    try:
        with factory() as session:
            yield session
    finally:
        engine.dispose()


def test_reconcile_contradictory_states_remain_uncertain_fail_closed() -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()

    def _assert_uncertain(
        session: Session,
        payment_id: uuid.UUID,
        account_id: uuid.UUID,
        expected_code: str,
    ) -> None:
        with pytest.raises(ExecutionOutcomeUncertainError) as exc_info:
            ExecutionService.reconcile_payment_execution(
                session,
                payment_id,
                PaymentReconcileRequest(),
                _principal("rec-op-r", PrincipalType.OPERATOR, authorized_account_ids=frozenset({account_id})),
                approval_keyring=keyring,
                policy_config=cfg,
            )
        assert exc_info.value.reason_code == expected_code

    # 1. Executed payment with bad fingerprint on execution row.
    with _isolated_sqlite_session() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-fp-1"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        assert row is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        row.execution_fingerprint = "0" * 64
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "EXECUTION_FINGERPRINT_MISMATCH")
        assert session.get(Payment, pay.id).status == PaymentStatus.EXECUTED.value  # type: ignore[union-attr]

    # 2. Executed payment with missing ledger entries.
    with _isolated_sqlite_session() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-le-0"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        assert row is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        for entry in session.scalars(select(LedgerEntry).where(LedgerEntry.transaction_id == ex.transaction_id)).all():
            session.delete(entry)
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "LEDGER_ENTRY_COUNT_MISMATCH")

    # 3. Executed payment with wrong debit/credit direction.
    with _isolated_sqlite_session() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-dir-1"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        assert row is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        e1 = session.scalar(select(LedgerEntry).where(LedgerEntry.transaction_id == ex.transaction_id, LedgerEntry.entry_index == 1))
        assert e1 is not None
        e1.entry_type = LedgerEntryType.CREDIT.value
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "LEDGER_ENTRY_DIRECTION_OR_ACCOUNT_MISMATCH")

    # 4. Executed payment with unbalanced entries.
    with _isolated_sqlite_session() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-bal-1"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        assert row is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        e1 = session.scalar(select(LedgerEntry).where(LedgerEntry.transaction_id == ex.transaction_id, LedgerEntry.entry_index == 1))
        assert e1 is not None
        e1.amount_minor = e1.amount_minor + 1
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "LEDGER_ENTRY_UNBALANCED")

    # 5. Executed payment with mismatched account balance projection.
    with _isolated_sqlite_session() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-proj-1"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        assert row is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        acc.balance_minor = acc.balance_minor + 50
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "ACCOUNT_BALANCE_MISMATCH")

    # 6. Executed payment with unconsumed approval, Gate B, and reservation.
    for target in ("approval", "gate_b", "reservation"):
        with _isolated_sqlite_session() as session:
            _cl, acc, _b, _i, pay, appr, gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
            op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
            ex = ExecutionService.execute_payment(
                session, pay.id, PaymentExecuteRequest(execution_idempotency_key=f"u-{target}"), op,
                approval_keyring=keyring, policy_config=cfg,
            )
            row = session.get(PaymentExecution, ex.execution.id)
            assert row is not None
            row.status = PaymentExecutionStatus.IN_PROGRESS.value
            row.transaction_id = None
            row.completed_at = None
            if target == "approval":
                a_obj = session.get(Approval, appr.id)
                assert a_obj is not None
                a_obj.status = ApprovalStatus.ACTIVE.value
                a_obj.consumed_at = None
                expected = "APPROVAL_NOT_CONSUMED"
            elif target == "gate_b":
                gb_obj = session.get(ReviewClearance, gb.id)
                assert gb_obj is not None
                gb_obj.status = ReviewClearanceStatus.CLEARED.value
                gb_obj.consumed_at = None
                expected = "GATE_B_NOT_CONSUMED"
            else:
                res_obj = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay.id))
                assert res_obj is not None
                res_obj.status = PaymentReservationStatus.ACTIVE.value
                expected = "RESERVATION_NOT_CONSUMED"
            session.commit()
            _assert_uncertain(session, pay.id, acc.id, expected)

    # 7. Duplicate payout transaction matching execution fingerprint.
    with _isolated_sqlite_session() as session:
        cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-dup-tx"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        assert row is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        # Add a failed duplicate payout tx carrying the same execution_fingerprint.
        session.add(
            Transaction(
                reference_code=f"TX-DUP-{uuid.uuid4().hex[:8]}",
                idempotency_key=f"dup-tx-{uuid.uuid4().hex[:8]}",
                current_attempt_id=uuid.uuid4(),
                source_account_id=acc.id,
                destination_account_id=cl.id,
                transaction_type=TransactionType.SIMULATED_PAYOUT.value,
                status=TransactionStatus.FAILED.value,
                amount_minor=pay.amount_minor,
                currency="INR",
                initiated_by="rec-op-e",
                request_fingerprint=row.execution_fingerprint,
                created_at=clock.utc_now(),
                executed_at=None,
            )
        )
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "DUPLICATE_PAYOUT_TRANSACTION")

    # 8. Incorrect transaction/payment amount binding on executed payment.
    with _isolated_sqlite_session() as session:
        _cl, acc, _b, _i, pay, _appr, _gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        ex = ExecutionService.execute_payment(
            session, pay.id, PaymentExecuteRequest(execution_idempotency_key="u-tx-amt"), op,
            approval_keyring=keyring, policy_config=cfg,
        )
        row = session.get(PaymentExecution, ex.execution.id)
        tx = session.get(Transaction, ex.transaction_id)
        assert row is not None and tx is not None
        row.status = PaymentExecutionStatus.IN_PROGRESS.value
        row.transaction_id = None
        row.completed_at = None
        tx.amount_minor = tx.amount_minor + 100
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "TRANSACTION_PAYMENT_CONTEXT_MISMATCH")

    # 9. Approved payment with unexpected active payout transaction -> uncertain.
    with _isolated_sqlite_session() as session:
        cl, acc, ben, inv, pay, appr, gb = _prepare_ready_payment(session, keyring, policy_config=cfg)
        stale = _insert_stale_execution(
            session,
            clearing=cl,
            account=acc,
            beneficiary=ben,
            invoice=inv,
            payment=pay,
            approval=appr,
            gate_b=gb,
            idempotency_key="u-appr-tx",
            status=PaymentExecutionStatus.IN_PROGRESS,
        )
        session.add(
            Transaction(
                reference_code=f"TX-GHOST-{uuid.uuid4().hex[:8]}",
                idempotency_key="u-appr-tx",
                current_attempt_id=stale.id,
                source_account_id=acc.id,
                destination_account_id=cl.id,
                transaction_type=TransactionType.SIMULATED_PAYOUT.value,
                status=TransactionStatus.EXECUTED.value,
                amount_minor=pay.amount_minor,
                currency="INR",
                initiated_by="rec-op-e",
                request_fingerprint=stale.execution_fingerprint,
                created_at=clock.utc_now(),
                executed_at=clock.utc_now(),
            )
        )
        session.commit()
        _assert_uncertain(session, pay.id, acc.id, "CONTRADICTORY_PAYOUT_TRANSACTION_EXISTS")
        assert session.get(Payment, pay.id).status == PaymentStatus.APPROVED.value  # type: ignore[union-attr]

    # 10. Extra ledger entries helper check (3 entries rejected).
    dummy_tx = Transaction(
        reference_code="TX-EXTRA",
        idempotency_key="k-extra",
        current_attempt_id=uuid.uuid4(),
        source_account_id=uuid.uuid4(),
        destination_account_id=uuid.uuid4(),
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.EXECUTED.value,
        amount_minor=100,
        currency="INR",
        initiated_by="op",
        created_at=clock.utc_now(),
        executed_at=clock.utc_now(),
    )
    dummy_pay = Payment(
        payment_reference="PAY-EXTRA",
        idempotency_key="kp-extra",
        invoice_id=uuid.uuid4(),
        beneficiary_id=uuid.uuid4(),
        source_account_id=dummy_tx.source_account_id,
        amount_minor=100,
        currency="INR",
        status=PaymentStatus.EXECUTED.value,
        proposed_by_type="operator",
        proposed_by_id="p",
    )
    extra_entries = [
        LedgerEntry(transaction_id=dummy_tx.id, account_id=dummy_tx.source_account_id, entry_index=1, entry_type="debit", amount_minor=100, currency="INR"),
        LedgerEntry(transaction_id=dummy_tx.id, account_id=dummy_tx.destination_account_id, entry_index=2, entry_type="credit", amount_minor=100, currency="INR"),
        LedgerEntry(transaction_id=dummy_tx.id, account_id=dummy_tx.destination_account_id, entry_index=2, entry_type="credit", amount_minor=100, currency="INR"),
    ]
    ok, code, _msg = ExecutionService._verify_ledger_entries_for_payout(
        tx=dummy_tx, payment=dummy_pay, entries=extra_entries
    )
    assert ok is False
    assert code == "LEDGER_ENTRY_COUNT_MISMATCH"


def test_reconcile_first_on_execute_and_cross_payment_key_rejection(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        cl, acc1, b1, i1, p1, a1, gb1 = _prepare_ready_payment(session, keyring, policy_config=cfg)
        _cl2, acc2, _b2, _i2, p2, _a2, _gb2 = _prepare_ready_payment(session, keyring, policy_config=cfg)
        scope = frozenset({acc1.id, acc2.id})
        op = _principal("rec-op-e", PrincipalType.OPERATOR, authorized_account_ids=scope)

        stale = _insert_stale_execution(
            session,
            clearing=cl,
            account=acc1,
            beneficiary=b1,
            invoice=i1,
            payment=p1,
            approval=a1,
            gate_b=gb1,
            idempotency_key="rf-key-1",
            status=PaymentExecutionStatus.IN_PROGRESS,
        )

        # Calling reconcile on p2 with p1's key is rejected with IdempotencyConflictError.
        with pytest.raises(IdempotencyConflictError):
            ExecutionService.reconcile_payment_execution(
                session,
                p2.id,
                PaymentReconcileRequest(execution_idempotency_key="rf-key-1"),
                op,
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Calling execute_payment on p1 with stale in_progress reconciles first to failed_retryable.
        with pytest.raises(ConflictError, match="failed_retryable"):
            ExecutionService.execute_payment(
                session,
                p1.id,
                PaymentExecuteRequest(execution_idempotency_key="rf-key-1"),
                op,
                approval_keyring=keyring,
                policy_config=cfg,
            )
        session.expire_all()
        assert session.get(PaymentExecution, stale.id).status == PaymentExecutionStatus.FAILED_RETRYABLE.value  # type: ignore[union-attr]

        # Explicit retry with a DIFFERENT key increments attempt_number to 2 and succeeds once.
        done = ExecutionService.execute_payment(
            session,
            p1.id,
            PaymentExecuteRequest(execution_idempotency_key="rf-key-2"),
            op,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert done.payment_status == PaymentStatus.EXECUTED
        assert done.execution.attempt_number == 2
        assert session.get(PaymentExecution, stale.id).status == PaymentExecutionStatus.FAILED_RETRYABLE.value  # type: ignore[union-attr]
        assert AuditService.verify_chain(session).is_valid is True
