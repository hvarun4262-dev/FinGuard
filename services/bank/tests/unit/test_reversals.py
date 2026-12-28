"""Unit and adversarial security tests for Stage 4F Phase 3 reversals."""

from collections.abc import Generator
from datetime import timedelta
from typing import Any
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import (
    ApprovalKeyring,
    ApprovalSigningKeyConfig,
    validate_reversal_sod,
)
from app.auth import Principal, PrincipalType
from app.config import Settings
from app.db import Base, create_db_engine, create_session_factory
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
from app.schemas.execution import PaymentExecuteRequest
from app.schemas.reversal import PaymentReverseRequest, TransactionReverseRequest
from app.schemas.transaction import InternalTransactionCreate, ReversalTransactionCreate
from app.services.account_service import AccountService
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.execution_service import (
    DEFAULT_CLEARING_ACCOUNT_NUMBER,
    ExecutionService,
)
from app.services.ledger_service import LedgerService, compute_reversal_fingerprint
from app.services.reservation_service import ReservationService
from app.services.reversal_service import (
    ReversalService,
    _verify_ledger_entries_for_tx,
)

_KEY_HEX = "66" * 32


def _make_keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="rev-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_KEY_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="rev-k1",
    )


def _make_policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="rev-policy-v1",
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


def _admin(principal_id: str, account_ids: frozenset[uuid.UUID] = frozenset()) -> Principal:
    return Principal(
        principal_id=principal_id,
        principal_type=PrincipalType.ADMIN,
        authorized_account_ids=account_ids,
    )


def _seed_internal_transfer(
    session: Session,
    *,
    amount_minor: int = 100_000,
    funding_minor: int = 500_000,
) -> tuple[Account, Account, Account, Transaction]:
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    admin_actor = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-tx-1")
    suffix = uuid.uuid4().hex[:8]
    clearing = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"CL-REV-{suffix}",
            owner_name="Clearing",
            account_type=AccountType.CLEARING,
            currency="INR",
        ),
        seed_actor,
    )
    op1 = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-R1-{suffix}",
            owner_name="Ops 1",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    op2 = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-R2-{suffix}",
            owner_name="Ops 2",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-op1-{suffix}",
            source_account_id=clearing.id,
            destination_account_id=op1.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=funding_minor,
            currency="INR",
        ),
        seed_actor,
    )
    tx = LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"int-tx-{suffix}",
            source_account_id=op1.id,
            destination_account_id=op2.id,
            transaction_type=TransactionType.INTERNAL_TRANSFER,
            amount_minor=amount_minor,
            currency="INR",
            description="Synthetic internal transfer",
        ),
        admin_actor,
    )
    return clearing, op1, op2, tx


def _seed_executed_payment(
    session: Session,
    keyring: ApprovalKeyring,
    cfg: PolicyConfiguration,
    *,
    with_gate_a: bool = False,
    amount_minor: int = 200_000,
) -> tuple[Account, Account, Invoice, Payment, Approval, ReviewClearance, Transaction, PaymentExecution]:
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    clearing = session.scalar(
        select(Account).where(Account.account_number == DEFAULT_CLEARING_ACCOUNT_NUMBER)
    )
    if clearing is None:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
    suffix = uuid.uuid4().hex[:8]
    acct = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-RP-{suffix}",
            owner_name="Rev Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-rp-{suffix}",
            source_account_id=clearing.id,
            destination_account_id=acct.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=1_000_000,
            currency="INR",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    ben = Beneficiary(
        beneficiary_code=f"BEN-RV-{suffix}",
        legal_name="Rev Vendor Pvt Ltd",
        display_name="Rev Vendor",
        bank_name="Synthetic Bank",
        bank_account_number=f"8811{suffix}",
        routing_code=f"SYRV{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(days=2),
        created_by="admin-seed",
        created_at=now - timedelta(days=2),
        updated_at=now - timedelta(days=2),
    )
    inv = Invoice(
        invoice_number=f"INV-RV-{suffix}",
        beneficiary_id=ben.id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="Stage 4F reversal invoice",
        created_by="admin-seed",
        created_at=now - timedelta(days=1),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([ben, inv])
    session.flush()
    pay = Payment(
        payment_reference=f"PAY-RV-{suffix}",
        idempotency_key=f"idem-rv-{suffix}",
        invoice_id=inv.id,
        beneficiary_id=ben.id,
        source_account_id=acct.id,
        amount_minor=amount_minor,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id="rev-op-p",
        purpose="Stage 4F reversal payout",
        created_at=now,
        updated_at=now,
    )
    session.add(pay)
    session.flush()
    gw_event_type = "gateway.payment.review_required" if with_gate_a else "gateway.payment.allowed"
    gw_outcome = AuditOutcome.INFO if with_gate_a else AuditOutcome.ALLOWED
    gw_audit = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type=gw_event_type,
            outcome=gw_outcome,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=acct.id,
            payment_id=pay.id,
            details={
                "policy_config_version": cfg.config_version,
                "policy_config_hash": cfg.compute_hash(),
                "reason_codes": ["TEST_REVIEW"] if with_gate_a else ["GATEWAY_ALLOW"],
            },
        ),
    )
    pay.status = (
        PaymentStatus.PENDING_REVIEW.value
        if with_gate_a
        else PaymentStatus.GATEWAY_APPROVED.value
    )
    pay.gateway_decision_audit_id = gw_audit.id
    session.add(
        PaymentReservation(
            payment_id=pay.id,
            source_account_id=acct.id,
            amount_minor=amount_minor,
            currency="INR",
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=now,
        )
    )
    session.commit()

    if with_gate_a:
        ga_pkg = ApprovalService.get_review_package(
            session,
            pay.id,
            Principal(principal_id="rev-appr-ga", principal_type=PrincipalType.APPROVER),
            approval_keyring=keyring,
        )
        ApprovalService.submit_review(
            session,
            pay.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Gate A cleared for reversal test",
                expected_payload_hash=ga_pkg.bound_payload_hash,
            ),
            Principal(principal_id="rev-appr-ga", principal_type=PrincipalType.APPROVER),
            approval_keyring=keyring,
            policy_config=cfg,
        )

    appr_resp = ApprovalService.approve_payment(
        session,
        pay.id,
        PaymentApproveRequest(),
        Principal(principal_id="rev-appr-a", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    gb_resp = ApprovalService.submit_review(
        session,
        pay.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="Gate B cleared for reversal test",
            expected_payload_hash=appr_resp.approval.payload_hash,
        ),
        Principal(principal_id="rev-appr-r", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    exec_resp = ExecutionService.execute_payment(
        session,
        pay.id,
        PaymentExecuteRequest(execution_idempotency_key=f"exec-rv-{suffix}"),
        Principal(
            principal_id="rev-op-e",
            principal_type=PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({acct.id}),
        ),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    session.expire_all()
    return (
        clearing,
        acct,
        session.get(Invoice, inv.id),  # type: ignore[return-value]
        session.get(Payment, pay.id),  # type: ignore[return-value]
        session.get(Approval, appr_resp.approval.id),  # type: ignore[return-value]
        session.get(ReviewClearance, gb_resp.review_clearance.id),  # type: ignore[return-value]
        session.get(Transaction, exec_resp.transaction_id),  # type: ignore[return-value]
        session.get(PaymentExecution, exec_resp.execution.id),  # type: ignore[return-value]
    )


def test_reversal_fingerprint_determinism_and_sensitivity() -> None:
    tx_id = uuid.uuid4()
    pay_id = uuid.uuid4()
    src_id = uuid.uuid4()
    dst_id = uuid.uuid4()

    fp1 = compute_reversal_fingerprint(
        original_transaction_id=tx_id,
        original_payment_id=pay_id,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=150_000,
        currency="INR",
    )
    fp2 = compute_reversal_fingerprint(
        original_transaction_id=tx_id,
        original_payment_id=pay_id,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=150_000,
        currency="INR",
    )
    assert fp1 == fp2
    assert len(fp1) == 64

    # Changes to any bound field produce distinct fingerprints.
    assert fp1 != compute_reversal_fingerprint(
        original_transaction_id=uuid.uuid4(),
        original_payment_id=pay_id,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=150_000,
        currency="INR",
    )
    assert fp1 != compute_reversal_fingerprint(
        original_transaction_id=tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=150_000,
        currency="INR",
    )
    assert fp1 != compute_reversal_fingerprint(
        original_transaction_id=tx_id,
        original_payment_id=pay_id,
        source_account_id=dst_id,
        destination_account_id=src_id,
        amount_minor=150_000,
        currency="INR",
    )
    assert fp1 != compute_reversal_fingerprint(
        original_transaction_id=tx_id,
        original_payment_id=pay_id,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=150_001,
        currency="INR",
    )


def test_ledger_post_reversal_replay_binding_and_anti_bypass(
    db_factory: sessionmaker[Session],
) -> None:
    """Verify full replay comparison (actor + fingerprint + description) and mirrored entries."""
    with db_factory() as session:
        _cl, op1, op2, orig_tx = _seed_internal_transfer(session, amount_minor=120_000)
        admin1 = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-rev-1")
        admin2 = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-rev-2")

        rev_tx = LedgerService.post_reversal_transaction(
            session,
            ReversalTransactionCreate(
                original_transaction_id=orig_tx.id,
                idempotency_key="rev-key-1",
                description="Duplicate transfer correction",
            ),
            admin1,
        )
        assert rev_tx.transaction_type == TransactionType.REVERSAL.value
        assert rev_tx.status == TransactionStatus.EXECUTED.value
        assert rev_tx.reverses_transaction_id == orig_tx.id
        assert rev_tx.source_account_id == op2.id
        assert rev_tx.destination_account_id == op1.id
        assert rev_tx.amount_minor == 120_000
        assert rev_tx.currency == "INR"
        assert rev_tx.initiated_by == "admin-rev-1"
        assert rev_tx.request_fingerprint is not None

        # Exact 2 mirrored entries created; original tx unchanged.
        rev_entries = list(
            session.scalars(
                select(LedgerEntry)
                .where(LedgerEntry.transaction_id == rev_tx.id)
                .order_by(LedgerEntry.entry_index.asc())
            ).all()
        )
        assert len(rev_entries) == 2
        assert rev_entries[0].entry_type == LedgerEntryType.DEBIT.value
        assert rev_entries[0].account_id == op2.id
        assert rev_entries[1].entry_type == LedgerEntryType.CREDIT.value
        assert rev_entries[1].account_id == op1.id
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True

        # Identical replay returns exact same reversal tx.
        replay = LedgerService.post_reversal_transaction(
            session,
            ReversalTransactionCreate(
                original_transaction_id=orig_tx.id,
                idempotency_key="rev-key-1",
                description="Duplicate transfer correction",
            ),
            admin1,
        )
        assert replay.id == rev_tx.id

        # Different actor reusing the same idempotency_key MUST fail closed!
        with pytest.raises(IdempotencyConflictError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=orig_tx.id,
                    idempotency_key="rev-key-1",
                    description="Duplicate transfer correction",
                ),
                admin2,
            )

        # Different description reusing the same idempotency_key fails.
        with pytest.raises(IdempotencyConflictError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=orig_tx.id,
                    idempotency_key="rev-key-1",
                    description="Altered reason",
                ),
                admin1,
            )

        # Altered request_fingerprint on existing row fails replay comparison.
        rev_tx.request_fingerprint = "0" * 64
        session.commit()
        with pytest.raises(IdempotencyConflictError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=orig_tx.id,
                    idempotency_key="rev-key-1",
                    description="Duplicate transfer correction",
                ),
                admin1,
            )

        # Second reversal with a fresh key is blocked.
        with pytest.raises(ConflictError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=orig_tx.id,
                    idempotency_key="rev-key-2",
                    description="Second attempt",
                ),
                admin2,
            )

        # Reversing a reversal is blocked.
        with pytest.raises(LedgerIntegrityError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=rev_tx.id,
                    idempotency_key="rev-of-rev",
                    description="Undo reversal",
                ),
                admin2,
            )


def test_ledger_post_reversal_blocks_payment_linked_tx(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, _acct, _inv, _pay, _appr, _gb, orig_tx, _exec = _seed_executed_payment(
            session, keyring, cfg
        )
        with pytest.raises(AuthorizationRequiredError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=orig_tx.id,
                    idempotency_key="bypass-pay-rev",
                    description="Attempt generic bypass",
                ),
                ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-rev-z"),
            )


def test_reversal_sod_all_actor_collisions() -> None:
    for colliding_id, expected_rule in (
        ("p-actor", "SOD_PROPOSER_CANNOT_REVERSE"),
        ("ga-actor", "SOD_GATE_A_REVIEWER_CANNOT_REVERSE"),
        ("a-actor", "SOD_APPROVER_CANNOT_REVERSE"),
        ("r-actor", "SOD_REVIEWER_CANNOT_REVERSE"),
        ("e-actor", "SOD_EXECUTOR_CANNOT_REVERSE"),
    ):
        with pytest.raises(SeparationOfDutiesError) as exc_info:
            validate_reversal_sod(
                proposer_id="p-actor",
                approver_id="a-actor",
                gate_b_reviewer_id="r-actor",
                executor_id="e-actor",
                gate_a_reviewer_id="ga-actor",
                reversal_principal=_admin(colliding_id),
            )
        assert exc_info.value.rule_code == expected_rule

    # Distinct admin succeeds.
    validate_reversal_sod(
        proposer_id="p-actor",
        approver_id="a-actor",
        gate_b_reviewer_id="r-actor",
        executor_id="e-actor",
        gate_a_reviewer_id="ga-actor",
        reversal_principal=_admin("rev-admin"),
    )

    # Agent is always forbidden.
    with pytest.raises(SeparationOfDutiesError) as exc_info:
        validate_reversal_sod(
            proposer_id="p-actor",
            approver_id="a-actor",
            gate_b_reviewer_id="r-actor",
            executor_id="e-actor",
            reversal_principal=Principal(
                principal_id="agent-1",
                principal_type=PrincipalType.AGENT_SERVICE,
            ),
        )
    assert exc_info.value.rule_code == "SOD_AGENT_FORBIDDEN"


def test_atomic_payment_reversal_tx1_state_pol004_and_rollback(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify internal atomic Tx1 helper, Invoice paid->open, POL-004 retention, and audit rollback."""
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        cl, acct, inv, pay, appr, gb, orig_tx, orig_exec = _seed_executed_payment(
            session, keyring, cfg, with_gate_a=True, amount_minor=250_000
        )
        assert pay.status == PaymentStatus.EXECUTED.value
        assert inv.status == InvoiceStatus.PAID.value
        acct_balance_after_exec = acct.balance_minor
        cl_balance_after_exec = cl.balance_minor
        reverser = _admin("rev-admin-indep", frozenset({acct.id}))

        # 1. Audit failure MUST roll back reversal tx, ledger entries, Payment, and Invoice!
        def _boom(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("simulated audit failure")

        monkeypatch.setattr(AuditService, "append_event", _boom)
        graph = ReversalService._lock_payment_reversal_graph(session, payment_id=pay.id)
        tx_o, rev_src, rev_dst, ex_o, rev_fp = ReversalService._verify_payment_reversal_evidence(
            session, graph=graph, reversal_principal=reverser, correlation_id="corr-rb"
        )
        with pytest.raises(RuntimeError, match="simulated audit failure"):
            ReversalService._execute_payment_reversal_atomic_tx1(
                session,
                graph=graph,
                original_tx=tx_o,
                reversal_source=rev_src,
                reversal_destination=rev_dst,
                orig_exec=ex_o,
                reversal_fingerprint=rev_fp,
                idempotency_key="rev-rb-1",
                reversal_reason="Rollback check",
                reverser=reverser,
                correlation_id="corr-rb",
            )
        session.expire_all()
        assert session.get(Payment, pay.id).status == PaymentStatus.EXECUTED.value  # type: ignore[union-attr]
        assert session.get(Invoice, inv.id).status == InvoiceStatus.PAID.value  # type: ignore[union-attr]
        assert session.get(Account, acct.id).balance_minor == acct_balance_after_exec  # type: ignore[union-attr]
        assert (
            session.scalar(
                select(Transaction.id).where(Transaction.reverses_transaction_id == orig_tx.id)
            )
            is None
        )

        # 2. Successful atomic compensating reversal restores balances, sets reversed + invoice open.
        monkeypatch.undo()
        graph = ReversalService._lock_payment_reversal_graph(session, payment_id=pay.id)
        tx_o, rev_src, rev_dst, ex_o, rev_fp = ReversalService._verify_payment_reversal_evidence(
            session, graph=graph, reversal_principal=reverser, correlation_id="corr-ok"
        )
        resp = ReversalService._execute_payment_reversal_atomic_tx1(
            session,
            graph=graph,
            original_tx=tx_o,
            reversal_source=rev_src,
            reversal_destination=rev_dst,
            orig_exec=ex_o,
            reversal_fingerprint=rev_fp,
            idempotency_key="rev-ok-1",
            reversal_reason="Legitimate vendor refund",
            reverser=reverser,
            correlation_id="corr-ok",
        )
        assert resp.payment_status == PaymentStatus.REVERSED
        assert resp.invoice_status == InvoiceStatus.OPEN
        assert resp.replayed is False
        assert resp.amount_minor == 250_000
        assert resp.original_transaction_id == orig_tx.id
        assert resp.reversal_transaction_id != orig_tx.id

        session.expire_all()
        assert session.get(Account, acct.id).balance_minor == acct_balance_after_exec + 250_000  # type: ignore[union-attr]
        assert session.get(Account, cl.id).balance_minor == cl_balance_after_exec + 250_000  # type: ignore[union-attr]
        assert session.get(Transaction, orig_tx.id).status == TransactionStatus.EXECUTED.value  # type: ignore[union-attr]
        assert session.get(Approval, appr.id).status == ApprovalStatus.CONSUMED.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb.id).status == ReviewClearanceStatus.CONSUMED.value  # type: ignore[union-attr]
        assert session.get(PaymentExecution, orig_exec.id).status == PaymentExecutionStatus.SUCCEEDED.value  # type: ignore[union-attr]
        res_row = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay.id))
        assert res_row is not None and res_row.status == PaymentReservationStatus.CONSUMED.value

        # 3. POL-004 MUST continue counting reversed payment in cumulative gross spend!
        now = clock.utc_now()
        usage = ReservationService.get_account_usage_summary(
            session,
            acct.id,
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
        )
        assert usage.reversed_minor == 250_000
        assert usage.total_usage_minor == 250_000

        # 4. Identical replay via public reverse_payment returns existing reversal (no second posting!).
        replay = ReversalService.reverse_payment(
            session,
            pay.id,
            PaymentReverseRequest(
                idempotency_key="rev-ok-1",
                reversal_reason="Legitimate vendor refund",
            ),
            reverser,
        )
        assert replay.replayed is True
        assert replay.reversal_transaction_id == resp.reversal_transaction_id

        # 5. Conflicting replay (different reason or actor) rejected with 409.
        with pytest.raises(IdempotencyConflictError):
            ReversalService.reverse_payment(
                session,
                pay.id,
                PaymentReverseRequest(
                    idempotency_key="rev-ok-1",
                    reversal_reason="Different reason",
                ),
                reverser,
            )
        with pytest.raises(ConflictError):
            ReversalService.reverse_payment(
                session,
                pay.id,
                PaymentReverseRequest(
                    idempotency_key="rev-new-key",
                    reversal_reason="Attempt second reversal",
                ),
                reverser,
            )
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


def test_public_reversal_methods_fail_closed_unconfigured_dual_control(
    db_factory: sessionmaker[Session],
) -> None:
    """Both public reversal service paths fail closed (503) with zero mutations and audit trail."""
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, acct, inv, pay, _appr, _gb, orig_tx, _orig_exec = _seed_executed_payment(
            session, keyring, cfg
        )
        reverser = _admin("rev-admin-fc", frozenset({acct.id}))
        with pytest.raises(ReversalPolicyUnavailableError) as exc_info:
            ReversalService.reverse_payment(
                session,
                pay.id,
                PaymentReverseRequest(
                    idempotency_key="fc-pay-1",
                    reversal_reason="Test fail closed",
                ),
                reverser,
            )
        assert exc_info.value.reason_code == "REVERSAL_DUAL_CONTROL_POLICY_UNCONFIGURED"
        session.expire_all()
        assert session.get(Payment, pay.id).status == PaymentStatus.EXECUTED.value  # type: ignore[union-attr]
        assert session.get(Invoice, inv.id).status == InvoiceStatus.PAID.value  # type: ignore[union-attr]
        assert (
            session.scalar(
                select(Transaction.id).where(Transaction.reverses_transaction_id == orig_tx.id)
            )
            is None
        )
        ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == pay.id,
                AuditEvent.event_type == "payment.reversal.denied",
            )
        )
        assert ev is not None
        assert ev.outcome == AuditOutcome.ERROR.value
        assert ev.details.get("reason_code") == "REVERSAL_DUAL_CONTROL_POLICY_UNCONFIGURED"

    with db_factory() as session:
        _cl, op1, op2, int_tx = _seed_internal_transfer(session)
        reverser = _admin("rev-admin-tx-fc", frozenset({op1.id, op2.id}))
        with pytest.raises(ReversalPolicyUnavailableError):
            ReversalService.reverse_transaction(
                session,
                int_tx.id,
                TransactionReverseRequest(
                    idempotency_key="fc-tx-1",
                    reversal_reason="Test generic fail closed",
                ),
                reverser,
            )
        assert (
            session.scalar(
                select(Transaction.id).where(Transaction.reverses_transaction_id == int_tx.id)
            )
            is None
        )
        assert AuditService.verify_chain(session).is_valid is True


def test_verify_ledger_entries_for_tx_rejects_tampered_entries() -> None:
    src = uuid.uuid4()
    dst = uuid.uuid4()
    tx = Transaction(
        reference_code="TX-V",
        idempotency_key="k-v",
        current_attempt_id=uuid.uuid4(),
        source_account_id=src,
        destination_account_id=dst,
        transaction_type=TransactionType.INTERNAL_TRANSFER.value,
        status=TransactionStatus.EXECUTED.value,
        amount_minor=1000,
        currency="INR",
        initiated_by="admin",
        created_at=clock.utc_now(),
        executed_at=clock.utc_now(),
    )
    bad_entries = [
        LedgerEntry(transaction_id=tx.id, account_id=src, entry_index=1, entry_type="debit", amount_minor=1000, currency="INR"),
        LedgerEntry(transaction_id=tx.id, account_id=dst, entry_index=2, entry_type="credit", amount_minor=999, currency="INR"),
    ]
    ok, code, _ = _verify_ledger_entries_for_tx(tx=tx, entries=bad_entries)
    assert ok is False
    assert code == "LEDGER_ENTRY_UNBALANCED"


def test_reverse_payment_missing_or_out_of_scope_and_invalid_state(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, acct, _inv, pay, _appr, _gb, _tx, _ex = _seed_executed_payment(
            session, keyring, cfg
        )
        # Missing payment -> 404.
        with pytest.raises(NotFoundError):
            ReversalService.reverse_payment(
                session,
                uuid.uuid4(),
                PaymentReverseRequest(idempotency_key="miss-1", reversal_reason="Missing"),
                _admin("rev-admin", frozenset({acct.id})),
            )
        # Out-of-scope account -> non-enumerating 404.
        with pytest.raises(NotFoundError):
            ReversalService.reverse_payment(
                session,
                pay.id,
                PaymentReverseRequest(idempotency_key="oos-1", reversal_reason="Out of scope"),
                _admin("rev-admin", frozenset({uuid.uuid4()})),
            )
        # Payment in non-executed state -> InvalidStateTransitionError.
        acct_row = session.get(Account, acct.id)
        assert acct_row is not None
        acct_row.status = AccountStatus.FROZEN.value
        session.commit()
        with pytest.raises(LedgerIntegrityError):
            ReversalService.reverse_payment(
                session,
                pay.id,
                PaymentReverseRequest(idempotency_key="frz-1", reversal_reason="Frozen acct"),
                _admin("rev-admin", frozenset({acct.id})),
            )


def test_ledger_post_reversal_rejects_unexecuted_and_opening_balance(
    db_factory: sessionmaker[Session],
) -> None:
    with db_factory() as session:
        cl, op1, op2, _tx = _seed_internal_transfer(session)
        opening = session.scalar(
            select(Transaction).where(
                Transaction.transaction_type == TransactionType.OPENING_BALANCE.value
            )
        )
        assert opening is not None
        with pytest.raises(LedgerIntegrityError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=opening.id,
                    idempotency_key="rev-open-1",
                    description="Try reverse opening balance",
                ),
                ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-rev-x"),
            )

        failed_tx = Transaction(
            reference_code=f"TX-F-{uuid.uuid4().hex[:8]}",
            idempotency_key=f"tx-f-{uuid.uuid4().hex[:8]}",
            current_attempt_id=uuid.uuid4(),
            source_account_id=op1.id,
            destination_account_id=op2.id,
            transaction_type=TransactionType.INTERNAL_TRANSFER.value,
            status=TransactionStatus.FAILED.value,
            amount_minor=10_000,
            currency="INR",
            initiated_by="admin-1",
            created_at=clock.utc_now(),
            executed_at=None,
        )
        session.add(failed_tx)
        session.commit()
        with pytest.raises(InvalidStateTransitionError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=failed_tx.id,
                    idempotency_key="rev-fail-1",
                    description="Try reverse failed tx",
                ),
                ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-rev-x"),
            )
        assert cl.id != op1.id
