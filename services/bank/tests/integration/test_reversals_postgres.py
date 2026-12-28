"""Live PostgreSQL integration & concurrency tests for Stage 4F Phase 3 reversals.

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
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    LedgerIntegrityError,
    ReversalPolicyUnavailableError,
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
from app.services.ledger_service import LedgerService
from app.services.reservation_service import ReservationService
from app.services.reversal_service import ReversalService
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
                key_id="pg4fr-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_PG_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="pg4fr-k1",
    )


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="pg4fr-policy-v1",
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


def _seed_pg_internal_tx(
    session: Session,
    *,
    amount_minor: int = 120_000,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    suffix = uuid.uuid4().hex[:8]
    cl = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"CL-PR-{suffix}",
            owner_name="PG Rev Clearing",
            account_type=AccountType.CLEARING,
            currency="INR",
        ),
        seed_actor,
    )
    op1 = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-P1-{suffix}",
            owner_name="PG Rev Op1",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    op2 = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-P2-{suffix}",
            owner_name="PG Rev Op2",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"pgpr-fund-{suffix}",
            source_account_id=cl.id,
            destination_account_id=op1.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=1_000_000,
            currency="INR",
        ),
        seed_actor,
    )
    tx = LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"pgpr-int-{suffix}",
            source_account_id=op1.id,
            destination_account_id=op2.id,
            transaction_type=TransactionType.INTERNAL_TRANSFER,
            amount_minor=amount_minor,
            currency="INR",
            description="PG reversible internal tx",
        ),
        ActorContext(actor_type=PrincipalType.ADMIN, actor_id="pg-admin-tx"),
    )
    return op1.id, op2.id, tx.id


def _seed_pg_executed_payment(
    session: Session,
    keyring: ApprovalKeyring,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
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
                owner_name="PG Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
    suffix = uuid.uuid4().hex[:8]
    acct = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-4FR-{suffix}",
            owner_name="PG 4FR Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-4fr-{suffix}",
            source_account_id=clearing.id,
            destination_account_id=acct.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=2_000_000,
            currency="INR",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    ben = Beneficiary(
        beneficiary_code=f"BEN-4FR-{suffix}",
        legal_name="PG 4FR Vendor Pvt Ltd",
        display_name="PG 4FR Vendor",
        bank_name="Synthetic PG Bank",
        bank_account_number=f"6655{suffix}",
        routing_code=f"SP4R{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now,
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    inv = Invoice(
        invoice_number=f"INV-4FR-{suffix}",
        beneficiary_id=ben.id,
        amount_minor=200_000,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="PG Stage 4FR invoice",
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    session.add_all([ben, inv])
    session.flush()
    pay = Payment(
        payment_reference=f"PAY-4FR-{suffix}",
        idempotency_key=f"idem-4fr-{suffix}",
        invoice_id=inv.id,
        beneficiary_id=ben.id,
        source_account_id=acct.id,
        amount_minor=200_000,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id="pg4fr-op-p",
        purpose="PG Stage 4FR payout",
        created_at=now,
        updated_at=now,
    )
    session.add(pay)
    session.flush()
    gw = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="gateway.payment.allowed",
            outcome=AuditOutcome.ALLOWED,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=acct.id,
            payment_id=pay.id,
            details={
                "policy_config_version": cfg.config_version,
                "policy_config_hash": cfg.compute_hash(),
                "reason_codes": ["GATEWAY_ALLOW"],
            },
        ),
    )
    pay.status = PaymentStatus.GATEWAY_APPROVED.value
    pay.gateway_decision_audit_id = gw.id
    session.add(
        PaymentReservation(
            payment_id=pay.id,
            source_account_id=acct.id,
            amount_minor=200_000,
            currency="INR",
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=now,
        )
    )
    session.commit()

    appr = ApprovalService.approve_payment(
        session,
        pay.id,
        PaymentApproveRequest(),
        Principal(principal_id="pg4fr-appr-a", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    gb = ApprovalService.submit_review(
        session,
        pay.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="PG 4FR Gate B cleared",
            expected_payload_hash=appr.approval.payload_hash,
        ),
        Principal(principal_id="pg4fr-appr-r", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    ex = ExecutionService.execute_payment(
        session,
        pay.id,
        PaymentExecuteRequest(execution_idempotency_key=f"exec-4fr-{suffix}"),
        Principal(
            principal_id="pg4fr-op-e",
            principal_type=PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({acct.id}),
        ),
        approval_keyring=keyring,
        policy_config=cfg,
    )
    return clearing.id, acct.id, inv.id, pay.id, appr.approval.id, gb.review_clearance.id, ex.transaction_id, ex.execution.id


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_concurrent_generic_reversals_identical_and_conflicting(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Concurrent identical and conflicting generic reversals produce exactly one reversal tx."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)

    with sf() as session:
        _op1, _op2, tx_id = _seed_pg_internal_tx(session, amount_minor=150_000)

    def _run_identical(_i: int) -> str:
        with sf() as s:
            r = LedgerService.post_reversal_transaction(
                s,
                ReversalTransactionCreate(
                    original_transaction_id=tx_id,
                    idempotency_key="pg-rev-ident-1",
                    description="Identical concurrent reversal",
                ),
                ActorContext(actor_type=PrincipalType.ADMIN, actor_id="pg-admin-rev"),
            )
            return str(r.id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_run_identical, [1, 2]))
    assert results[0] == results[1]

    # Conflicting concurrent reversals with distinct keys against a second tx.
    with sf() as session:
        _op1b, _op2b, tx_id2 = _seed_pg_internal_tx(session, amount_minor=150_000)

    def _run_conflicting(i: int) -> str:
        with sf() as s:
            try:
                LedgerService.post_reversal_transaction(
                    s,
                    ReversalTransactionCreate(
                        original_transaction_id=tx_id2,
                        idempotency_key=f"pg-rev-conf-{i}",
                        description="Conflicting concurrent reversal",
                    ),
                    ActorContext(actor_type=PrincipalType.ADMIN, actor_id=f"pg-admin-rev-{i}"),
                )
                return "reversed"
            except (ConflictError, IdempotencyConflictError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        c_results = list(pool.map(_run_conflicting, [1, 2]))
    assert sorted(c_results) == ["conflict", "reversed"]

    with sf() as session:
        for tid in (tx_id, tx_id2):
            revs = list(
                session.scalars(
                    select(Transaction).where(Transaction.reverses_transaction_id == tid)
                ).all()
            )
            assert len(revs) == 1
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_payment_reversal_atomic_triggers_immutability_and_races(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify PostgreSQL 0006/0015 triggers, immutability, rollback, anti-bypass, and races."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()

    with sf() as session:
        _cl, acct_id, inv_id, pay_id, appr_id, gb_id, orig_tx_id, orig_exec_id = (
            _seed_pg_executed_payment(session, keyring)
        )
        reverser = Principal(
            principal_id="pg4fr-admin-rev",
            principal_type=PrincipalType.ADMIN,
            authorized_account_ids=frozenset({acct_id}),
        )

        # 1. Public reverse_payment fails closed 503 with zero mutations.
        with pytest.raises(ReversalPolicyUnavailableError):
            ReversalService.reverse_payment(
                session,
                pay_id,
                PaymentReverseRequest(idempotency_key="pg4fr-fc-1", reversal_reason="FC check"),
                reverser,
            )

        # 2. Generic reversal path blocks payment-linked tx (anti-bypass).
        with pytest.raises(AuthorizationRequiredError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=orig_tx_id,
                    idempotency_key="pg4fr-bypass-1",
                    description="Bypass attempt",
                ),
                ActorContext(actor_type=PrincipalType.ADMIN, actor_id="pg4fr-admin-rev"),
            )

        # 3. Direct SQL cannot flip Payment executed -> reversed without executed reversal tx.
        with pytest.raises(DBAPIError):
            session.execute(
                text(
                    "UPDATE public.payments SET status = 'reversed', reversed_at = NOW() "
                    "WHERE id = :pid"
                ),
                {"pid": pay_id},
            )
            session.commit()
        session.rollback()

        # 4. Atomic rollback on audit failure leaves zero reversal rows and payment executed.
        def _boom(*_args: object, **_kwargs: object) -> object:
            raise RuntimeError("pg audit boom")

        monkeypatch.setattr(AuditService, "append_event", _boom)
        g = ReversalService._lock_payment_reversal_graph(session, payment_id=pay_id)
        tx_o, r_src, r_dst, ex_o, r_fp = ReversalService._verify_payment_reversal_evidence(
            session, graph=g, reversal_principal=reverser, correlation_id="pg-rb"
        )
        with pytest.raises(RuntimeError, match="pg audit boom"):
            ReversalService._execute_payment_reversal_atomic_tx1(
                session,
                graph=g,
                original_tx=tx_o,
                reversal_source=r_src,
                reversal_destination=r_dst,
                orig_exec=ex_o,
                reversal_fingerprint=r_fp,
                idempotency_key="pg4fr-rb-1",
                reversal_reason="Audit rollback test",
                reverser=reverser,
                correlation_id="pg-rb",
            )
        monkeypatch.undo()
        session.expire_all()
        assert session.get(Payment, pay_id).status == PaymentStatus.EXECUTED.value  # type: ignore[union-attr]

    # 5. Concurrent internal atomic payment reversals -> exactly one succeeds.
    def _race_pay_rev(i: int) -> str:
        with sf() as s:
            try:
                g = ReversalService._lock_payment_reversal_graph(s, payment_id=pay_id)
                if g.payment.status == PaymentStatus.REVERSED.value:
                    return "already_reversed"
                tx_o, r_src, r_dst, ex_o, r_fp = ReversalService._verify_payment_reversal_evidence(
                    s, graph=g, reversal_principal=reverser, correlation_id=f"pg-race-{i}"
                )
                ReversalService._execute_payment_reversal_atomic_tx1(
                    s,
                    graph=g,
                    original_tx=tx_o,
                    reversal_source=r_src,
                    reversal_destination=r_dst,
                    orig_exec=ex_o,
                    reversal_fingerprint=r_fp,
                    idempotency_key=f"pg4fr-race-{i}",
                    reversal_reason="Concurrent reversal race",
                    reverser=reverser,
                    correlation_id=f"pg-race-{i}",
                )
                return "reversed"
            except (ConflictError, LedgerIntegrityError):
                s.rollback()
                return "already_reversed"

    with ThreadPoolExecutor(max_workers=2) as pool:
        p_results = list(pool.map(_race_pay_rev, [1, 2]))
    assert sorted(p_results) == ["already_reversed", "reversed"]

    with sf() as session:
        assert session.get(Payment, pay_id).status == PaymentStatus.REVERSED.value  # type: ignore[union-attr]
        assert session.get(Invoice, inv_id).status == InvoiceStatus.OPEN.value  # type: ignore[union-attr]
        assert session.get(Transaction, orig_tx_id).status == TransactionStatus.EXECUTED.value  # type: ignore[union-attr]
        assert session.get(Approval, appr_id).status == ApprovalStatus.CONSUMED.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb_id).status == ReviewClearanceStatus.CONSUMED.value  # type: ignore[union-attr]
        assert session.get(PaymentExecution, orig_exec_id).status == PaymentExecutionStatus.SUCCEEDED.value  # type: ignore[union-attr]
        res_row = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay_id))
        assert res_row is not None and res_row.status == PaymentReservationStatus.CONSUMED.value

        revs = list(
            session.scalars(
                select(Transaction).where(Transaction.reverses_transaction_id == orig_tx_id)
            ).all()
        )
        assert len(revs) == 1
        rev_entries = list(
            session.scalars(
                select(LedgerEntry).where(LedgerEntry.transaction_id == revs[0].id)
            ).all()
        )
        assert len(rev_entries) == 2

        # Original transaction & ledger entries remain immutable under runtime role.
        with pytest.raises(DBAPIError):
            session.execute(
                text("UPDATE public.transactions SET amount_minor = 1 WHERE id = :id"),
                {"id": orig_tx_id},
            )
        session.rollback()
        with pytest.raises(DBAPIError):
            session.execute(
                text("DELETE FROM public.ledger_entries WHERE transaction_id = :id"),
                {"id": orig_tx_id},
            )
        session.rollback()

        # POL-004 spend retention verified against PostgreSQL.
        now = clock.utc_now()
        usage = ReservationService.get_account_usage_summary(
            session,
            acct_id,
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
        )
        assert usage.reversed_minor == 200_000
        assert usage.total_usage_minor == 200_000
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_payment_vs_generic_reversal_race_and_execute_race(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Generic reversal racing payment reversal or execution never bypasses or double-posts."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()

    with sf() as session:
        cl_id, acct_id, _inv_id, pay_id, _appr, _gb, orig_tx_id, _ex = (
            _seed_pg_executed_payment(session, keyring)
        )
        reverser = Principal(
            principal_id="pg4fr-admin-r2",
            principal_type=PrincipalType.ADMIN,
            authorized_account_ids=frozenset({acct_id, cl_id}),
        )

    def _generic() -> str:
        with sf() as s:
            try:
                ReversalService.reverse_transaction(
                    s,
                    orig_tx_id,
                    TransactionReverseRequest(idempotency_key="pg-gen-race", reversal_reason="Try bypass"),
                    reverser,
                )
                return "unexpected_ok"
            except AuthorizationRequiredError:
                return "bypass_blocked"

    def _payment_rev() -> str:
        with sf() as s:
            try:
                ReversalService.reverse_payment(
                    s,
                    pay_id,
                    PaymentReverseRequest(idempotency_key="pg-pay-race", reversal_reason="Try reverse"),
                    reverser,
                )
                return "unexpected_ok"
            except ReversalPolicyUnavailableError:
                return "policy_503"

    with ThreadPoolExecutor(max_workers=2) as pool:
        fg = pool.submit(_generic)
        fp = pool.submit(_payment_rev)
        assert fg.result() == "bypass_blocked"
        assert fp.result() == "policy_503"

    with sf() as session:
        assert session.get(Payment, pay_id).status == PaymentStatus.EXECUTED.value  # type: ignore[union-attr]
        assert (
            session.scalar(
                select(Transaction.id).where(Transaction.reverses_transaction_id == orig_tx_id)
            )
            is None
        )
        assert LedgerService.verify_reconciliation(session, currency="INR").is_balanced is True
        assert AuditService.verify_chain(session).is_valid is True
