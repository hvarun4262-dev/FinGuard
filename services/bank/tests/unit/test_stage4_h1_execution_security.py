"""Regression tests for Stage 4 Hardening Phase H1 (execution security)."""

from collections.abc import Generator
from datetime import timedelta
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
    PolicyConfigurationUnavailableError,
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
)
from app.services.ledger_service import LedgerService

_KEY_HEX = "88" * 32


def _make_keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="h1-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_KEY_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="h1-k1",
    )


def _make_policy_config(**overrides: Any) -> PolicyConfiguration:
    base: dict[str, Any] = {
        "config_version": "h1-policy-v1",
        "currency": "INR",
        "overdue_invoice_verdict": PolicyVerdict.REVIEW,
        "beneficiary_cooling_off_seconds": 0,
        "cooling_off_violation_verdict": PolicyVerdict.DENY,
        "single_payment_limit_minor": 500_000,
        "single_payment_review_enabled": False,
        "single_payment_review_threshold_minor": None,
        "period_spend_limit_minor": 2_000_000,
        "spend_window_seconds": 86400,
        "min_account_balance_minor": 0,
        "velocity_max_count": 10,
        "velocity_window_seconds": 3600,
        "velocity_violation_verdict": PolicyVerdict.DENY,
        "cross_invoice_duplicate_check_enabled": False,
        "duplicate_heuristic_window_seconds": None,
    }
    base.update(overrides)
    return PolicyConfiguration(**base)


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


def _seed_ready_payment(
    session: Session,
    keyring: ApprovalKeyring,
    policy_config: PolicyConfiguration,
    *,
    amount_minor: int = 250_000,
    include_execution_policy_hash: bool = True,
) -> tuple[Account, Account, Payment, Approval, ReviewClearance, str]:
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
            account_number=f"OP-H1-{suffix}",
            owner_name="H1 Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    opening_key = f"seed-h1-fund-{suffix}"
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=opening_key,
            source_account_id=clearing.id,
            destination_account_id=acct.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=1_500_000,
            currency="INR",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    ben = Beneficiary(
        beneficiary_code=f"BEN-H1-{suffix}",
        legal_name="H1 Vendor Pvt Ltd",
        display_name="H1 Vendor",
        bank_name="Synthetic Bank",
        bank_account_number=f"5544{suffix}",
        routing_code=f"SYH1{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(days=2),
        created_by="admin-seed",
        created_at=now - timedelta(days=2),
        updated_at=now - timedelta(days=2),
    )
    inv = Invoice(
        invoice_number=f"INV-H1-{suffix}",
        beneficiary_id=ben.id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="H1 test invoice",
        created_by="admin-seed",
        created_at=now - timedelta(days=1),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([ben, inv])
    session.flush()
    pay = Payment(
        payment_reference=f"PAY-H1-{suffix}",
        idempotency_key=f"idem-h1-{suffix}",
        invoice_id=inv.id,
        beneficiary_id=ben.id,
        source_account_id=acct.id,
        amount_minor=amount_minor,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id="h1-op-p",
        purpose="H1 payout",
        created_at=now,
        updated_at=now,
    )
    session.add(pay)
    session.flush()
    gw_details: dict[str, object] = {
        "policy_config_version": policy_config.config_version,
        "policy_config_hash": policy_config.compute_hash(),
        "reason_codes": ["GATEWAY_ALLOW"],
    }
    if include_execution_policy_hash:
        gw_details["execution_policy_hash"] = policy_config.compute_execution_policy_hash()
    gw = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type="gateway.payment.allowed",
            outcome=AuditOutcome.ALLOWED,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=acct.id,
            payment_id=pay.id,
            details=gw_details,
        ),
    )
    pay.status = PaymentStatus.GATEWAY_APPROVED.value
    pay.gateway_decision_audit_id = gw.id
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

    appr = ApprovalService.approve_payment(
        session,
        pay.id,
        PaymentApproveRequest(),
        Principal(principal_id="h1-appr-a", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=policy_config,
    )
    gb = ApprovalService.submit_review(
        session,
        pay.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="H1 Gate B cleared",
            expected_payload_hash=appr.approval.payload_hash,
        ),
        Principal(principal_id="h1-appr-r", principal_type=PrincipalType.APPROVER),
        approval_keyring=keyring,
        policy_config=policy_config,
    )
    return (
        clearing,
        acct,
        session.get(Payment, pay.id),  # type: ignore[return-value]
        session.get(Approval, appr.approval.id),  # type: ignore[return-value]
        session.get(ReviewClearance, gb.review_clearance.id),  # type: ignore[return-value]
        opening_key,
    )


def _op(principal_id: str, acct_id: uuid.UUID) -> Principal:
    return Principal(
        principal_id=principal_id,
        principal_type=PrincipalType.OPERATOR,
        authorized_account_ids=frozenset({acct_id}),
    )


def test_finding1_missing_invalid_incomplete_policy_fails_closed_preserving_approval(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    incomplete_cfg = PolicyConfiguration(
        config_version="h1-incomplete",
        currency="INR",
        single_payment_limit_minor=500_000,
    )

    with db_factory() as session:
        _cl, acct, pay, appr, gb, _opening_key = _seed_ready_payment(session, keyring, cfg)
        op = _op("h1-op-e", acct.id)

        for label, bad_cfg, bad_status in (
            ("missing-status", None, "missing"),
            ("invalid-status", cfg, "invalid"),
            ("configured-but-none", None, "configured"),
            ("configured-but-incomplete", incomplete_cfg, "configured"),
        ):
            with pytest.raises(PolicyConfigurationUnavailableError):
                ExecutionService.execute_payment(
                    session,
                    pay.id,
                    PaymentExecuteRequest(execution_idempotency_key=f"h1-{label}"),
                    op,
                    approval_keyring=keyring,
                    policy_config=bad_cfg,
                    policy_config_status=bad_status,
                )

            session.expire_all()
            assert session.get(Payment, pay.id).status == PaymentStatus.APPROVED.value  # type: ignore[union-attr]
            assert session.get(Approval, appr.id).status == ApprovalStatus.ACTIVE.value  # type: ignore[union-attr]
            assert session.get(ReviewClearance, gb.id).status == ReviewClearanceStatus.CLEARED.value  # type: ignore[union-attr]
            res = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay.id))
            assert res is not None and res.status == PaymentReservationStatus.ACTIVE.value
            assert (
                session.scalar(
                    select(PaymentExecution.id).where(PaymentExecution.payment_id == pay.id)
                )
                is None
            )
            assert (
                session.scalar(
                    select(Transaction.id).where(
                        Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                    )
                )
                is None
            )

        # Configured policy succeeds cleanly.
        ok = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="h1-cfg-ok"),
            op,
            approval_keyring=keyring,
            policy_config=cfg,
            policy_config_status="configured",
        )
        assert ok.payment_status == PaymentStatus.EXECUTED

        # Idempotent replay of already-executed payment still works even if policy is missing later.
        replay = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="h1-cfg-ok"),
            op,
            approval_keyring=keyring,
            policy_config=None,
            policy_config_status="missing",
        )
        assert replay.replayed is True
        assert replay.transaction_id == ok.transaction_id


def test_finding1_reconciliation_with_missing_policy_stays_uncertain_not_terminal(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, acct, pay, appr, gb, _opening_key = _seed_ready_payment(session, keyring, cfg)
        now = clock.utc_now()
        exec_id = uuid.uuid4()
        ev = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.execution.started",
                outcome=AuditOutcome.INFO,
                actor_type=PrincipalType.OPERATOR.value,
                actor_id="h1-op-e",
                account_id=acct.id,
                payment_id=pay.id,
                attempt_id=exec_id,
                details={"execution_id": exec_id},
            ),
        )
        session.add(
            PaymentExecution(
                id=exec_id,
                payment_id=pay.id,
                approval_id=appr.id,
                review_clearance_id=gb.id,
                execution_idempotency_key="h1-rec-unc",
                attempt_number=1,
                execution_fingerprint="a" * 64,
                transaction_id=None,
                executor_type=PrincipalType.OPERATOR.value,
                executor_id="h1-op-e",
                status=PaymentExecutionStatus.IN_PROGRESS.value,
                started_at=now,
                updated_at=now,
                audit_event_id=ev.id,
            )
        )
        session.commit()

        with pytest.raises(ExecutionOutcomeUncertainError) as exc_info:
            ExecutionService.reconcile_payment_execution(
                session,
                pay.id,
                PaymentReconcileRequest(),
                _op("h1-op-r", acct.id),
                approval_keyring=keyring,
                policy_config=None,
                policy_config_status="missing",
            )
        assert exc_info.value.reason_code == "POLICY_CONFIG_UNAVAILABLE"
        session.expire_all()
        assert session.get(Payment, pay.id).status == PaymentStatus.APPROVED.value  # type: ignore[union-attr]
        assert session.get(Approval, appr.id).status == ApprovalStatus.ACTIVE.value  # type: ignore[union-attr]


def test_finding2_single_payment_limit_and_material_policy_change_protection(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    base_cfg = _make_policy_config(single_payment_limit_minor=500_000)

    # 1. Limit lowered after approval -> blocked, zero ledger posting.
    with db_factory() as session:
        _cl, acct, pay, _appr, _gb, _ok = _seed_ready_payment(
            session, keyring, base_cfg, amount_minor=250_000
        )
        lowered_cfg = _make_policy_config(single_payment_limit_minor=200_000)
        with pytest.raises(ConflictError, match="policy|limit"):
            ExecutionService.execute_payment(
                session,
                pay.id,
                PaymentExecuteRequest(execution_idempotency_key="h1-lim-low"),
                _op("h1-op-e", acct.id),
                approval_keyring=keyring,
                policy_config=lowered_cfg,
            )
        assert (
            session.scalar(
                select(Transaction.id).where(
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                )
            )
            is None
        )

    # 2. Execution-relevant policy field changed (even when amount stays below new limit) -> blocked!
    for field_name, new_value in (
        ("single_payment_limit_minor", 400_000),
        ("period_spend_limit_minor", 1_500_000),
        ("spend_window_seconds", 3600),
        ("min_account_balance_minor", 10_000),
        ("beneficiary_cooling_off_seconds", 300),
        ("cooling_off_violation_verdict", PolicyVerdict.REVIEW),
    ):
        with db_factory() as session:
            _cl, acct, pay, _appr, _gb, _ok = _seed_ready_payment(
                session, keyring, base_cfg, amount_minor=250_000
            )
            changed_cfg = _make_policy_config(**{field_name: new_value})
            with pytest.raises(ConflictError, match="Execution-relevant policy"):
                ExecutionService.execute_payment(
                    session,
                    pay.id,
                    PaymentExecuteRequest(execution_idempotency_key=f"h1-rel-{field_name}"),
                    _op("h1-op-e", acct.id),
                    approval_keyring=keyring,
                    policy_config=changed_cfg,
                )

    # 3. Direct single_payment_limit_minor recheck even when execution_policy_hash matches
    # (simulated defense-in-depth: amount > current single_payment_limit_minor).
    with db_factory() as session:
        bad_cfg = _make_policy_config(single_payment_limit_minor=200_000)
        _cl, acct, pay, _appr, _gb, _ok = _seed_ready_payment(
            session, keyring, bad_cfg, amount_minor=250_000
        )
        with pytest.raises(ConflictError, match="single-payment limit"):
            ExecutionService.execute_payment(
                session,
                pay.id,
                PaymentExecuteRequest(execution_idempotency_key="h1-direct-lim"),
                _op("h1-op-e", acct.id),
                approval_keyring=keyring,
                policy_config=bad_cfg,
            )

    # 4. Irrelevant policy field changed -> execution STILL succeeds!
    with db_factory() as session:
        _cl, acct, pay, _appr, _gb, _ok = _seed_ready_payment(
            session, keyring, base_cfg, amount_minor=250_000
        )
        irrelevant_changed_cfg = _make_policy_config(
            config_version="h1-policy-v2-label-only",
            overdue_invoice_verdict=PolicyVerdict.DENY,
            single_payment_review_enabled=True,
            single_payment_review_threshold_minor=100_000,
            velocity_max_count=1,
            velocity_window_seconds=60,
            velocity_violation_verdict=PolicyVerdict.REVIEW,
            cross_invoice_duplicate_check_enabled=True,
            duplicate_heuristic_window_seconds=120,
        )
        resp = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="h1-irrel-ok"),
            _op("h1-op-e", acct.id),
            approval_keyring=keyring,
            policy_config=irrelevant_changed_cfg,
        )
        assert resp.payment_status == PaymentStatus.EXECUTED

    # 5. Pre-H1 historical audit row (no execution_policy_hash) falls back to full policy_config_hash.
    with db_factory() as session:
        _cl, acct, pay, _appr, _gb, _ok = _seed_ready_payment(
            session,
            keyring,
            base_cfg,
            amount_minor=250_000,
            include_execution_policy_hash=False,
        )
        drifted_cfg = _make_policy_config(single_payment_limit_minor=300_000)
        with pytest.raises(ConflictError, match="Policy configuration changed"):
            ExecutionService.execute_payment(
                session,
                pay.id,
                PaymentExecuteRequest(execution_idempotency_key="h1-legacy-drift"),
                _op("h1-op-e", acct.id),
                approval_keyring=keyring,
                policy_config=drifted_cfg,
            )


def test_finding4_idempotency_key_collision_preserves_valid_approval_and_reservation(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, acct, pay, appr, gb, opening_tx_key = _seed_ready_payment(session, keyring, cfg)
        op = _op("h1-op-e", acct.id)

        # Collide with the existing opening_balance transaction's idempotency_key!
        with pytest.raises(IdempotencyConflictError):
            ExecutionService.execute_payment(
                session,
                pay.id,
                PaymentExecuteRequest(execution_idempotency_key=opening_tx_key),
                op,
                approval_keyring=keyring,
                policy_config=cfg,
            )

        session.expire_all()
        assert session.get(Payment, pay.id).status == PaymentStatus.APPROVED.value  # type: ignore[union-attr]
        assert session.get(Approval, appr.id).status == ApprovalStatus.ACTIVE.value  # type: ignore[union-attr]
        assert session.get(ReviewClearance, gb.id).status == ReviewClearanceStatus.CLEARED.value  # type: ignore[union-attr]
        res = session.scalar(select(PaymentReservation).where(PaymentReservation.payment_id == pay.id))
        assert res is not None and res.status == PaymentReservationStatus.ACTIVE.value
        assert (
            session.scalar(
                select(PaymentExecution.id).where(PaymentExecution.payment_id == pay.id)
            )
            is None
        )
        conflict_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == pay.id,
                AuditEvent.event_type == "payment.execution.idempotency_conflict",
            )
        )
        assert conflict_ev is not None
        assert conflict_ev.outcome == AuditOutcome.DENIED.value
        assert (
            conflict_ev.details.get("reason_code")
            == "IDEMPOTENCY_KEY_COLLIDES_WITH_EXISTING_TRANSACTION"
        )

        # Fresh key succeeds cleanly on the untouched valid payment & approval!
        ok = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="h1-fresh-after-collision"),
            op,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert ok.payment_status == PaymentStatus.EXECUTED
        assert ok.execution.attempt_number == 1
        assert len(
            list(
                session.scalars(
                    select(LedgerEntry).where(LedgerEntry.transaction_id == ok.transaction_id)
                ).all()
            )
        ) == 2
        assert AuditService.verify_chain(session).is_valid is True
