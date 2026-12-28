"""Unit tests for Stage 4E deterministic, idempotent payment execution."""

from collections.abc import Generator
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
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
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
    EXECUTION_FINGERPRINT_VERSION_V1,
    ExecutionService,
    compute_execution_fingerprint,
)
from app.services.ledger_service import LedgerService

# Test-only synthetic signing secret (never used in production).
_KEY_HEX = "44" * 32


def _make_keyring(*, key_id: str = "exec-k1") -> ApprovalKeyring:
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


def _make_policy_config(
    *,
    min_account_balance_minor: int = 0,
    single_payment_limit_minor: int = 10_000_000,
    period_spend_limit_minor: int = 50_000_000,
    cooling_off_seconds: int = 0,
) -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="exec-policy-v1",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=cooling_off_seconds,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=single_payment_limit_minor,
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=period_spend_limit_minor,
        spend_window_seconds=86400,
        min_account_balance_minor=min_account_balance_minor,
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


def _ensure_clearing_account(
    session: Session,
    *,
    account_number: str = DEFAULT_CLEARING_ACCOUNT_NUMBER,
) -> Account:
    existing = session.scalar(
        select(Account).where(Account.account_number == account_number)
    )
    if existing is not None:
        return existing
    return AccountService.create_account(
        session,
        AccountCreate(
            account_number=account_number,
            owner_name="FinGuard Test Clearing",
            account_type=AccountType.CLEARING,
            currency="INR",
        ),
        ActorContext.system(actor_id="bank-seeder"),
    )


def _seed_payment_with_balances(
    session: Session,
    *,
    amount_minor: int = 250_000,
    funding_minor: int = 1_000_000,
    status: PaymentStatus = PaymentStatus.GATEWAY_APPROVED,
    gateway_event_type: str = "gateway.payment.allowed",
    gateway_outcome: AuditOutcome = AuditOutcome.ALLOWED,
    proposed_by_id: str = "op-proposer",
    proposed_by_type: str = PrincipalType.OPERATOR.value,
    with_reservation: bool = True,
    policy_config: PolicyConfiguration | None = None,
    clearing_account_number: str = DEFAULT_CLEARING_ACCOUNT_NUMBER,
) -> tuple[Account, Account, Beneficiary, Invoice, Payment]:
    cfg = policy_config or _make_policy_config()
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    clearing = _ensure_clearing_account(
        session, account_number=clearing_account_number
    )
    suffix = uuid.uuid4().hex[:8]
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-EX-{suffix}",
            owner_name="Exec Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    if funding_minor > 0:
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=f"seed-ex-fund-{uuid.uuid4().hex[:10]}",
                source_account_id=clearing.id,
                destination_account_id=account.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=funding_minor,
                currency="INR",
                description="Stage 4E unit test funding",
            ),
            seed_actor,
        )

    now = clock.utc_now()
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-EX-{suffix}",
        legal_name="Exec Vendor Pvt Ltd",
        display_name="Exec Vendor",
        bank_name="Synthetic Bank",
        bank_account_number=f"8877{suffix}",
        routing_code=f"SYEX{suffix[:7].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(days=3),
        created_by="admin-seed",
        created_at=now - timedelta(days=3),
        updated_at=now - timedelta(days=3),
    )
    invoice = Invoice(
        invoice_number=f"INV-EX-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=now.date() - timedelta(days=4),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="Stage 4E test invoice",
        created_by="admin-seed",
        created_at=now - timedelta(days=1),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([beneficiary, invoice])
    session.flush()

    payment = Payment(
        payment_reference=f"PAY-EX-{suffix}",
        idempotency_key=f"idem-ex-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=amount_minor,
        currency="INR",
        status=status.value,
        proposed_by_type=proposed_by_type,
        proposed_by_id=proposed_by_id,
        purpose="Stage 4E unit test payout",
        created_at=now,
        updated_at=now,
    )
    session.add(payment)
    session.flush()

    gw_audit = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type=gateway_event_type,
            outcome=gateway_outcome,
            actor_type=PrincipalType.SYSTEM.value,
            actor_id="bank-gateway",
            account_id=account.id,
            payment_id=payment.id,
            details={
                "policy_config_version": cfg.config_version,
                "policy_config_hash": cfg.compute_hash(),
                "reason_codes": (
                    ["GATEWAY_REVIEW_REQUIRED"]
                    if status == PaymentStatus.PENDING_REVIEW
                    else ["GATEWAY_ALLOW"]
                ),
            },
        ),
    )
    payment.gateway_decision_audit_id = gw_audit.id

    if with_reservation:
        session.add(
            PaymentReservation(
                payment_id=payment.id,
                source_account_id=account.id,
                amount_minor=amount_minor,
                currency="INR",
                status=PaymentReservationStatus.ACTIVE.value,
                created_at=now,
                released_at=None,
            )
        )
    session.commit()
    return clearing, account, beneficiary, invoice, payment


def _prepare_ready_payment(
    session: Session,
    keyring: ApprovalKeyring,
    *,
    with_gate_a: bool = False,
    amount_minor: int = 250_000,
    funding_minor: int = 1_000_000,
    proposer_id: str = "op-proposer",
    gate_a_id: str = "appr-ga",
    approver_id: str = "appr-a",
    gate_b_id: str = "appr-r",
    policy_config: PolicyConfiguration | None = None,
    approval_ttl_seconds: int = 900,
    review_ttl_seconds: int = 900,
) -> tuple[Account, Account, Beneficiary, Invoice, Payment, Approval, ReviewClearance, ReviewClearance | None]:
    cfg = policy_config or _make_policy_config()
    clearing, account, beneficiary, invoice, payment = _seed_payment_with_balances(
        session,
        amount_minor=amount_minor,
        funding_minor=funding_minor,
        status=PaymentStatus.PENDING_REVIEW if with_gate_a else PaymentStatus.GATEWAY_APPROVED,
        gateway_event_type=(
            "gateway.payment.review_required" if with_gate_a else "gateway.payment.allowed"
        ),
        gateway_outcome=AuditOutcome.INFO if with_gate_a else AuditOutcome.ALLOWED,
        proposed_by_id=proposer_id,
        policy_config=cfg,
    )

    gate_a_rc: ReviewClearance | None = None
    if with_gate_a:
        ga_principal = _principal(gate_a_id, PrincipalType.APPROVER)
        pkg_a = ApprovalService.get_gate_a_review_package(session, payment.id, ga_principal)
        ga_resp = ApprovalService.submit_gate_a_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Gate A cleared for Stage 4E test",
                expected_payload_hash=pkg_a.bound_payload_hash,
            ),
            ga_principal,
            review_ttl_seconds=review_ttl_seconds,
        )
        gate_a_rc = session.get(ReviewClearance, ga_resp.review_clearance.id)

    approver = _principal(approver_id, PrincipalType.APPROVER)
    appr_resp = ApprovalService.approve_payment(
        session,
        payment.id,
        PaymentApproveRequest(),
        approver,
        approval_keyring=keyring,
        approval_ttl_seconds=approval_ttl_seconds,
        policy_config=cfg,
    )
    approval = session.get(Approval, appr_resp.approval.id)
    assert approval is not None

    reviewer = _principal(gate_b_id, PrincipalType.APPROVER)
    gb_resp = ApprovalService.submit_gate_b_review(
        session,
        payment.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="Gate B cleared for Stage 4E test",
            expected_payload_hash=approval.payload_hash,
        ),
        reviewer,
        approval_keyring=keyring,
        review_ttl_seconds=review_ttl_seconds,
        policy_config=cfg,
    )
    gate_b_rc = session.get(ReviewClearance, gb_resp.review_clearance.id)
    assert gate_b_rc is not None

    session.refresh(payment)
    return clearing, account, beneficiary, invoice, payment, approval, gate_b_rc, gate_a_rc


# ---- 1. Fingerprint determinism & binding ----


def test_execution_fingerprint_determinism_payload_binding_and_validation() -> None:
    base_kwargs: dict[str, Any] = {
        "payment_id": uuid.uuid4(),
        "invoice_id": uuid.uuid4(),
        "source_account_id": uuid.uuid4(),
        "destination_account_id": uuid.uuid4(),
        "beneficiary_id": uuid.uuid4(),
        "amount_minor": 125_000,
        "currency": "INR",
        "approval_id": uuid.uuid4(),
        "approval_payload_hash": "a" * 64,
        "review_clearance_id": uuid.uuid4(),
        "review_bound_payload_hash": "a" * 64,
        "gateway_decision_audit_id": uuid.uuid4(),
    }
    fp1 = compute_execution_fingerprint(**base_kwargs)
    fp2 = compute_execution_fingerprint(**base_kwargs)
    assert fp1 == fp2
    assert len(fp1) == 64
    assert fp1 == fp1.lower()
    assert EXECUTION_FINGERPRINT_VERSION_V1 == "finguard.exec_fp.v1"

    # Mutating any single bound field produces a different fingerprint.
    mutations: list[tuple[str, Any]] = [
        ("payment_id", uuid.uuid4()),
        ("invoice_id", uuid.uuid4()),
        ("source_account_id", uuid.uuid4()),
        ("destination_account_id", uuid.uuid4()),
        ("beneficiary_id", uuid.uuid4()),
        ("amount_minor", 125_001),
        ("currency", "USD"),
        ("approval_id", uuid.uuid4()),
        ("approval_payload_hash", "b" * 64),
        ("review_clearance_id", uuid.uuid4()),
        ("review_bound_payload_hash", "b" * 64),
        ("gateway_decision_audit_id", uuid.uuid4()),
    ]
    for key, new_val in mutations:
        altered = dict(base_kwargs)
        altered[key] = new_val
        assert compute_execution_fingerprint(**altered) != fp1, f"{key} must affect fingerprint"

    # Validation failures.
    same_acct = dict(base_kwargs, destination_account_id=base_kwargs["source_account_id"])
    with pytest.raises(ValidationDomainError):
        compute_execution_fingerprint(**same_acct)
    with pytest.raises(ValidationDomainError):
        compute_execution_fingerprint(**dict(base_kwargs, amount_minor=0))
    with pytest.raises(ValidationDomainError):
        compute_execution_fingerprint(**dict(base_kwargs, amount_minor=True))
    with pytest.raises(ValidationDomainError):
        compute_execution_fingerprint(**dict(base_kwargs, currency="inr"))
    with pytest.raises(ValidationDomainError):
        compute_execution_fingerprint(**dict(base_kwargs, approval_payload_hash="NOT_HEX"))
    with pytest.raises(ValidationDomainError):
        compute_execution_fingerprint(**dict(base_kwargs, payment_id="not-a-uuid"))


# ---- 2. Happy paths (standard & post-Gate-A) ----


@pytest.mark.parametrize("with_gate_a", [False, True])
def test_execute_payment_succeeds_atomically_and_reconciles_ledger(
    db_factory: sessionmaker[Session],
    with_gate_a: bool,
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        clearing, account, _ben, invoice, payment, approval, gate_b_rc, gate_a_rc = (
            _prepare_ready_payment(
                session,
                keyring,
                with_gate_a=with_gate_a,
                policy_config=cfg,
            )
        )
        initial_op_balance = account.balance_minor
        initial_cl_balance = clearing.balance_minor

        executor = _principal(
            "op-executor",
            PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({account.id}),
        )
        idem_key = f"exec-ok-{uuid.uuid4().hex[:10]}"
        resp = ExecutionService.execute_payment(
            session,
            payment.id,
            PaymentExecuteRequest(execution_idempotency_key=idem_key),
            executor,
            approval_keyring=keyring,
            policy_config=cfg,
            correlation_id="corr-4e-ok",
        )

        assert resp.replayed is False
        assert resp.payment_status == PaymentStatus.EXECUTED
        assert resp.invoice_status == InvoiceStatus.PAID
        assert resp.approval_status == ApprovalStatus.CONSUMED
        assert resp.review_clearance_status == ReviewClearanceStatus.CONSUMED
        assert resp.execution.status == PaymentExecutionStatus.SUCCEEDED
        assert resp.execution.attempt_number == 1
        assert resp.execution.transaction_id == resp.transaction_id

        # Verify authoritative persisted state.
        stored_payment = session.get(Payment, payment.id)
        stored_invoice = session.get(Invoice, invoice.id)
        stored_approval = session.get(Approval, approval.id)
        stored_gb = session.get(ReviewClearance, gate_b_rc.id)
        stored_res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment.id)
        )
        stored_tx = session.get(Transaction, resp.transaction_id)
        stored_exec = session.get(PaymentExecution, resp.execution.id)
        assert stored_payment is not None and stored_payment.status == PaymentStatus.EXECUTED.value
        assert stored_invoice is not None and stored_invoice.status == InvoiceStatus.PAID.value
        assert stored_approval is not None and stored_approval.status == ApprovalStatus.CONSUMED.value
        assert stored_gb is not None and stored_gb.status == ReviewClearanceStatus.CONSUMED.value
        assert stored_res is not None and stored_res.status == PaymentReservationStatus.CONSUMED.value
        assert stored_tx is not None and stored_tx.status == TransactionStatus.EXECUTED.value
        assert stored_tx.transaction_type == TransactionType.SIMULATED_PAYOUT.value
        assert stored_tx.request_fingerprint == resp.execution.execution_fingerprint
        assert stored_exec is not None and stored_exec.audit_event_id is not None

        if with_gate_a and gate_a_rc is not None:
            stored_ga = session.get(ReviewClearance, gate_a_rc.id)
            assert stored_ga is not None and stored_ga.status == ReviewClearanceStatus.CLEARED.value

        # Exact 2 balanced double-entry ledger rows (DEBIT operating, CREDIT clearing).
        entries = list(
            session.scalars(
                select(LedgerEntry)
                .where(LedgerEntry.transaction_id == resp.transaction_id)
                .order_by(LedgerEntry.entry_index.asc())
            ).all()
        )
        assert len(entries) == 2
        assert entries[0].entry_index == 1
        assert entries[0].entry_type == LedgerEntryType.DEBIT.value
        assert entries[0].account_id == account.id
        assert entries[0].amount_minor == payment.amount_minor
        assert entries[1].entry_index == 2
        assert entries[1].entry_type == LedgerEntryType.CREDIT.value
        assert entries[1].account_id == clearing.id
        assert entries[1].amount_minor == payment.amount_minor

        session.refresh(account)
        session.refresh(clearing)
        assert account.balance_minor == initial_op_balance - payment.amount_minor
        assert clearing.balance_minor == initial_cl_balance - payment.amount_minor

        report = LedgerService.verify_reconciliation(session, currency="INR")
        assert report.is_balanced is True

        # Audit chain valid & events contain no secrets/signatures.
        assert AuditService.verify_chain(session).is_valid is True
        events = list(
            session.scalars(
                select(AuditEvent).where(AuditEvent.payment_id == payment.id)
            ).all()
        )
        event_types = {e.event_type for e in events}
        assert "payment.execution.started" in event_types
        assert "payment.executed" in event_types
        for ev in events:
            raw = str(ev.details)
            assert _KEY_HEX not in raw
            assert approval.signature not in raw


def test_post_internal_transaction_still_refuses_simulated_payout(
    db_factory: sessionmaker[Session],
) -> None:
    with db_factory() as session:
        clearing, account, _ben, _inv, _pay = _seed_payment_with_balances(session)
        with pytest.raises(AuthorizationRequiredError):
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key=f"direct-payout-{uuid.uuid4().hex[:8]}",
                    source_account_id=account.id,
                    destination_account_id=clearing.id,
                    transaction_type=TransactionType.SIMULATED_PAYOUT,
                    amount_minor=1_000,
                    currency="INR",
                    description="Should be blocked",
                ),
                ActorContext.system(actor_id="bank-seeder"),
            )


# ---- 3. Eligibility, Gate B, Gate A, approval, policy, and account checks ----


def test_execute_payment_eligibility_and_fail_closed_checks(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        # Missing payment -> non-enumerating NotFoundError.
        op = _principal("op-exec", PrincipalType.OPERATOR)
        with pytest.raises(NotFoundError):
            ExecutionService.execute_payment(
                session,
                uuid.uuid4(),
                PaymentExecuteRequest(execution_idempotency_key="exec-missing"),
                op,
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Unauthorized source_account_id -> non-enumerating NotFoundError.
        _cl, account, _b, _i, payment, _appr, _gb, _ga = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        with pytest.raises(NotFoundError):
            ExecutionService.execute_payment(
                session,
                payment.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-unauth-acct"),
                _principal("op-exec", PrincipalType.OPERATOR),
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Invalid policy_config_status -> ConflictError.
        auth_op = _principal(
            "op-exec",
            PrincipalType.OPERATOR,
            authorized_account_ids=frozenset({account.id}),
        )
        with pytest.raises(ConflictError):
            ExecutionService.execute_payment(
                session,
                payment.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-bad-pol"),
                auth_op,
                approval_keyring=keyring,
                policy_config=cfg,
                policy_config_status="invalid",
            )

        # Unapproved states (proposed, pending_review, gateway_approved).
        for st, ev, oc in (
            (PaymentStatus.PROPOSED, "gateway.payment.allowed", AuditOutcome.ALLOWED),
            (PaymentStatus.PENDING_REVIEW, "gateway.payment.review_required", AuditOutcome.INFO),
            (PaymentStatus.GATEWAY_APPROVED, "gateway.payment.allowed", AuditOutcome.ALLOWED),
        ):
            _cl2, acc2, _b2, _i2, p2 = _seed_payment_with_balances(
                session,
                status=st,
                gateway_event_type=ev,
                gateway_outcome=oc,
                policy_config=cfg,
            )
            with pytest.raises(InvalidStateTransitionError):
                ExecutionService.execute_payment(
                    session,
                    p2.id,
                    PaymentExecuteRequest(execution_idempotency_key=f"exec-st-{st.value}"),
                    _principal(
                        "op-exec",
                        PrincipalType.OPERATOR,
                        authorized_account_ids=frozenset({acc2.id}),
                    ),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )

        # Approved payment WITHOUT Gate B clearance -> ConflictError.
        _cl3, acc3, _b3, _i3, p3 = _seed_payment_with_balances(session, policy_config=cfg)
        ApprovalService.approve_payment(
            session,
            p3.id,
            PaymentApproveRequest(),
            _principal("appr-a", PrincipalType.APPROVER),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        with pytest.raises(ConflictError, match="Gate B"):
            ExecutionService.execute_payment(
                session,
                p3.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-no-gb"),
                _principal(
                    "op-exec",
                    PrincipalType.OPERATOR,
                    authorized_account_ids=frozenset({acc3.id}),
                ),
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Gate A alone (without Gate B) must NEVER satisfy Gate B.
        _cl4, acc4, _b4, _i4, p4 = _seed_payment_with_balances(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            gateway_event_type="gateway.payment.review_required",
            gateway_outcome=AuditOutcome.INFO,
            policy_config=cfg,
        )
        ga_p = _principal("appr-ga", PrincipalType.APPROVER)
        pkg_a = ApprovalService.get_gate_a_review_package(session, p4.id, ga_p)
        ApprovalService.submit_gate_a_review(
            session,
            p4.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="GA only",
                expected_payload_hash=pkg_a.bound_payload_hash,
            ),
            ga_p,
        )
        ApprovalService.approve_payment(
            session,
            p4.id,
            PaymentApproveRequest(),
            _principal("appr-a", PrincipalType.APPROVER),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        with pytest.raises(ConflictError, match="Gate B"):
            ExecutionService.execute_payment(
                session,
                p4.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-ga-only"),
                _principal(
                    "op-exec",
                    PrincipalType.OPERATOR,
                    authorized_account_ids=frozenset({acc4.id}),
                ),
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Revoked approval -> InvalidStateTransitionError (payment cancelled).
        _cl5, acc5, _b5, _i5, p5, appr5, _gb5, _ga5 = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        ApprovalService.revoke_approval(
            session,
            appr5.id,
            ApprovalRevokeRequest(revocation_reason="Revoked before execution"),
            _principal("appr-a", PrincipalType.APPROVER),
        )
        with pytest.raises(InvalidStateTransitionError):
            ExecutionService.execute_payment(
                session,
                p5.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-revoked"),
                _principal(
                    "op-exec",
                    PrincipalType.OPERATOR,
                    authorized_account_ids=frozenset({acc5.id}),
                ),
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Expired Gate B clearance -> ApprovalExpiredError.
        _cl6, acc6, _b6, _i6, p6, _appr6, gb6, _ga6 = _prepare_ready_payment(
            session, keyring, policy_config=cfg, review_ttl_seconds=60, approval_ttl_seconds=900
        )
        future = clock.utc_now() + timedelta(seconds=120)
        monkeypatch.setattr(clock, "utc_now", lambda: future.replace(tzinfo=timezone.utc))
        try:
            with pytest.raises(ApprovalExpiredError):
                ExecutionService.execute_payment(
                    session,
                    p6.id,
                    PaymentExecuteRequest(execution_idempotency_key="exec-gb-exp"),
                    _principal(
                        "op-exec",
                        PrincipalType.OPERATOR,
                        authorized_account_ids=frozenset({acc6.id}),
                    ),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
        finally:
            monkeypatch.undo()

        # Tampered approval signature -> ApprovalSignatureError.
        _cl7, acc7, _b7, _i7, p7, appr7, _gb7, _ga7 = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        appr7.signature = "0" * 64
        session.commit()
        with pytest.raises(ApprovalSignatureError):
            ExecutionService.execute_payment(
                session,
                p7.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-bad-sig"),
                _principal(
                    "op-exec",
                    PrincipalType.OPERATOR,
                    authorized_account_ids=frozenset({acc7.id}),
                ),
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Frozen source account -> ConflictError.
        _cl8, acc8, _b8, _i8, p8, _appr8, _gb8, _ga8 = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        acc8.status = AccountStatus.FROZEN.value
        session.commit()
        with pytest.raises(ConflictError, match="not active"):
            ExecutionService.execute_payment(
                session,
                p8.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-frozen"),
                _principal(
                    "op-exec",
                    PrincipalType.OPERATOR,
                    authorized_account_ids=frozenset({acc8.id}),
                ),
                approval_keyring=keyring,
                policy_config=cfg,
            )


def test_execute_payment_policy_limits_do_not_double_count_self_reservation(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    # Balance 1_000_000, payment 250_000, min reserve 750_000, spend limit 250_000.
    # If self's active reservation were double-subtracted, BOTH checks would fail!
    exact_cfg = _make_policy_config(
        min_account_balance_minor=750_000,
        single_payment_limit_minor=250_000,
        period_spend_limit_minor=250_000,
    )
    with db_factory() as session:
        _cl, account, _b, _i, payment, _appr, _gb, _ga = _prepare_ready_payment(
            session,
            keyring,
            amount_minor=250_000,
            funding_minor=1_000_000,
            policy_config=exact_cfg,
        )
        resp = ExecutionService.execute_payment(
            session,
            payment.id,
            PaymentExecuteRequest(execution_idempotency_key="exec-no-dbl-count"),
            _principal(
                "op-exec",
                PrincipalType.OPERATOR,
                authorized_account_ids=frozenset({account.id}),
            ),
            approval_keyring=keyring,
            policy_config=exact_cfg,
        )
        assert resp.payment_status == PaymentStatus.EXECUTED
        assert resp.replayed is False


# ---- 4. Authorization & Separation of Duties ----


def test_execute_payment_sod_and_principal_restrictions(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, account, _b, _i, payment, _appr, _gb, _ga = _prepare_ready_payment(
            session,
            keyring,
            with_gate_a=True,
            proposer_id="id-p",
            gate_a_id="id-ga",
            approver_id="id-a",
            gate_b_id="id-r",
            policy_config=cfg,
        )
        scope = frozenset({account.id})

        # Non-executor principal types.
        with pytest.raises(SeparationOfDutiesError) as exc_agent:
            ExecutionService.execute_payment(
                session,
                payment.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-sod-agent"),
                _principal("agent-1", PrincipalType.AGENT_SERVICE, authorized_account_ids=scope),
                approval_keyring=keyring,
                policy_config=cfg,
            )
        assert exc_agent.value.rule_code == "SOD_AGENT_FORBIDDEN"

        for bad_type in (PrincipalType.APPROVER, PrincipalType.EVALUATOR_READONLY):
            with pytest.raises(AuthorizationRequiredError):
                ExecutionService.execute_payment(
                    session,
                    payment.id,
                    PaymentExecuteRequest(execution_idempotency_key=f"exec-bad-{bad_type.value}"),
                    _principal("other-id", bad_type, authorized_account_ids=scope),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )

        # E == P, E == A, E == R, E == GA.
        for bad_id, expected_rule in (
            ("id-p", "SOD_PROPOSER_CANNOT_EXECUTE"),
            ("id-a", "SOD_APPROVER_CANNOT_EXECUTE"),
            ("id-r", "SOD_REVIEWER_CANNOT_EXECUTE"),
            ("id-ga", "SOD_GATE_A_REVIEWER_CANNOT_EXECUTE"),
        ):
            with pytest.raises(SeparationOfDutiesError) as exc_sod:
                ExecutionService.execute_payment(
                    session,
                    payment.id,
                    PaymentExecuteRequest(execution_idempotency_key=f"exec-sod-{bad_id}"),
                    _principal(bad_id, PrincipalType.ADMIN, authorized_account_ids=scope),
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
            assert exc_sod.value.rule_code == expected_rule

        # Distinct admin E succeeds.
        ok = ExecutionService.execute_payment(
            session,
            payment.id,
            PaymentExecuteRequest(execution_idempotency_key="exec-sod-ok"),
            _principal("id-e", PrincipalType.ADMIN, authorized_account_ids=scope),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert ok.payment_status == PaymentStatus.EXECUTED


# ---- 5. Idempotency, replay, conflicts, and Tx1 -> Tx2 classification ----


def test_execute_payment_replay_and_idempotency_conflicts(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()
    with db_factory() as session:
        _cl, acc1, _b1, _i1, p1, _appr1, _gb1, _ga1 = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        _cl2, acc2, _b2, _i2, p2, _appr2, _gb2, _ga2 = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        op1 = _principal("op-e1", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc1.id, acc2.id}))
        op2 = _principal("op-e2", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc1.id, acc2.id}))

        first = ExecutionService.execute_payment(
            session,
            p1.id,
            PaymentExecuteRequest(execution_idempotency_key="exec-idem-1"),
            op1,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert first.replayed is False

        # Identical replay returns same transaction, zero extra ledger entries.
        replay = ExecutionService.execute_payment(
            session,
            p1.id,
            PaymentExecuteRequest(execution_idempotency_key="exec-idem-1"),
            op1,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert replay.replayed is True
        assert replay.transaction_id == first.transaction_id
        assert replay.execution.id == first.execution.id

        # Same key reused for a different payment -> IdempotencyConflictError.
        with pytest.raises(IdempotencyConflictError):
            ExecutionService.execute_payment(
                session,
                p2.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-idem-1"),
                op1,
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Same key reused by a different executor -> IdempotencyConflictError.
        with pytest.raises(IdempotencyConflictError):
            ExecutionService.execute_payment(
                session,
                p1.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-idem-1"),
                op2,
                approval_keyring=keyring,
                policy_config=cfg,
            )

        # Different key on already-executed payment -> ConflictError.
        with pytest.raises(ConflictError):
            ExecutionService.execute_payment(
                session,
                p1.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-idem-diff"),
                op1,
                approval_keyring=keyring,
                policy_config=cfg,
            )

        tx_count = len(
            list(
                session.scalars(
                    select(Transaction).where(
                        Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                    )
                ).all()
            )
        )
        assert tx_count == 1


def test_tx1_failure_classification_retryable_terminal_and_uncertain(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    cfg = _make_policy_config()

    # Case A: Transient ApprovalKeyUnavailableError in Tx1 -> failed_retryable, retry succeeds!
    with db_factory() as session:
        _cl, acc, _b, _i, pay, _appr, _gb, _ga = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        op = _principal("op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))
        calls = {"n": 0}
        orig_verify = ExecutionService._verify_execution_preconditions

        def _fail_tx1_key(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 2:
                raise ApprovalKeyUnavailableError("Simulated transient keyring outage.")
            return orig_verify(*args, **kwargs)

        monkeypatch.setattr(ExecutionService, "_verify_execution_preconditions", _fail_tx1_key)
        try:
            with pytest.raises(ApprovalKeyUnavailableError):
                ExecutionService.execute_payment(
                    session,
                    pay.id,
                    PaymentExecuteRequest(execution_idempotency_key="exec-retry-k"),
                    op,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
        finally:
            monkeypatch.undo()

        session.expire_all()
        p_after = session.get(Payment, pay.id)
        exec_row = session.scalar(
            select(PaymentExecution).where(PaymentExecution.payment_id == pay.id)
        )
        assert p_after is not None and p_after.status == PaymentStatus.APPROVED.value
        assert exec_row is not None and exec_row.status == PaymentExecutionStatus.FAILED_RETRYABLE.value
        assert exec_row.attempt_number == 1

        # Retry with the same key succeeds as attempt_number=2!
        retried = ExecutionService.execute_payment(
            session,
            pay.id,
            PaymentExecuteRequest(execution_idempotency_key="exec-retry-k"),
            op,
            approval_keyring=keyring,
            policy_config=cfg,
        )
        assert retried.replayed is False
        assert retried.payment_status == PaymentStatus.EXECUTED
        assert retried.execution.attempt_number == 2

    # Case B: Permanent LedgerIntegrityError in Tx1 -> failed_terminal + Payment='failed' + hold released.
    with db_factory() as session:
        _cl, acc, _b, _i, pay, appr, gb, _ga = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        op = _principal("op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))

        def _fail_payout(*args: Any, **kwargs: Any) -> Any:
            raise LedgerIntegrityError("Simulated ledger invariant failure.")

        monkeypatch.setattr(LedgerService, "post_simulated_payout_flush_only", _fail_payout)
        try:
            with pytest.raises(LedgerIntegrityError):
                ExecutionService.execute_payment(
                    session,
                    pay.id,
                    PaymentExecuteRequest(execution_idempotency_key="exec-term-k"),
                    op,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
        finally:
            monkeypatch.undo()

        session.expire_all()
        p_term = session.get(Payment, pay.id)
        a_term = session.get(Approval, appr.id)
        gb_term = session.get(ReviewClearance, gb.id)
        r_term = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == pay.id)
        )
        e_term = session.scalar(
            select(PaymentExecution).where(PaymentExecution.payment_id == pay.id)
        )
        assert p_term is not None and p_term.status == PaymentStatus.FAILED.value
        assert a_term is not None and a_term.status == ApprovalStatus.REVOKED.value
        assert gb_term is not None and gb_term.status == ReviewClearanceStatus.INVALIDATED.value
        assert r_term is not None and r_term.status == PaymentReservationStatus.RELEASED.value
        assert e_term is not None and e_term.status == PaymentExecutionStatus.FAILED_TERMINAL.value
        assert session.scalar(
            select(Transaction).where(
                Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value,
                Transaction.idempotency_key == "exec-term-k",
            )
        ) is None

    # Case C: Unexpected crash inside Tx1 -> Payment='approved', PaymentExecution='uncertain', 0 payout tx.
    with db_factory() as session:
        _cl, acc, _b, _i, pay, _appr, _gb, _ga = _prepare_ready_payment(
            session, keyring, policy_config=cfg
        )
        op = _principal("op-e", PrincipalType.OPERATOR, authorized_account_ids=frozenset({acc.id}))

        def _crash_payout(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("Simulated mid-Tx1 process failure.")

        monkeypatch.setattr(LedgerService, "post_simulated_payout_flush_only", _crash_payout)
        try:
            with pytest.raises(RuntimeError):
                ExecutionService.execute_payment(
                    session,
                    pay.id,
                    PaymentExecuteRequest(execution_idempotency_key="exec-unc-k"),
                    op,
                    approval_keyring=keyring,
                    policy_config=cfg,
                )
        finally:
            monkeypatch.undo()

        session.expire_all()
        p_unc = session.get(Payment, pay.id)
        e_unc = session.scalar(
            select(PaymentExecution).where(PaymentExecution.payment_id == pay.id)
        )
        assert p_unc is not None and p_unc.status == PaymentStatus.APPROVED.value
        assert e_unc is not None and e_unc.status == PaymentExecutionStatus.UNCERTAIN.value

        # Retrying an uncertain execution is blocked until Stage 4F reconciliation.
        with pytest.raises(ConflictError, match="uncertain"):
            ExecutionService.execute_payment(
                session,
                pay.id,
                PaymentExecuteRequest(execution_idempotency_key="exec-unc-k"),
                op,
                approval_keyring=keyring,
                policy_config=cfg,
            )
