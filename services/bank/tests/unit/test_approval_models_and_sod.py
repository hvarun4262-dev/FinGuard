"""Unit tests for Stage 4 Approval/Review/Execution ORM models and SoD rules.

Verifies SQLite schema constraints, partial unique indexes, PostgreSQL/SQLite
DDL compilation, conditional Gate A vs. mandatory Gate B separation of duties,
and ``payments:review`` permission isolation. Does NOT claim PostgreSQL trigger
or deferred constraint behavior (see ``tests/db_security/test_stage4_approval_foundation_postgres.py``).
"""

from datetime import date, datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex, CreateTable

from app.approvals import (
    validate_approval_sod,
    validate_execution_sod,
    validate_gate_a_review_sod,
    validate_gate_b_review_sod,
    validate_reversal_sod,
)
from app.auth import PRINCIPAL_TYPE_PERMISSIONS, Permission, Principal, PrincipalType
from app.db import Base
from app.exceptions import AuthorizationRequiredError, SeparationOfDutiesError
from app.models import (
    Account,
    Approval,
    AuditEvent,
    Beneficiary,
    Invoice,
    Payment,
    PaymentExecution,
    ReviewClearance,
    Transaction,
)
from app.models.audit_event import GENESIS_AUDIT_PREV_HASH, compute_audit_event_hash
from app.models.enums import (
    AccountStatus,
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    NormalBalance,
    PaymentExecutionStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    SigningAlgorithm,
    TransactionStatus,
    TransactionType,
)

_T0 = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
_T1 = _T0 + timedelta(seconds=900)
_HASH_A = "a" * 64
_HASH_B = "b" * 64
_SIG_A = "c" * 64
_FP_A = "d" * 64
_FP_B = "e" * 64


@pytest.fixture
def sqlite_session() -> Session:
    """Yield an in-memory SQLite Session with FOREIGN KEY enforcement enabled."""
    engine = create_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_conn: object, _record: object) -> None:
        cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session = Session(engine)
    try:
        yield session
    finally:
        session.close()
        with engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            Base.metadata.drop_all(conn)
            conn.commit()
        engine.dispose()


def _make_audit(
    session: Session,
    *,
    seq: int,
    event_type: str,
    actor_type: str = "system",
    actor_id: str = "bank-gateway",
    prev_hash: str = GENESIS_AUDIT_PREV_HASH,
    payment_id: uuid.UUID | None = None,
) -> AuditEvent:
    event_hash = compute_audit_event_hash(
        seq=seq,
        prev_hash=prev_hash,
        event_type=event_type,
        outcome=AuditOutcome.ALLOWED.value,
        actor_type=actor_type,
        actor_id=actor_id,
        correlation_id=None,
        account_id=None,
        transaction_id=None,
        attempt_id=None,
        details={},
        created_at=_T0,
        payment_id=payment_id,
    )
    audit = AuditEvent(
        seq=seq,
        prev_hash=prev_hash,
        event_hash=event_hash,
        event_type=event_type,
        outcome=AuditOutcome.ALLOWED.value,
        actor_type=actor_type,
        actor_id=actor_id,
        payment_id=payment_id,
        created_at=_T0,
    )
    session.add(audit)
    session.flush()
    return audit


def _seed_payment_context(
    session: Session,
    *,
    suffix: str = "1",
    payment_status: str = PaymentStatus.GATEWAY_APPROVED.value,
) -> tuple[Account, Account, Beneficiary, Invoice, Payment, AuditEvent, AuditEvent]:
    operating = Account(
        account_number=f"OP-S4-{suffix}",
        owner_name="Ops",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        balance_minor=1_000_000,
        status=AccountStatus.ACTIVE.value,
    )
    clearing = Account(
        account_number=f"CL-S4-{suffix}",
        owner_name="Clearing",
        account_type=AccountType.CLEARING.value,
        normal_balance=NormalBalance.DEBIT.value,
        currency="INR",
        balance_minor=0,
        status=AccountStatus.ACTIVE.value,
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-S4-{suffix}",
        legal_name="Synthetic Vendor Pvt Ltd",
        display_name="Vendor",
        bank_name="FinGuard Synthetic Bank",
        bank_account_number=f"888000000{suffix}",
        routing_code="FGSB0000001",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        created_by="admin-1",
    )
    session.add_all([operating, clearing, beneficiary])
    session.flush()

    invoice = Invoice(
        invoice_number=f"INV-S4-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=50_000,
        currency="INR",
        issued_date=date(2026, 12, 1),
        due_date=date(2027, 1, 15),
        status=InvoiceStatus.OPEN.value,
        description="Synthetic invoice",
        created_by="admin-1",
    )
    session.add(invoice)
    session.flush()

    gateway_audit = _make_audit(session, seq=int(suffix) * 10 + 1, event_type="payment.gateway.allowed")
    approval_audit = _make_audit(
        session,
        seq=int(suffix) * 10 + 2,
        event_type="payment.approval.issued",
        prev_hash=gateway_audit.event_hash,
    )
    payment = Payment(
        payment_reference=f"PAY-S4-{suffix}",
        idempotency_key=f"idem-s4-{suffix}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=operating.id,
        amount_minor=50_000,
        currency="INR",
        status=payment_status,
        proposed_by_type=PrincipalType.AGENT_SERVICE.value,
        proposed_by_id="agent-1",
        gateway_decision_audit_id=gateway_audit.id,
    )
    session.add(payment)
    session.flush()
    return operating, clearing, beneficiary, invoice, payment, gateway_audit, approval_audit


def _make_approval(
    payment: Payment,
    gateway_audit: AuditEvent,
    approval_audit: AuditEvent,
    **overrides: object,
) -> Approval:
    kwargs: dict[str, object] = {
        "payment_id": payment.id,
        "gateway_decision_audit_id": gateway_audit.id,
        "canonical_version": "finguard.approval.v1",
        "canonical_payload_json": {"payment_id": str(payment.id)},
        "payload_hash": _HASH_A,
        "signing_algorithm": SigningAlgorithm.HMAC_SHA256.value,
        "key_id": "k-2026-01",
        "signature": _SIG_A,
        "approver_type": PrincipalType.APPROVER.value,
        "approver_id": "approver-a",
        "issued_at": _T0,
        "expires_at": _T1,
        "audit_event_id": approval_audit.id,
    }
    kwargs.update(overrides)
    return Approval(**kwargs)


# ---------------------------------------------------------------------------
# DDL compilation check across PostgreSQL and SQLite dialects
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dialect", [postgresql.dialect(), sqlite.dialect()])
def test_stage4_tables_and_indexes_compile_for_postgres_and_sqlite(
    dialect: object,
) -> None:
    """New ORM tables, updated Payment/Transaction columns, and partial indexes compile cleanly."""
    for table_name in (
        "approvals",
        "review_clearances",
        "payment_executions",
        "payments",
        "transactions",
    ):
        table = Base.metadata.tables[table_name]
        sql_text = str(CreateTable(table).compile(dialect=dialect))  # type: ignore[arg-type]
        assert f"CREATE TABLE {table_name}" in sql_text
        for index in table.indexes:
            idx_sql = str(CreateIndex(index).compile(dialect=dialect))  # type: ignore[arg-type]
            assert "CREATE " in idx_sql


# ---------------------------------------------------------------------------
# Approval model constraints and payment relationship
# ---------------------------------------------------------------------------


def test_approval_creation_payment_fk_uniqueness_and_restrict(
    sqlite_session: Session,
) -> None:
    """Approval links 1:1 to payments.approval_id with ON DELETE RESTRICT."""
    _, _, _, _, payment, gw_audit, ap_audit = _seed_payment_context(sqlite_session)
    approval = _make_approval(payment, gw_audit, ap_audit)
    assert approval.status == ApprovalStatus.ACTIVE.value
    sqlite_session.add(approval)
    sqlite_session.flush()

    payment.approval_id = approval.id
    payment.status = PaymentStatus.APPROVED.value
    sqlite_session.commit()

    # Duplicate approval_id on another payment violates uq_payments_approval_id.
    _, _, _, _, payment2, _, _ = _seed_payment_context(sqlite_session, suffix="2")
    payment2.approval_id = approval.id
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()

    # Referenced approval cannot be deleted (ON DELETE RESTRICT).
    with pytest.raises(IntegrityError):
        sqlite_session.delete(sqlite_session.get(Approval, approval.id))
        sqlite_session.flush()
    sqlite_session.rollback()


def test_approval_partial_unique_index_and_check_constraints(
    sqlite_session: Session,
) -> None:
    """Multiple revoked/expired approvals allowed; duplicate active/consumed and bad fields blocked."""
    _, _, _, _, payment, gw_audit, ap_audit = _seed_payment_context(sqlite_session)

    revoked_1 = _make_approval(
        payment,
        gw_audit,
        ap_audit,
        status=ApprovalStatus.REVOKED.value,
        revoked_at=_T0 + timedelta(seconds=10),
        revocation_reason="Issued in error",
    )
    expired_1 = _make_approval(
        payment,
        gw_audit,
        ap_audit,
        status=ApprovalStatus.EXPIRED.value,
    )
    active_1 = _make_approval(payment, gw_audit, ap_audit, status=ApprovalStatus.ACTIVE.value)
    sqlite_session.add_all([revoked_1, expired_1, active_1])
    sqlite_session.commit()

    # Second active approval for same payment fails partial unique index.
    active_2 = _make_approval(payment, gw_audit, ap_audit, status=ApprovalStatus.ACTIVE.value)
    sqlite_session.add(active_2)
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()

    # Invalid approver_type, explicit None canonical_payload_json, bad hash/window/revocation.
    bad_cases = [
        {"approver_type": PrincipalType.ADMIN.value},
        {"approver_type": PrincipalType.AGENT_SERVICE.value},
        {"canonical_payload_json": None},
        {"payload_hash": "short"},
        {"expires_at": _T0},
        {"status": "bogus"},
        {"status": ApprovalStatus.CONSUMED.value, "consumed_at": None},
        {"status": ApprovalStatus.ACTIVE.value, "consumed_at": _T0},
        {"status": ApprovalStatus.REVOKED.value, "revoked_at": _T0, "revocation_reason": "   "},
    ]
    for idx, overrides in enumerate(bad_cases, start=10):
        _, _, _, _, p, gw, ap = _seed_payment_context(sqlite_session, suffix=str(idx))
        sqlite_session.add(_make_approval(p, gw, ap, **overrides))
        with pytest.raises(IntegrityError):
            sqlite_session.flush()
        sqlite_session.rollback()


# ---------------------------------------------------------------------------
# ReviewClearance model (Gate A vs mandatory Gate B)
# ---------------------------------------------------------------------------


def test_review_clearance_phase_separation_and_constraints(
    sqlite_session: Session,
) -> None:
    """Gate A forbids approval_id/consumed; Gate B requires approval_id; reviewer_type='approver'."""
    _, _, _, _, payment, gw_audit, ap_audit = _seed_payment_context(sqlite_session)
    approval = _make_approval(payment, gw_audit, ap_audit)
    sqlite_session.add(approval)
    sqlite_session.flush()

    gate_a = ReviewClearance(
        payment_id=payment.id,
        review_phase=ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
        approval_id=None,
        gateway_decision_audit_id=gw_audit.id,
        bound_payload_hash=_HASH_A,
        reviewer_type=PrincipalType.APPROVER.value,
        reviewer_id="approver-ga",
        status=ReviewClearanceStatus.CLEARED.value,
        decision_reason="Verified exception evidence",
        reviewed_at=_T0,
        expires_at=_T1,
        audit_event_id=ap_audit.id,
    )
    gate_b = ReviewClearance(
        payment_id=payment.id,
        review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
        approval_id=approval.id,
        gateway_decision_audit_id=gw_audit.id,
        bound_payload_hash=_HASH_A,
        reviewer_type=PrincipalType.APPROVER.value,
        reviewer_id="approver-r",
        status=ReviewClearanceStatus.CLEARED.value,
        decision_reason="Independent pre-execution clearance",
        reviewed_at=_T0,
        expires_at=_T1,
        audit_event_id=ap_audit.id,
    )
    sqlite_session.add_all([gate_a, gate_b])
    sqlite_session.commit()

    # Duplicate active Gate B clearance for same payment violates uq_review_clearances_active_phase.
    dup_gate_b = ReviewClearance(
        payment_id=payment.id,
        review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
        approval_id=approval.id,
        gateway_decision_audit_id=gw_audit.id,
        bound_payload_hash=_HASH_A,
        reviewer_type=PrincipalType.APPROVER.value,
        reviewer_id="approver-r2",
        status=ReviewClearanceStatus.CLEARED.value,
        decision_reason="Duplicate clearance",
        reviewed_at=_T0,
        expires_at=_T1,
        audit_event_id=ap_audit.id,
    )
    sqlite_session.add(dup_gate_b)
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()

    # Reissuance after expired/rejected/invalidated is permitted in same phase.
    rejected_b = ReviewClearance(
        payment_id=payment.id,
        review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
        approval_id=approval.id,
        gateway_decision_audit_id=gw_audit.id,
        bound_payload_hash=_HASH_A,
        reviewer_type=PrincipalType.APPROVER.value,
        reviewer_id="approver-r3",
        status=ReviewClearanceStatus.REJECTED.value,
        decision_reason="Mismatch observed",
        reviewed_at=_T0,
        expires_at=_T1,
        audit_event_id=ap_audit.id,
    )
    sqlite_session.add(rejected_b)
    sqlite_session.commit()

    bad_reviews = [
        # Gate A with approval_id
        {"review_phase": ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value, "approval_id": approval.id},
        # Gate B without approval_id
        {"review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value, "approval_id": None},
        # Gate A marked consumed
        {
            "review_phase": ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
            "approval_id": None,
            "status": ReviewClearanceStatus.CONSUMED.value,
            "consumed_at": _T0,
        },
        # Non-approver reviewer types
        {"reviewer_type": PrincipalType.ADMIN.value},
        {"reviewer_type": PrincipalType.OPERATOR.value},
        {"reviewer_type": PrincipalType.AGENT_SERVICE.value},
        # Blank decision_reason
        {"decision_reason": "   "},
        # Bad expiry window
        {"expires_at": _T0},
        # Invalidated without reason
        {"status": ReviewClearanceStatus.INVALIDATED.value, "invalidated_at": _T0, "invalidation_reason": None},
    ]
    for idx, overrides in enumerate(bad_reviews, start=30):
        _, _, _, _, p, gw, ap = _seed_payment_context(sqlite_session, suffix=str(idx))
        a = _make_approval(p, gw, ap)
        sqlite_session.add(a)
        sqlite_session.flush()
        base: dict[str, object] = {
            "payment_id": p.id,
            "review_phase": ReviewPhase.PRE_EXECUTION_REVIEW.value,
            "approval_id": a.id,
            "gateway_decision_audit_id": gw.id,
            "bound_payload_hash": _HASH_A,
            "reviewer_type": PrincipalType.APPROVER.value,
            "reviewer_id": "approver-r",
            "status": ReviewClearanceStatus.CLEARED.value,
            "decision_reason": "Checked",
            "reviewed_at": _T0,
            "expires_at": _T1,
            "audit_event_id": ap.id,
        }
        base.update(overrides)
        sqlite_session.add(ReviewClearance(**base))
        with pytest.raises(IntegrityError):
            sqlite_session.flush()
        sqlite_session.rollback()


# ---------------------------------------------------------------------------
# PaymentExecution and Transaction.request_fingerprint constraints
# ---------------------------------------------------------------------------


def test_payment_execution_and_transaction_fingerprint_constraints(
    sqlite_session: Session,
) -> None:
    """Retryable attempts increment attempt_number; active rows remain unique; fingerprint checked."""
    operating, clearing, _, _, payment, gw_audit, ap_audit = _seed_payment_context(sqlite_session)
    approval = _make_approval(payment, gw_audit, ap_audit)
    sqlite_session.add(approval)
    sqlite_session.flush()
    gate_b = ReviewClearance(
        payment_id=payment.id,
        review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
        approval_id=approval.id,
        gateway_decision_audit_id=gw_audit.id,
        bound_payload_hash=_HASH_A,
        reviewer_type=PrincipalType.APPROVER.value,
        reviewer_id="approver-r",
        status=ReviewClearanceStatus.CLEARED.value,
        decision_reason="Checked",
        reviewed_at=_T0,
        expires_at=_T1,
        audit_event_id=ap_audit.id,
    )
    sqlite_session.add(gate_b)
    sqlite_session.flush()

    attempt_1 = PaymentExecution(
        payment_id=payment.id,
        approval_id=approval.id,
        review_clearance_id=gate_b.id,
        execution_idempotency_key="exec-idem-1",
        attempt_number=1,
        execution_fingerprint=_FP_A,
        executor_type=PrincipalType.OPERATOR.value,
        executor_id="operator-e",
        status=PaymentExecutionStatus.FAILED_RETRYABLE.value,
        started_at=_T0,
        completed_at=_T0 + timedelta(seconds=5),
    )
    attempt_2 = PaymentExecution(
        payment_id=payment.id,
        approval_id=approval.id,
        review_clearance_id=gate_b.id,
        execution_idempotency_key="exec-idem-1",
        attempt_number=2,
        execution_fingerprint=_FP_A,
        executor_type=PrincipalType.OPERATOR.value,
        executor_id="operator-e",
        started_at=_T0 + timedelta(seconds=10),
    )
    assert attempt_2.status == PaymentExecutionStatus.IN_PROGRESS.value
    sqlite_session.add_all([attempt_1, attempt_2])
    sqlite_session.commit()

    # Overlapping in_progress/uncertain attempt violates partial unique indexes.
    overlapping = PaymentExecution(
        payment_id=payment.id,
        approval_id=approval.id,
        review_clearance_id=gate_b.id,
        execution_idempotency_key="exec-idem-2",
        attempt_number=1,
        execution_fingerprint=_FP_B,
        executor_type=PrincipalType.OPERATOR.value,
        executor_id="operator-e",
        status=PaymentExecutionStatus.UNCERTAIN.value,
        started_at=_T0 + timedelta(seconds=15),
    )
    sqlite_session.add(overlapping)
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()

    # Unauthorized executor_type fails CHECK constraint.
    bad_exec = PaymentExecution(
        payment_id=payment.id,
        approval_id=approval.id,
        review_clearance_id=gate_b.id,
        execution_idempotency_key="exec-idem-bad",
        attempt_number=1,
        execution_fingerprint=_FP_B,
        executor_type=PrincipalType.AGENT_SERVICE.value,
        executor_id="agent-1",
        status=PaymentExecutionStatus.FAILED_RETRYABLE.value,
        started_at=_T0,
        completed_at=_T0 + timedelta(seconds=1),
    )
    sqlite_session.add(bad_exec)
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()

    # Transaction.request_fingerprint nullable for legacy rows and unique while active.
    tx1 = Transaction(
        reference_code="TX-FP-1",
        idempotency_key="tx-idem-fp-1",
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=100,
        currency="INR",
        initiated_by="operator-e",
        request_fingerprint=None,
    )
    tx2 = Transaction(
        reference_code="TX-FP-2",
        idempotency_key="tx-idem-fp-2",
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=100,
        currency="INR",
        initiated_by="operator-e",
        request_fingerprint=_FP_A,
    )
    sqlite_session.add_all([tx1, tx2])
    sqlite_session.commit()

    tx_dup = Transaction(
        reference_code="TX-FP-3",
        idempotency_key="tx-idem-fp-3",
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=100,
        currency="INR",
        initiated_by="operator-e",
        request_fingerprint=_FP_A,
    )
    sqlite_session.add(tx_dup)
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()

    tx_bad_len = Transaction(
        reference_code="TX-FP-4",
        idempotency_key="tx-idem-fp-4",
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=100,
        currency="INR",
        initiated_by="operator-e",
        request_fingerprint="short",
    )
    sqlite_session.add(tx_bad_len)
    with pytest.raises(IntegrityError):
        sqlite_session.flush()
    sqlite_session.rollback()


# ---------------------------------------------------------------------------
# Separation of Duties (strict Gate A distinctness + conditional Gate A)
# ---------------------------------------------------------------------------


def _p(pid: str, ptype: PrincipalType) -> Principal:
    return Principal(principal_id=pid, principal_type=ptype)


def test_sod_happy_paths_with_and_without_gate_a() -> None:
    """Two distinct approvers suffice when Gate A did not run; three required when it did."""
    # Without Gate A: A != R != P != E != Rev.
    validate_approval_sod(
        proposer_id="agent-p",
        approver_principal=_p("approver-a", PrincipalType.APPROVER),
    )
    validate_gate_b_review_sod(
        proposer_id="agent-p",
        approver_id="approver-a",
        reviewer_principal=_p("approver-r", PrincipalType.APPROVER),
    )
    validate_execution_sod(
        proposer_id="agent-p",
        approver_id="approver-a",
        gate_b_reviewer_id="approver-r",
        executor_principal=_p("operator-e", PrincipalType.OPERATOR),
    )
    validate_reversal_sod(
        proposer_id="agent-p",
        approver_id="approver-a",
        gate_b_reviewer_id="approver-r",
        executor_id="operator-e",
        reversal_principal=_p("admin-rev", PrincipalType.ADMIN),
    )

    # With Gate A: P, GA, A, R, E, Rev are all distinct.
    validate_gate_a_review_sod(
        proposer_id="agent-p",
        reviewer_principal=_p("approver-ga", PrincipalType.APPROVER),
    )
    validate_approval_sod(
        proposer_id="agent-p",
        approver_principal=_p("approver-a", PrincipalType.APPROVER),
        gate_a_reviewer_id="approver-ga",
    )
    validate_gate_b_review_sod(
        proposer_id="agent-p",
        approver_id="approver-a",
        reviewer_principal=_p("approver-r", PrincipalType.APPROVER),
        gate_a_reviewer_id="approver-ga",
    )
    validate_execution_sod(
        proposer_id="agent-p",
        approver_id="approver-a",
        gate_b_reviewer_id="approver-r",
        gate_a_reviewer_id="approver-ga",
        executor_principal=_p("admin-e", PrincipalType.ADMIN),
    )
    validate_reversal_sod(
        proposer_id="agent-p",
        approver_id="approver-a",
        gate_b_reviewer_id="approver-r",
        gate_a_reviewer_id="approver-ga",
        executor_id="admin-e",
        reversal_principal=_p("admin-rev", PrincipalType.ADMIN),
    )


@pytest.mark.parametrize(
    ("p_id", "ga_id", "a_id", "r_id", "expected_code"),
    [
        ("same", None, "same", "r", "SOD_PROPOSER_SELF_APPROVAL"),
        ("same", None, "a", "same", "SOD_PROPOSER_SELF_GATE_B_REVIEW"),
        ("p", None, "same", "same", "SOD_APPROVER_SELF_REVIEW"),
        ("same", "same", "a", "r", "SOD_PROPOSER_SELF_GATE_A_REVIEW"),
        ("p", "same", "same", "r", "SOD_GATE_A_CANNOT_APPROVE"),
        ("p", "same", "a", "same", "SOD_GATE_A_CANNOT_GATE_B_REVIEW"),
    ],
)
def test_sod_gate_a_and_gate_b_enforce_all_six_inequalities(
    p_id: str,
    ga_id: str | None,
    a_id: str,
    r_id: str,
    expected_code: str,
) -> None:
    """All six rules (P!=GA, P!=A, P!=R, GA!=A, GA!=R, A!=R) are independently enforced."""
    with pytest.raises(SeparationOfDutiesError) as exc_info:
        validate_gate_b_review_sod(
            proposer_id=p_id,
            approver_id=a_id,
            reviewer_principal=_p(r_id, PrincipalType.APPROVER),
            gate_a_reviewer_id=ga_id,
        )
    assert exc_info.value.rule_code == expected_code


@pytest.mark.parametrize(
    ("exec_id", "expected_code"),
    [
        ("p", "SOD_PROPOSER_CANNOT_EXECUTE"),
        ("a", "SOD_APPROVER_CANNOT_EXECUTE"),
        ("r", "SOD_REVIEWER_CANNOT_EXECUTE"),
        ("ga", "SOD_GATE_A_REVIEWER_CANNOT_EXECUTE"),
    ],
)
def test_sod_execution_rejects_conflicts_with_upstream_actors(
    exec_id: str,
    expected_code: str,
) -> None:
    """Execution actor E cannot equal P, A, R, or GA."""
    with pytest.raises(SeparationOfDutiesError) as exc_info:
        validate_execution_sod(
            proposer_id="p",
            approver_id="a",
            gate_b_reviewer_id="r",
            gate_a_reviewer_id="ga",
            executor_principal=_p(exec_id, PrincipalType.OPERATOR),
        )
    assert exc_info.value.rule_code == expected_code


@pytest.mark.parametrize(
    ("rev_id", "expected_code"),
    [
        ("e", "SOD_EXECUTOR_CANNOT_REVERSE"),
        ("p", "SOD_PROPOSER_CANNOT_REVERSE"),
        ("a", "SOD_APPROVER_CANNOT_REVERSE"),
        ("r", "SOD_REVIEWER_CANNOT_REVERSE"),
        ("ga", "SOD_GATE_A_REVIEWER_CANNOT_REVERSE"),
    ],
)
def test_sod_reversal_rejects_conflicts_with_upstream_actors(
    rev_id: str,
    expected_code: str,
) -> None:
    """Reversal actor Rev cannot equal E, P, A, R, or GA."""
    with pytest.raises(SeparationOfDutiesError) as exc_info:
        validate_reversal_sod(
            proposer_id="p",
            approver_id="a",
            gate_b_reviewer_id="r",
            gate_a_reviewer_id="ga",
            executor_id="e",
            reversal_principal=_p(rev_id, PrincipalType.ADMIN),
        )
    assert exc_info.value.rule_code == expected_code


def test_sod_blocks_agent_service_blank_ids_and_wrong_principal_types() -> None:
    """agent_service is always rejected with SOD_AGENT_FORBIDDEN; blank IDs fail closed."""
    agent = _p("agent-1", PrincipalType.AGENT_SERVICE)

    for fn_call in (
        lambda: validate_approval_sod(proposer_id="p", approver_principal=agent),
        lambda: validate_gate_a_review_sod(proposer_id="p", reviewer_principal=agent),
        lambda: validate_gate_b_review_sod(
            proposer_id="p", approver_id="a", reviewer_principal=agent
        ),
        lambda: validate_execution_sod(
            proposer_id="p",
            approver_id="a",
            gate_b_reviewer_id="r",
            executor_principal=agent,
        ),
        lambda: validate_reversal_sod(
            proposer_id="p",
            approver_id="a",
            gate_b_reviewer_id="r",
            executor_id="e",
            reversal_principal=agent,
        ),
    ):
        with pytest.raises(SeparationOfDutiesError) as exc_info:
            fn_call()
        assert exc_info.value.rule_code == "SOD_AGENT_FORBIDDEN"

    with pytest.raises(SeparationOfDutiesError) as missing_exc:
        validate_approval_sod(
            proposer_id="   ",
            approver_principal=_p("approver-a", PrincipalType.APPROVER),
        )
    assert missing_exc.value.rule_code == "SOD_MISSING_ACTOR_IDENTITY"

    with pytest.raises(AuthorizationRequiredError):
        validate_gate_b_review_sod(
            proposer_id="p",
            approver_id="a",
            reviewer_principal=_p("admin-1", PrincipalType.ADMIN),
        )


def test_payments_review_permission_is_distinct_and_approver_only() -> None:
    """payments:review is the distinct 17th permission granted strictly to approver."""
    assert len(Permission) == 17
    assert Permission.PAYMENTS_REVIEW != Permission.PAYMENTS_APPROVE

    for ptype, perms in PRINCIPAL_TYPE_PERMISSIONS.items():
        if ptype == PrincipalType.APPROVER:
            assert Permission.PAYMENTS_REVIEW in perms
            assert Permission.PAYMENTS_APPROVE in perms
            assert Permission.PAYMENTS_EXECUTE not in perms
            assert Permission.PAYMENTS_REVERSE not in perms
        else:
            assert Permission.PAYMENTS_REVIEW not in perms
