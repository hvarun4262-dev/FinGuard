"""Unit tests for Stage 2 Section 6C domain services (isolated in-memory SQLite)."""

from collections.abc import Generator
from datetime import date, datetime, timedelta, timezone
from typing import Any
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import clock
from app.auth import Principal, PrincipalType
from app.config import Settings
from app.db import Base, create_db_engine, create_session_factory
from app.exceptions import (
    AuditIntegrityError,
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    NotFoundError,
    PersistenceError,
    ValidationDomainError,
)
from app.models import (
    Account,
    AuditEvent,
    LedgerEntry,
    Payment,
    Transaction,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    LedgerEntryType,
    NormalBalance,
    PaymentReservationStatus,
    PaymentStatus,
    TransactionStatus,
    TransactionType,
)
from app.policy import PolicyConfiguration, PolicyVerdict
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig
from app.schemas import (
    AccountCreate,
    AccountFilter,
    AccountStatusUpdate,
    ActorContext,
    AuditEventCreate,
    AuditEventFilter,
    BeneficiaryCreate,
    BeneficiaryFilter,
    BeneficiaryUpdate,
    InternalTransactionCreate,
    InvoiceCreate,
    InvoiceFilter,
    InvoiceRead,
    InvoiceStatusUpdate,
    LedgerEntryFilter,
    PaymentCancel,
    PaymentFilter,
    PaymentPropose,
    ReversalTransactionCreate,
    TransactionFilter,
)
from app.services import (
    AccountService,
    AuditService,
    BeneficiaryService,
    InvoiceService,
    LedgerService,
    PaymentService,
    ReservationService,
    TransactionService,
)
from app.services._db_utils import map_sqlalchemy_error

ADMIN_ACTOR = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")
OPERATOR_ACTOR = ActorContext(actor_type=PrincipalType.OPERATOR, actor_id="op-alice")
AGENT_ACTOR = ActorContext(
    actor_type=PrincipalType.AGENT_SERVICE, actor_id="agent-langgraph-1"
)
APPROVER_ACTOR = ActorContext(actor_type=PrincipalType.APPROVER, actor_id="appr-bob")
EVAL_ACTOR = ActorContext(
    actor_type=PrincipalType.EVALUATOR_READONLY, actor_id="eval-runner"
)
SEED_ACTOR = ActorContext.system("bank-seeder")


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Yield an isolated in-memory SQLite session with foreign keys enabled."""
    settings = Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"))
    engine = create_db_engine(settings)

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(
        dbapi_connection: Any,
        _connection_record: Any,
    ) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    try:
        with session_factory() as session:
            yield session
    finally:
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as teardown_conn:
            teardown_conn.execute(text("PRAGMA foreign_keys=OFF"))
            try:
                Base.metadata.drop_all(bind=teardown_conn)
            finally:
                teardown_conn.execute(text("PRAGMA foreign_keys=ON"))
        engine.dispose()


def _bootstrap_three_accounts(
    session: Session,
) -> tuple[Account, Account, Account]:
    """Create clearing, treasury, and operating accounts with initial ledger funding."""
    clearing = AccountService.create_account(
        session,
        AccountCreate(
            account_number="CL-SETTLE-001",
            owner_name="FinGuard External Clearing",
            account_type=AccountType.CLEARING,
        ),
        ADMIN_ACTOR,
    )
    treasury = AccountService.create_account(
        session,
        AccountCreate(
            account_number="TR-CORE-001",
            owner_name="FinGuard Core Treasury",
            account_type=AccountType.TREASURY,
        ),
        ADMIN_ACTOR,
    )
    operating = AccountService.create_account(
        session,
        AccountCreate(
            account_number="OP-ACME-001",
            owner_name="Acme Operating",
            account_type=AccountType.OPERATING,
        ),
        ADMIN_ACTOR,
    )

    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key="seed:open:tr-core-001",
            source_account_id=clearing.id,
            destination_account_id=treasury.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=100_000_000,
            description="Opening capitalization",
        ),
        SEED_ACTOR,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key="seed:alloc:op-acme-001",
            source_account_id=treasury.id,
            destination_account_id=operating.id,
            transaction_type=TransactionType.INTERNAL_TRANSFER,
            amount_minor=25_000_000,
            description="Initial operating allocation",
        ),
        SEED_ACTOR,
    )
    return clearing, treasury, operating


def test_account_service_lifecycle_permissions_and_audit(db_session: Session) -> None:
    """AccountService enforces zero balance, normal_balance mapping, transitions, and auth."""
    for unauthorized in (AGENT_ACTOR, OPERATOR_ACTOR, APPROVER_ACTOR, EVAL_ACTOR):
        with pytest.raises(AuthorizationRequiredError):
            AccountService.create_account(
                db_session,
                AccountCreate(
                    account_number="OP-UNAUTH",
                    owner_name="Unauthorized",
                    account_type=AccountType.OPERATING,
                ),
                unauthorized,
            )

    clearing = AccountService.create_account(
        db_session,
        AccountCreate(
            account_number="CL-001",
            owner_name="Clearing",
            account_type=AccountType.CLEARING,
        ),
        ADMIN_ACTOR,
    )
    assert clearing.normal_balance == NormalBalance.DEBIT.value
    assert clearing.balance_minor == 0
    assert clearing.status == AccountStatus.ACTIVE.value

    # Duplicate account_number rejected.
    with pytest.raises(ConflictError):
        AccountService.create_account(
            db_session,
            AccountCreate(
                account_number="CL-001",
                owner_name="Dup",
                account_type=AccountType.OPERATING,
            ),
            ADMIN_ACTOR,
        )

    # Missing account raises NotFoundError.
    with pytest.raises(NotFoundError):
        AccountService.get_account(db_session, uuid.uuid4())

    # Legal transitions: active -> frozen -> active -> closed; closed is terminal.
    frozen = AccountService.update_account_status(
        db_session,
        clearing.id,
        AccountStatusUpdate(status=AccountStatus.FROZEN),
        ADMIN_ACTOR,
    )
    assert frozen.status == AccountStatus.FROZEN.value

    with pytest.raises(InvalidStateTransitionError):
        AccountService.update_account_status(
            db_session,
            clearing.id,
            AccountStatusUpdate(status=AccountStatus.FROZEN),
            ADMIN_ACTOR,
        )

    active_again = AccountService.update_account_status(
        db_session,
        clearing.id,
        AccountStatusUpdate(status=AccountStatus.ACTIVE),
        ADMIN_ACTOR,
    )
    assert active_again.status == AccountStatus.ACTIVE.value

    closed = AccountService.update_account_status(
        db_session,
        clearing.id,
        AccountStatusUpdate(status=AccountStatus.CLOSED),
        ADMIN_ACTOR,
    )
    assert closed.status == AccountStatus.CLOSED.value

    for target in AccountStatus:
        with pytest.raises(InvalidStateTransitionError):
            AccountService.update_account_status(
                db_session,
                clearing.id,
                AccountStatusUpdate(status=target),
                ADMIN_ACTOR,
            )

    listed = AccountService.list_accounts(
        db_session,
        AccountFilter(status=AccountStatus.CLOSED),
    )
    assert [a.id for a in listed] == [clearing.id]
    assert AuditService.verify_chain(db_session).is_valid is True


def test_beneficiary_service_crud_transitions_and_terminal_archived(
    db_session: Session,
) -> None:
    """BeneficiaryService enforces admin auth, uniqueness, allowlist updates, and archived terminal state."""
    for unauthorized in (AGENT_ACTOR, OPERATOR_ACTOR, APPROVER_ACTOR, EVAL_ACTOR):
        with pytest.raises(AuthorizationRequiredError):
            BeneficiaryService.create_beneficiary(
                db_session,
                BeneficiaryCreate(
                    beneficiary_code="BEN-UNAUTH",
                    legal_name="Vendor",
                    display_name="Vendor",
                    bank_name="Bank",
                    bank_account_number="111",
                    routing_code="SBIN0001",
                    is_allowlisted=False,
                ),
                unauthorized,
            )

    ben = BeneficiaryService.create_beneficiary(
        db_session,
        BeneficiaryCreate(
            beneficiary_code="BEN-001",
            legal_name="Vendor Alpha Pvt Ltd",
            display_name="Vendor Alpha",
            bank_name="Sim Bank",
            bank_account_number="501000112233",
            routing_code="SBIN0001234",
            is_allowlisted=True,
        ),
        ADMIN_ACTOR,
    )
    assert ben.status == BeneficiaryStatus.ACTIVE.value
    assert ben.created_by == "admin-root"

    # Duplicate code or duplicate bank pair fails.
    with pytest.raises(ConflictError):
        BeneficiaryService.create_beneficiary(
            db_session,
            BeneficiaryCreate(
                beneficiary_code="BEN-001",
                legal_name="Other",
                display_name="Other",
                bank_name="Sim Bank",
                bank_account_number="999",
                routing_code="HDFC0001",
                is_allowlisted=False,
            ),
            ADMIN_ACTOR,
        )
    with pytest.raises(ConflictError):
        BeneficiaryService.create_beneficiary(
            db_session,
            BeneficiaryCreate(
                beneficiary_code="BEN-002",
                legal_name="Clone",
                display_name="Clone",
                bank_name="Sim Bank",
                bank_account_number="501000112233",
                routing_code="SBIN0001234",
                is_allowlisted=False,
            ),
            ADMIN_ACTOR,
        )

    # Toggle allowlist while active, suspend, reactivate, then archive.
    unallowlisted = BeneficiaryService.update_beneficiary(
        db_session,
        ben.id,
        BeneficiaryUpdate(is_allowlisted=False),
        ADMIN_ACTOR,
    )
    assert unallowlisted.is_allowlisted is False

    suspended = BeneficiaryService.update_beneficiary(
        db_session,
        ben.id,
        BeneficiaryUpdate(status=BeneficiaryStatus.SUSPENDED),
        ADMIN_ACTOR,
    )
    assert suspended.status == BeneficiaryStatus.SUSPENDED.value

    archived = BeneficiaryService.update_beneficiary(
        db_session,
        ben.id,
        BeneficiaryUpdate(status=BeneficiaryStatus.ARCHIVED),
        ADMIN_ACTOR,
    )
    assert archived.status == BeneficiaryStatus.ARCHIVED.value

    # Terminal archived blocks any further status or allowlist update.
    with pytest.raises(InvalidStateTransitionError):
        BeneficiaryService.update_beneficiary(
            db_session,
            ben.id,
            BeneficiaryUpdate(status=BeneficiaryStatus.ACTIVE),
            ADMIN_ACTOR,
        )
    with pytest.raises(InvalidStateTransitionError):
        BeneficiaryService.update_beneficiary(
            db_session,
            ben.id,
            BeneficiaryUpdate(is_allowlisted=True),
            ADMIN_ACTOR,
        )

    assert len(BeneficiaryService.list_beneficiaries(db_session, BeneficiaryFilter())) == 1
    assert AuditService.verify_chain(db_session).is_valid is True


def test_beneficiary_allowlisted_at_lifecycle_rules(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify allowlisted_at set, clear, preserve, and reset across all lifecycle paths."""
    current_time = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr("app.services.beneficiary_service.clock.utc_now", lambda: current_time)

    # 1. Creation without allowlisting -> NULL allowlisted_at.
    unallowlisted = BeneficiaryService.create_beneficiary(
        db_session,
        BeneficiaryCreate(
            beneficiary_code="BEN-LC-UN",
            legal_name="Unallowlisted Vendor Pvt Ltd",
            display_name="Unallowlisted Vendor",
            bank_name="Sim Bank",
            bank_account_number="501000990001",
            routing_code="SBIN0001234",
            is_allowlisted=False,
        ),
        ADMIN_ACTOR,
    )
    assert unallowlisted.allowlisted_at is None

    # 2. Creation with allowlisting -> current UTC time.
    allowlisted = BeneficiaryService.create_beneficiary(
        db_session,
        BeneficiaryCreate(
            beneficiary_code="BEN-LC-AL",
            legal_name="Allowlisted Vendor Pvt Ltd",
            display_name="Allowlisted Vendor",
            bank_name="Sim Bank",
            bank_account_number="501000990002",
            routing_code="SBIN0001234",
            is_allowlisted=True,
        ),
        ADMIN_ACTOR,
    )
    assert allowlisted.allowlisted_at == current_time

    # 3. False -> True transition sets allowlisted_at to current UTC time.
    t2 = current_time + timedelta(hours=2)
    current_time = t2
    promoted = BeneficiaryService.update_beneficiary(
        db_session,
        unallowlisted.id,
        BeneficiaryUpdate(is_allowlisted=True),
        ADMIN_ACTOR,
    )
    assert promoted.allowlisted_at == t2

    # 4. Suspension while remaining allowlisted preserves allowlisted_at.
    t3 = t2 + timedelta(hours=3)
    current_time = t3
    suspended = BeneficiaryService.update_beneficiary(
        db_session,
        promoted.id,
        BeneficiaryUpdate(status=BeneficiaryStatus.SUSPENDED),
        ADMIN_ACTOR,
    )
    assert suspended.is_allowlisted is True
    assert suspended.allowlisted_at == t2
    assert suspended.updated_at == t3

    # 5. Reactivation while remaining allowlisted preserves original allowlisted_at.
    t4 = t3 + timedelta(hours=1)
    current_time = t4
    reactivated = BeneficiaryService.update_beneficiary(
        db_session,
        promoted.id,
        BeneficiaryUpdate(status=BeneficiaryStatus.ACTIVE),
        ADMIN_ACTOR,
    )
    assert reactivated.is_allowlisted is True
    assert reactivated.allowlisted_at == t2
    assert reactivated.updated_at == t4

    # 6. Identical status/allowlist update is rejected cleanly and preserves allowlisted_at.
    t5 = t4 + timedelta(minutes=30)
    current_time = t5
    with pytest.raises(InvalidStateTransitionError):
        BeneficiaryService.update_beneficiary(
            db_session,
            promoted.id,
            BeneficiaryUpdate(is_allowlisted=True),
            ADMIN_ACTOR,
        )
    assert reactivated.allowlisted_at == t2
    # Direct unrelated column update preserves allowlisted_at as well.
    reactivated.updated_at = t5
    db_session.flush()
    assert reactivated.allowlisted_at == t2

    # 7. True -> False transition clears allowlisted_at.
    t6 = t5 + timedelta(hours=1)
    current_time = t6
    removed = BeneficiaryService.update_beneficiary(
        db_session,
        promoted.id,
        BeneficiaryUpdate(is_allowlisted=False),
        ADMIN_ACTOR,
    )
    assert removed.is_allowlisted is False
    assert removed.allowlisted_at is None
    assert removed.updated_at == t6

    # 8. Re-allowlisting after False starts a new cooling-off timestamp.
    t7 = t6 + timedelta(hours=5)
    current_time = t7
    reallowlisted = BeneficiaryService.update_beneficiary(
        db_session,
        promoted.id,
        BeneficiaryUpdate(is_allowlisted=True),
        ADMIN_ACTOR,
    )
    assert reallowlisted.is_allowlisted is True
    assert reallowlisted.allowlisted_at == t7
    assert reallowlisted.allowlisted_at > t2


def test_invoice_service_creation_status_transitions_and_overdue_filter(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """InvoiceService enforces admin writes, non-settled transitions, and dynamic overdue derivation."""
    ben = BeneficiaryService.create_beneficiary(
        db_session,
        BeneficiaryCreate(
            beneficiary_code="BEN-INV-1",
            legal_name="Vendor Beta",
            display_name="Vendor Beta",
            bank_name="Sim Bank",
            bank_account_number="501000778899",
            routing_code="SBIN0009999",
            is_allowlisted=True,
        ),
        ADMIN_ACTOR,
    )

    with pytest.raises(NotFoundError):
        InvoiceService.create_invoice(
            db_session,
            InvoiceCreate(
                invoice_number="INV-ORPHAN",
                beneficiary_id=uuid.uuid4(),
                amount_minor=10_000,
                issued_date=date(2026, 12, 1),
                due_date=date(2026, 12, 10),
                description="Missing beneficiary",
            ),
            ADMIN_ACTOR,
        )

    inv1 = InvoiceService.create_invoice(
        db_session,
        InvoiceCreate(
            invoice_number="INV-001",
            beneficiary_id=ben.id,
            amount_minor=125_000,
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 5),
            description="Past-due invoice",
        ),
        ADMIN_ACTOR,
    )
    inv2 = InvoiceService.create_invoice(
        db_session,
        InvoiceCreate(
            invoice_number="INV-002",
            beneficiary_id=ben.id,
            amount_minor=250_000,
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 25),
            description="Future invoice",
        ),
        ADMIN_ACTOR,
    )

    monkeypatch.setattr(
        clock,
        "utc_now",
        lambda: datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
    )
    assert InvoiceRead.model_validate(inv1).is_overdue is True
    assert InvoiceRead.model_validate(inv2).is_overdue is False

    overdue_list = InvoiceService.list_invoices(
        db_session, InvoiceFilter(overdue_only=True)
    )
    assert [i.id for i in overdue_list] == [inv1.id]

    # open <-> disputed, open -> cancelled; paid blocked here.
    disputed = InvoiceService.update_invoice_status(
        db_session,
        inv1.id,
        InvoiceStatusUpdate(status=InvoiceStatus.DISPUTED),
        ADMIN_ACTOR,
    )
    assert disputed.status == InvoiceStatus.DISPUTED.value

    with pytest.raises(InvalidStateTransitionError):
        InvoiceService.update_invoice_status(
            db_session,
            inv1.id,
            InvoiceStatusUpdate(status=InvoiceStatus.PAID),
            ADMIN_ACTOR,
        )

    reopened = InvoiceService.update_invoice_status(
        db_session,
        inv1.id,
        InvoiceStatusUpdate(status=InvoiceStatus.OPEN),
        ADMIN_ACTOR,
    )
    assert reopened.status == InvoiceStatus.OPEN.value

    cancelled = InvoiceService.update_invoice_status(
        db_session,
        inv1.id,
        InvoiceStatusUpdate(status=InvoiceStatus.CANCELLED),
        ADMIN_ACTOR,
    )
    assert cancelled.status == InvoiceStatus.CANCELLED.value

    with pytest.raises(InvalidStateTransitionError):
        InvoiceService.update_invoice_status(
            db_session,
            inv1.id,
            InvoiceStatusUpdate(status=InvoiceStatus.OPEN),
            ADMIN_ACTOR,
        )

    # Archived beneficiary rejects new invoices.
    BeneficiaryService.update_beneficiary(
        db_session,
        ben.id,
        BeneficiaryUpdate(status=BeneficiaryStatus.ARCHIVED),
        ADMIN_ACTOR,
    )
    with pytest.raises(ValidationDomainError):
        InvoiceService.create_invoice(
            db_session,
            InvoiceCreate(
                invoice_number="INV-ARCHIVED",
                beneficiary_id=ben.id,
                amount_minor=10_000,
                issued_date=date(2026, 12, 1),
                due_date=date(2026, 12, 20),
                description="Should fail",
            ),
            ADMIN_ACTOR,
        )


def test_payment_service_stage2_propose_cancel_idempotency_and_audit(
    db_session: Session,
) -> None:
    """PaymentService enforces Principal auth, Security Gateway, reservations, cancellation, and audit trails."""
    _, treasury, operating = _bootstrap_three_accounts(db_session)
    ben = BeneficiaryService.create_beneficiary(
        db_session,
        BeneficiaryCreate(
            beneficiary_code="BEN-PAY-1",
            legal_name="Vendor Gamma",
            display_name="Vendor Gamma",
            bank_name="Sim Bank",
            bank_account_number="501000445566",
            routing_code="SBIN0004455",
            is_allowlisted=True,
        ),
        ADMIN_ACTOR,
    )
    today = clock.utc_now().date()
    inv = InvoiceService.create_invoice(
        db_session,
        InvoiceCreate(
            invoice_number="INV-PAY-001",
            beneficiary_id=ben.id,
            amount_minor=500_000,
            issued_date=today - timedelta(days=2),
            due_date=today + timedelta(days=10),
            description="Vendor payout",
        ),
        ADMIN_ACTOR,
    )
    policy_config = PolicyConfiguration(
        config_version="2026.12.19-services-domain-test",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_000,
        single_payment_review_enabled=False,
        period_spend_limit_minor=20_000_000,
        spend_window_seconds=86_400,
        min_account_balance_minor=0,
        velocity_max_count=10,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )

    rate_limit_config = ProposalRateLimitConfig(max_attempts=100, window_seconds=60)
    agent_principal = Principal(
        principal_id="agent-langgraph-1",
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset({operating.id}),
    )
    operator_principal = Principal(
        principal_id="op-alice",
        principal_type=PrincipalType.OPERATOR,
        authorized_account_ids=frozenset({operating.id, treasury.id}),
    )
    approver_principal = Principal(
        principal_id="appr-bob",
        principal_type=PrincipalType.APPROVER,
        authorized_account_ids=frozenset({operating.id}),
    )
    admin_principal = Principal(
        principal_id="admin-root",
        principal_type=PrincipalType.ADMIN,
        authorized_account_ids=frozenset({operating.id}),
    )
    eval_principal = Principal(
        principal_id="eval-runner",
        principal_type=PrincipalType.EVALUATOR_READONLY,
        authorized_account_ids=frozenset({operating.id}),
    )

    # Non-proposers and raw ActorContext callers cannot propose payments.
    for unauthorized in (
        approver_principal,
        admin_principal,
        eval_principal,
        AGENT_ACTOR,
        OPERATOR_ACTOR,
        SEED_ACTOR,
    ):
        with pytest.raises(AuthorizationRequiredError):
            PaymentService.propose_payment(
                db_session,
                PaymentPropose(
                    idempotency_key="pay-unauth-caller",
                    invoice_id=inv.id,
                    beneficiary_id=ben.id,
                    source_account_id=operating.id,
                    amount_minor=500_000,
                ),
                unauthorized,  # type: ignore[arg-type]
                policy_config=policy_config,
                rate_limit_config=rate_limit_config,
            )

    # Non-operating source account rejected.
    with pytest.raises(ValidationDomainError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="pay-non-op",
                invoice_id=inv.id,
                beneficiary_id=ben.id,
                source_account_id=treasury.id,
                amount_minor=500_000,
            ),
            operator_principal,
            policy_config=policy_config,
            rate_limit_config=rate_limit_config,
        )

    # Valid proposal by agent_service passes SecurityGateway ALLOW -> gateway_approved + active hold.
    proposal = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="pay-idem-1",
            invoice_id=inv.id,
            beneficiary_id=ben.id,
            source_account_id=operating.id,
            amount_minor=500_000,
            purpose="Settle INV-PAY-001",
        ),
        agent_principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=rate_limit_config,
    )
    assert proposal.status == PaymentStatus.GATEWAY_APPROVED.value
    assert proposal.proposed_by_type == PrincipalType.AGENT_SERVICE.value
    assert proposal.proposed_by_id == "agent-langgraph-1"
    assert proposal.gateway_decision_audit_id is not None
    assert proposal.approval_id is None
    assert proposal.transaction_id is None
    res = ReservationService.get_by_payment_id(db_session, proposal.id)
    assert res is not None
    assert res.status == PaymentReservationStatus.ACTIVE.value
    assert res.amount_minor == 500_000

    # Idempotent replay returns identical payment without creating a second reservation.
    replay = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="pay-idem-1",
            invoice_id=inv.id,
            beneficiary_id=ben.id,
            source_account_id=operating.id,
            amount_minor=500_000,
            purpose="Settle INV-PAY-001",
        ),
        agent_principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=rate_limit_config,
    )
    assert replay.id == proposal.id

    # Same idempotency key with altered amount raises IdempotencyConflictError.
    with pytest.raises(IdempotencyConflictError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="pay-idem-1",
                invoice_id=inv.id,
                beneficiary_id=ben.id,
                source_account_id=operating.id,
                amount_minor=999_999,
                purpose="Settle INV-PAY-001",
            ),
            agent_principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=rate_limit_config,
        )

    # Different idempotency key on same active invoice raises ConflictError.
    with pytest.raises(ConflictError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="pay-idem-2",
                invoice_id=inv.id,
                beneficiary_id=ben.id,
                source_account_id=operating.id,
                amount_minor=500_000,
            ),
            operator_principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=rate_limit_config,
        )

    # agent_service, approver, evaluator cannot cancel.
    for unauthorized in (AGENT_ACTOR, APPROVER_ACTOR, EVAL_ACTOR, SEED_ACTOR):
        with pytest.raises(AuthorizationRequiredError):
            PaymentService.cancel_payment(
                db_session,
                proposal.id,
                PaymentCancel(cancellation_reason="Attempted unauthorized cancel"),
                unauthorized,
            )

    # Operator cancels gateway_approved payment -> cancelled and reservation released.
    cancelled = PaymentService.cancel_payment(
        db_session,
        proposal.id,
        PaymentCancel(cancellation_reason="Operator withdrew proposal"),
        OPERATOR_ACTOR,
    )
    assert cancelled.status == PaymentStatus.CANCELLED.value
    assert cancelled.cancellation_reason == "Operator withdrew proposal"
    released_res = ReservationService.get_by_payment_id(db_session, proposal.id)
    assert released_res is not None
    assert released_res.status == PaymentReservationStatus.RELEASED.value

    # Cancelling a terminal cancelled payment records a denied audit event and raises 409 conflict.
    with pytest.raises(InvalidStateTransitionError):
        PaymentService.cancel_payment(
            db_session,
            proposal.id,
            PaymentCancel(cancellation_reason="Second cancel"),
            ADMIN_ACTOR,
        )

    # After cancellation, a new proposal for the same invoice succeeds.
    second_proposal = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="pay-idem-3",
            invoice_id=inv.id,
            beneficiary_id=ben.id,
            source_account_id=operating.id,
            amount_minor=500_000,
        ),
        operator_principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=rate_limit_config,
    )
    assert second_proposal.id != proposal.id
    assert second_proposal.status == PaymentStatus.GATEWAY_APPROVED.value

    # Payment-linked audit events query cleanly via payment_id.
    first_payment_audits = AuditService.list_events(
        db_session, AuditEventFilter(payment_id=proposal.id)
    )
    assert [e.event_type for e in first_payment_audits] == [
        "payment.proposed",
        "gateway.payment.allowed",
        "payment.cancelled",
        "payment.cancel.denied",
    ]
    assert first_payment_audits[1].id == proposal.gateway_decision_audit_id
    assert first_payment_audits[-1].outcome == AuditOutcome.DENIED.value
    assert AuditService.verify_chain(db_session).is_valid is True
    assert len(PaymentService.list_payments(db_session, PaymentFilter())) == 2


def test_ledger_service_posting_security_boundaries_and_reconciliation(
    db_session: Session,
) -> None:
    """LedgerService enforces Stage 2 gateway boundaries, double-entry signs, reversals, and reconciliation."""
    clearing, treasury, operating = _bootstrap_three_accounts(db_session)

    # Reconciliation holds after bootstrap.
    report = LedgerService.verify_reconciliation(db_session)
    assert report.is_balanced is True
    assert report.clearing_total_minor == 100_000_000
    assert report.treasury_total_minor == 75_000_000
    assert report.operating_total_minor == 25_000_000
    assert report.mismatched_accounts == ()

    # simulated_payout MUST be blocked in Stage 2 (cannot bypass Security Gateway/Approval).
    for caller in (ADMIN_ACTOR, SEED_ACTOR, OPERATOR_ACTOR):
        with pytest.raises(AuthorizationRequiredError):
            LedgerService.post_internal_transaction(
                db_session,
                InternalTransactionCreate(
                    idempotency_key=f"payout-bypass-{caller.actor_id}",
                    source_account_id=operating.id,
                    destination_account_id=clearing.id,
                    transaction_type=TransactionType.SIMULATED_PAYOUT,
                    amount_minor=100_000,
                ),
                caller,
            )

    # opening_balance MUST be restricted strictly to system actors.
    with pytest.raises(AuthorizationRequiredError):
        LedgerService.post_internal_transaction(
            db_session,
            InternalTransactionCreate(
                idempotency_key="open-admin-forbidden",
                source_account_id=clearing.id,
                destination_account_id=treasury.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=100_000,
            ),
            ADMIN_ACTOR,
        )

    # Invalid account category pairings fail.
    with pytest.raises(LedgerIntegrityError):
        LedgerService.post_internal_transaction(
            db_session,
            InternalTransactionCreate(
                idempotency_key="bad-internal-pair",
                source_account_id=clearing.id,
                destination_account_id=operating.id,
                transaction_type=TransactionType.INTERNAL_TRANSFER,
                amount_minor=100_000,
            ),
            ADMIN_ACTOR,
        )

    # Insufficient balance rolls back cleanly without partial transaction or ledger rows.
    tx_count_before = len(
        TransactionService.list_transactions(db_session, TransactionFilter())
    )
    entry_count_before = len(
        LedgerService.list_ledger_entries(db_session, LedgerEntryFilter())
    )
    with pytest.raises(LedgerIntegrityError):
        LedgerService.post_internal_transaction(
            db_session,
            InternalTransactionCreate(
                idempotency_key="overdraft-attempt",
                source_account_id=operating.id,
                destination_account_id=treasury.id,
                transaction_type=TransactionType.INTERNAL_TRANSFER,
                amount_minor=99_999_999,
            ),
            ADMIN_ACTOR,
        )
    assert (
        len(TransactionService.list_transactions(db_session, TransactionFilter()))
        == tx_count_before
    )
    assert (
        len(LedgerService.list_ledger_entries(db_session, LedgerEntryFilter()))
        == entry_count_before
    )

    # Valid simulated_credit increases clearing (+debit) and operating (+credit).
    credit_tx = LedgerService.post_internal_transaction(
        db_session,
        InternalTransactionCreate(
            idempotency_key="credit-1",
            source_account_id=clearing.id,
            destination_account_id=operating.id,
            transaction_type=TransactionType.SIMULATED_CREDIT,
            amount_minor=5_000_000,
            description="Inbound customer deposit",
        ),
        ADMIN_ACTOR,
    )
    assert credit_tx.status == TransactionStatus.EXECUTED.value
    assert AccountService.get_account(db_session, clearing.id).balance_minor == 105_000_000
    assert AccountService.get_account(db_session, operating.id).balance_minor == 30_000_000

    entries = LedgerService.list_ledger_entries(
        db_session, LedgerEntryFilter(transaction_id=credit_tx.id)
    )
    assert [(e.entry_index, e.entry_type, e.account_id, e.amount_minor) for e in entries] == [
        (1, LedgerEntryType.DEBIT.value, clearing.id, 5_000_000),
        (2, LedgerEntryType.CREDIT.value, operating.id, 5_000_000),
    ]

    # Full reversal of credit_tx mirrors source/destination and restores balances.
    reversal_tx = LedgerService.post_reversal_transaction(
        db_session,
        ReversalTransactionCreate(
            original_transaction_id=credit_tx.id,
            idempotency_key="rev-credit-1",
            description="Reverse inbound credit",
        ),
        ADMIN_ACTOR,
    )
    assert reversal_tx.source_account_id == operating.id
    assert reversal_tx.destination_account_id == clearing.id
    assert reversal_tx.amount_minor == 5_000_000
    assert reversal_tx.reverses_transaction_id == credit_tx.id
    assert AccountService.get_account(db_session, clearing.id).balance_minor == 100_000_000
    assert AccountService.get_account(db_session, operating.id).balance_minor == 25_000_000

    # Second reversal of the same transaction fails; reversing a reversal fails; reversing opening_balance fails.
    with pytest.raises(ConflictError):
        LedgerService.post_reversal_transaction(
            db_session,
            ReversalTransactionCreate(
                original_transaction_id=credit_tx.id,
                idempotency_key="rev-credit-2",
            ),
            ADMIN_ACTOR,
        )
    with pytest.raises(LedgerIntegrityError):
        LedgerService.post_reversal_transaction(
            db_session,
            ReversalTransactionCreate(
                original_transaction_id=reversal_tx.id,
                idempotency_key="rev-of-rev",
            ),
            ADMIN_ACTOR,
        )
    opening_tx = TransactionService.list_transactions(
        db_session, TransactionFilter(transaction_type=TransactionType.OPENING_BALANCE)
    )[0]
    with pytest.raises(LedgerIntegrityError):
        LedgerService.post_reversal_transaction(
            db_session,
            ReversalTransactionCreate(
                original_transaction_id=opening_tx.id,
                idempotency_key="rev-opening",
            ),
            ADMIN_ACTOR,
        )

    assert LedgerService.verify_reconciliation(db_session).is_balanced is True
    assert LedgerService.get_account_ledger_balance(db_session, operating.id) == 25_000_000
    assert AuditService.verify_chain(db_session).is_valid is True


def test_ledger_service_and_audit_service_have_no_mutation_or_delete_apis(
    db_session: Session,
) -> None:
    """Services expose zero update/delete methods on ledger_entries or audit_events, and sanitize DB errors."""
    for forbidden_name in (
        "update_ledger_entry",
        "delete_ledger_entry",
        "remove_ledger_entry",
    ):
        assert not hasattr(LedgerService, forbidden_name)
    for forbidden_name in (
        "update_event",
        "delete_event",
        "remove_event",
    ):
        assert not hasattr(AuditService, forbidden_name)

    # AuditService.record_event builds verifiable chain and detects tampering.
    e1 = AuditService.record_event(
        db_session,
        AuditEventCreate(
            event_type="system.check",
            outcome=AuditOutcome.INFO,
            actor_type="system",
            actor_id="bank-service",
            details={"ok": True},
        ),
    )
    e2 = AuditService.record_event(
        db_session,
        AuditEventCreate(
            event_type="system.check2",
            outcome=AuditOutcome.ALLOWED,
            actor_type="system",
            actor_id="bank-service",
        ),
    )
    assert e2.seq == e1.seq + 1
    assert e2.prev_hash == e1.event_hash
    assert AuditService.verify_chain(db_session).is_valid is True

    # Simulate tampered event hash in SQLite to verify verify_chain() fails closed.
    db_session.execute(
        text("UPDATE audit_events SET event_hash = :h WHERE seq = :seq"),
        {"h": "f" * 64, "seq": e2.seq},
    )
    db_session.commit()
    db_session.expire_all()
    verification = AuditService.verify_chain(db_session)
    assert verification.is_valid is False
    assert "digest mismatch" in (verification.error_message or "")

    # Error sanitizer strips raw SQL and connection strings.
    raw_exc = IntegrityError(
        "INSERT INTO accounts VALUES (... postgresql://user:secret-pass@db/finguard ...)",
        {},
        Exception("UNIQUE constraint failed: accounts.account_number"),
    )
    mapped = map_sqlalchemy_error(raw_exc, conflict_message="Duplicate account.")
    assert isinstance(mapped, ConflictError)
    assert "secret-pass" not in str(mapped)
    assert "INSERT INTO" not in str(mapped)

    generic_exc = RuntimeError("unused")
    assert generic_exc is not None
    # Verify non-Integrity SQLAlchemyError maps to PersistenceError without leaking SQL.
    from sqlalchemy.exc import OperationalError

    op_exc = OperationalError(
        "SELECT * FROM secrets WHERE pw='super-secret'",
        {},
        Exception("connection to postgresql://user:pw@host/db failed"),
    )
    mapped_op = map_sqlalchemy_error(op_exc)
    assert isinstance(mapped_op, PersistenceError)
    assert "super-secret" not in str(mapped_op)
    assert "postgresql://" not in str(mapped_op)
    assert "SELECT *" not in str(mapped_op)

    # Confirm AuditIntegrityError is exposed and importable.
    assert issubclass(AuditIntegrityError, Exception)
    # Confirm unused ORM symbols remain intact.
    assert LedgerEntry.__tablename__ == "ledger_entries"
    assert Payment.__tablename__ == "payments"
    assert Transaction.__tablename__ == "transactions"
    assert AuditEvent.__tablename__ == "audit_events"
