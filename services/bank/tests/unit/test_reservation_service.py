"""Unit tests for internal ReservationService lifecycle and POL-004 accounting."""

from collections.abc import Generator
from datetime import date, datetime, timedelta, timezone
from typing import Any
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import event, text
from sqlalchemy.orm import Session

from app import clock
from app.auth import PrincipalType
from app.config import Settings
from app.db import Base, create_db_engine, create_session_factory
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    ValidationDomainError,
)
from app.models import Account, Beneficiary, Invoice, Payment, PaymentReservation
from app.models.enums import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    InvoiceStatus,
    NormalBalance,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.schemas.common import ActorContext
from app.services.reservation_service import ReservationService

SYSTEM_ACTOR = ActorContext.system(actor_id="bank-gateway")


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Yield an isolated SQLite session with foreign keys enabled."""
    settings = Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"))
    engine = create_db_engine(settings)

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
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


def _seed_entities(
    session: Session,
    *,
    balance_minor: int = 500_000,
    account_status: str = AccountStatus.ACTIVE.value,
    account_type: str = AccountType.OPERATING.value,
) -> tuple[Account, Beneficiary, Invoice]:
    """Create a synthetic Account, Beneficiary, and Invoice for reservation tests."""
    suffix = uuid.uuid4().hex[:8]
    normal_balance = (
        NormalBalance.DEBIT.value
        if account_type == AccountType.CLEARING.value
        else NormalBalance.CREDIT.value
    )
    account = Account(
        account_number=f"OP-{suffix}",
        owner_name=f"Owner {suffix}",
        account_type=account_type,
        normal_balance=normal_balance,
        currency="INR",
        balance_minor=balance_minor,
        status=account_status,
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-{suffix}",
        legal_name=f"Vendor {suffix} Pvt Ltd",
        display_name=f"Vendor {suffix}",
        bank_name="Simulated Bank",
        bank_account_number=f"5010{suffix.upper()}",
        routing_code=f"SBIN0{suffix[:6].upper()}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        created_by="admin-root",
    )
    session.add_all([account, beneficiary])
    session.flush()

    invoice = Invoice(
        invoice_number=f"INV-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=100_000,
        currency="INR",
        issued_date=date(2026, 12, 1),
        due_date=date(2026, 12, 31),
        status=InvoiceStatus.OPEN.value,
        description=f"Invoice {suffix}",
        created_by="admin-root",
    )
    session.add(invoice)
    session.commit()
    return account, beneficiary, invoice


def _create_payment(
    session: Session,
    *,
    account: Account,
    beneficiary: Beneficiary,
    invoice: Invoice | None = None,
    amount_minor: int = 100_000,
    status: str = PaymentStatus.PENDING_REVIEW.value,
    executed_at: datetime | None = None,
    reversed_at: datetime | None = None,
) -> Payment:
    """Create a Payment row directly in SQLite for service unit tests."""
    if invoice is None:
        suffix = uuid.uuid4().hex[:8]
        invoice = Invoice(
            invoice_number=f"INV-{suffix}",
            beneficiary_id=beneficiary.id,
            amount_minor=amount_minor,
            currency="INR",
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 31),
            status=InvoiceStatus.OPEN.value,
            description=f"Invoice {suffix}",
            created_by="admin-root",
        )
        session.add(invoice)
        session.flush()

    suffix = uuid.uuid4().hex[:8]
    payment = Payment(
        payment_reference=f"PAY-{suffix}",
        idempotency_key=f"IDEM-{suffix}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=amount_minor,
        currency="INR",
        status=status,
        proposed_by_type="operator",
        proposed_by_id="op-alice",
        executed_at=executed_at,
        reversed_at=reversed_at,
    )
    session.add(payment)
    session.commit()
    return payment


def test_create_release_and_consume_reservation_lifecycle(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ReservationService creates active holds and enforces release/consume transitions."""
    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 18, 11, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(clock, "utc_now", lambda: t0)

    account, beneficiary, invoice = _seed_entities(db_session, balance_minor=300_000)
    pay_1 = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        invoice=invoice,
        amount_minor=120_000,
        status=PaymentStatus.PENDING_REVIEW.value,
    )

    res_1 = ReservationService.create_reservation(
        db_session,
        payment_id=pay_1.id,
        actor=SYSTEM_ACTOR,
    )
    db_session.commit()

    assert res_1.payment_id == pay_1.id
    assert res_1.source_account_id == account.id
    assert res_1.amount_minor == 120_000
    assert res_1.currency == "INR"
    assert res_1.status == PaymentReservationStatus.ACTIVE.value
    assert res_1.released_at is None
    assert ReservationService.get_active_reserved_minor(db_session, account.id) == 120_000
    assert ReservationService.get_reservation(db_session, res_1.id).id == res_1.id
    assert ReservationService.get_by_payment_id(db_session, pay_1.id) is not None

    # Duplicate reservation for same payment is rejected.
    with pytest.raises(ConflictError, match="already has an existing reservation"):
        ReservationService.create_reservation(
            db_session,
            payment_id=pay_1.id,
            actor=SYSTEM_ACTOR,
        )

    # Release transitions active -> released with released_at set; cannot repeat or consume.
    monkeypatch.setattr(clock, "utc_now", lambda: t1)
    released = ReservationService.release_reservation(
        db_session,
        payment_id=pay_1.id,
        actor=SYSTEM_ACTOR,
    )
    db_session.commit()
    assert released.status == PaymentReservationStatus.RELEASED.value
    assert released.released_at is not None
    assert ReservationService.get_active_reserved_minor(db_session, account.id) == 0

    with pytest.raises(InvalidStateTransitionError, match="terminal status"):
        ReservationService.release_reservation(
            db_session,
            payment_id=pay_1.id,
            actor=SYSTEM_ACTOR,
        )
    with pytest.raises(InvalidStateTransitionError, match="terminal status"):
        ReservationService.consume_reservation(
            db_session,
            payment_id=pay_1.id,
            actor=SYSTEM_ACTOR,
        )

    # Consume transitions active -> consumed; cannot repeat or release afterward.
    pay_2 = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=150_000,
        status=PaymentStatus.APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=pay_2.id,
        actor=SYSTEM_ACTOR,
    )
    consumed = ReservationService.consume_reservation(
        db_session,
        payment_id=pay_2.id,
        actor=SYSTEM_ACTOR,
    )
    db_session.commit()
    assert consumed.status == PaymentReservationStatus.CONSUMED.value
    assert consumed.released_at is None
    assert ReservationService.get_active_reserved_minor(db_session, account.id) == 0

    with pytest.raises(InvalidStateTransitionError, match="terminal status"):
        ReservationService.consume_reservation(
            db_session,
            payment_id=pay_2.id,
            actor=SYSTEM_ACTOR,
        )
    with pytest.raises(InvalidStateTransitionError, match="terminal status"):
        ReservationService.release_reservation(
            db_session,
            payment_id=pay_2.id,
            actor=SYSTEM_ACTOR,
        )


def test_reservation_service_authorization_and_preconditions(
    db_session: Session,
) -> None:
    """Non-system actors, invalid statuses, and invalid accounts are rejected."""
    account, beneficiary, invoice = _seed_entities(db_session, balance_minor=200_000)
    pay = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        invoice=invoice,
        amount_minor=50_000,
        status=PaymentStatus.GATEWAY_APPROVED.value,
    )

    for principal_type in (
        PrincipalType.AGENT_SERVICE,
        PrincipalType.OPERATOR,
        PrincipalType.APPROVER,
        PrincipalType.ADMIN,
        PrincipalType.EVALUATOR_READONLY,
    ):
        actor = ActorContext(actor_type=principal_type, actor_id="caller-1")
        with pytest.raises(AuthorizationRequiredError):
            ReservationService.create_reservation(
                db_session,
                payment_id=pay.id,
                actor=actor,
            )
        with pytest.raises(AuthorizationRequiredError):
            ReservationService.release_reservation(
                db_session,
                payment_id=pay.id,
                actor=actor,
            )
        with pytest.raises(AuthorizationRequiredError):
            ReservationService.consume_reservation(
                db_session,
                payment_id=pay.id,
                actor=actor,
            )

    for non_reservable in (
        PaymentStatus.PROPOSED.value,
        PaymentStatus.REJECTED.value,
        PaymentStatus.CANCELLED.value,
        PaymentStatus.FAILED.value,
    ):
        bad_pay = _create_payment(
            db_session,
            account=account,
            beneficiary=beneficiary,
            amount_minor=25_000,
            status=non_reservable,
        )
        with pytest.raises(InvalidStateTransitionError):
            ReservationService.create_reservation(
                db_session,
                payment_id=bad_pay.id,
                actor=SYSTEM_ACTOR,
            )

    frozen_acct, ben2, inv2 = _seed_entities(
        db_session,
        balance_minor=200_000,
        account_status=AccountStatus.FROZEN.value,
    )
    frozen_pay = _create_payment(
        db_session,
        account=frozen_acct,
        beneficiary=ben2,
        invoice=inv2,
        amount_minor=25_000,
        status=PaymentStatus.GATEWAY_APPROVED.value,
    )
    with pytest.raises(ValidationDomainError, match="active"):
        ReservationService.create_reservation(
            db_session,
            payment_id=frozen_pay.id,
            actor=SYSTEM_ACTOR,
        )

    clearing_acct, ben3, inv3 = _seed_entities(
        db_session,
        balance_minor=200_000,
        account_type=AccountType.CLEARING.value,
    )
    clearing_pay = _create_payment(
        db_session,
        account=clearing_acct,
        beneficiary=ben3,
        invoice=inv3,
        amount_minor=25_000,
        status=PaymentStatus.GATEWAY_APPROVED.value,
    )
    with pytest.raises(ValidationDomainError, match="operating"):
        ReservationService.create_reservation(
            db_session,
            payment_id=clearing_pay.id,
            actor=SYSTEM_ACTOR,
        )

    with pytest.raises(NotFoundError):
        ReservationService.get_reservation(db_session, uuid.uuid4())
    with pytest.raises(NotFoundError):
        ReservationService.get_active_reserved_minor(db_session, uuid.uuid4())


def test_pol004_cumulative_usage_accounting_without_double_counting(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Executed + reversed + active reservations count once; released excluded."""
    base_time = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(clock, "utc_now", lambda: base_time)

    account, beneficiary, _ = _seed_entities(db_session, balance_minor=1_000_000)
    window_start = base_time - timedelta(hours=24)
    window_end = base_time + timedelta(minutes=5)

    # 1. Active reservation (pending_review): 100,000
    p_pending = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=100_000,
        status=PaymentStatus.PENDING_REVIEW.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_pending.id,
        actor=SYSTEM_ACTOR,
    )

    # 2. Executed payment (reservation consumed): 200,000
    p_exec = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=200_000,
        status=PaymentStatus.APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_exec.id,
        actor=SYSTEM_ACTOR,
    )
    p_exec.status = PaymentStatus.EXECUTED.value
    p_exec.executed_at = base_time
    ReservationService.consume_reservation(
        db_session,
        payment_id=p_exec.id,
        actor=SYSTEM_ACTOR,
    )

    # 3. Reversed payment (reservation remains consumed): 150,000
    p_rev = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=150_000,
        status=PaymentStatus.APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_rev.id,
        actor=SYSTEM_ACTOR,
    )
    p_rev.status = PaymentStatus.EXECUTED.value
    p_rev.executed_at = base_time
    ReservationService.consume_reservation(
        db_session,
        payment_id=p_rev.id,
        actor=SYSTEM_ACTOR,
    )
    p_rev.status = PaymentStatus.REVERSED.value
    p_rev.reversed_at = base_time + timedelta(minutes=1)

    # 4. Released reservation (cancelled): 90,000 -> excluded
    p_rel = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=90_000,
        status=PaymentStatus.GATEWAY_APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_rel.id,
        actor=SYSTEM_ACTOR,
    )
    p_rel.status = PaymentStatus.CANCELLED.value
    p_rel.cancellation_reason = "Operator cancelled"
    ReservationService.release_reservation(
        db_session,
        payment_id=p_rel.id,
        actor=SYSTEM_ACTOR,
    )

    # 5. Outside-window executed payment: 500,000 -> excluded from window
    _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=500_000,
        status=PaymentStatus.EXECUTED.value,
        executed_at=window_start - timedelta(seconds=1),
    )

    db_session.commit()

    summary = ReservationService.get_account_usage_summary(
        db_session,
        account.id,
        window_start=window_start,
        window_end=window_end,
    )
    assert summary.executed_minor == 200_000
    assert summary.reversed_minor == 150_000
    assert summary.active_reserved_minor == 100_000
    assert summary.total_usage_minor == 450_000
    assert (
        ReservationService.get_cumulative_usage_minor(
            db_session,
            account.id,
            window_start=window_start,
            window_end=window_end,
        )
        == 450_000
    )

    # Caller-supplied spend-limit boundary check blocks over-limit reservation.
    p_over = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=50_001,
        status=PaymentStatus.GATEWAY_APPROVED.value,
    )
    with pytest.raises(ConflictError, match="accounting boundary"):
        ReservationService.create_reservation(
            db_session,
            payment_id=p_over.id,
            actor=SYSTEM_ACTOR,
            period_spend_limit_minor=500_000,
            window_start=window_start,
            window_end=window_end,
        )

    # Naive or inverted window bounds fail closed.
    with pytest.raises(ValidationDomainError):
        ReservationService.get_cumulative_usage_minor(
            db_session,
            account.id,
            window_start=base_time.replace(tzinfo=None),
            window_end=window_end,
        )
    with pytest.raises(ValidationDomainError):
        ReservationService.get_cumulative_usage_minor(
            db_session,
            account.id,
            window_start=window_end,
            window_end=window_start,
        )


def test_pol004_counts_pre_window_active_reservation_and_excludes_released_consumed(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Active reservations created before window_start still count; released/consumed do not."""
    base_time = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    window_start = base_time - timedelta(hours=24)
    window_end = base_time + timedelta(minutes=5)
    pre_window_time = window_start - timedelta(hours=12)

    account, beneficiary, _ = _seed_entities(db_session, balance_minor=1_000_000)

    # 1. Pre-window active reservation (created before window_start): 75,000 -> MUST count.
    monkeypatch.setattr(clock, "utc_now", lambda: pre_window_time)
    p_pre_active = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=75_000,
        status=PaymentStatus.PENDING_REVIEW.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_pre_active.id,
        actor=SYSTEM_ACTOR,
    )

    # 2. Pre-window released reservation: 90,000 -> MUST remain excluded.
    p_pre_rel = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=90_000,
        status=PaymentStatus.GATEWAY_APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_pre_rel.id,
        actor=SYSTEM_ACTOR,
    )
    p_pre_rel.status = PaymentStatus.CANCELLED.value
    p_pre_rel.cancellation_reason = "Cancelled pre-window"
    ReservationService.release_reservation(
        db_session,
        payment_id=p_pre_rel.id,
        actor=SYSTEM_ACTOR,
    )

    # 3. In-window executed payment (consumed reservation): 200,000 -> counts once.
    monkeypatch.setattr(clock, "utc_now", lambda: base_time)
    p_exec = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=200_000,
        status=PaymentStatus.APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_exec.id,
        actor=SYSTEM_ACTOR,
    )
    p_exec.status = PaymentStatus.EXECUTED.value
    p_exec.executed_at = base_time
    ReservationService.consume_reservation(
        db_session,
        payment_id=p_exec.id,
        actor=SYSTEM_ACTOR,
    )

    # 4. In-window reversed payment (consumed reservation): 50,000 -> counts once.
    p_rev = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=50_000,
        status=PaymentStatus.APPROVED.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_rev.id,
        actor=SYSTEM_ACTOR,
    )
    p_rev.status = PaymentStatus.EXECUTED.value
    p_rev.executed_at = base_time
    ReservationService.consume_reservation(
        db_session,
        payment_id=p_rev.id,
        actor=SYSTEM_ACTOR,
    )
    p_rev.status = PaymentStatus.REVERSED.value
    p_rev.reversed_at = base_time + timedelta(minutes=1)

    # 5. Future active reservation created after window_end: 60,000 -> excluded.
    monkeypatch.setattr(clock, "utc_now", lambda: window_end + timedelta(seconds=1))
    p_after = _create_payment(
        db_session,
        account=account,
        beneficiary=beneficiary,
        amount_minor=60_000,
        status=PaymentStatus.PENDING_REVIEW.value,
    )
    ReservationService.create_reservation(
        db_session,
        payment_id=p_after.id,
        actor=SYSTEM_ACTOR,
    )

    db_session.commit()

    summary = ReservationService.get_account_usage_summary(
        db_session,
        account.id,
        window_start=window_start,
        window_end=window_end,
    )
    assert summary.executed_minor == 200_000
    assert summary.reversed_minor == 50_000
    assert summary.active_reserved_minor == 75_000
    assert summary.total_usage_minor == 325_000
