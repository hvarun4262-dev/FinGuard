"""Live PostgreSQL tests for payment state-transition trigger enforcement.

Verifies Task 6B.2 database-level enforcement of ``docs/PAYMENT_STATE_MACHINE.md``
on ``public.payments`` against the isolated disposable ``finguard_bank_test``
database:
- Migration ``0005_payment_state_transitions`` creates only the payment
  state-transition trigger/function and downgrades cleanly back to ``0004``.
- Valid initial ``proposed`` insertions (via runtime role and direct SQL) and
  permitted non-protected ``updated_at`` updates succeed.
- All 10 documented legal state transitions succeed via both SQLAlchemy ORM and
  direct SQL updates.
- All 46 illegal cross-state transitions (including all transitions out of the
  4 terminal states ``rejected``, ``cancelled``, ``failed``, ``reversed``) and
  invalid statuses are rejected with deterministic ``RaiseException`` errors.
- All 12 core immutable columns, lifecycle-dependent required/protected fields,
  and ``executed_at`` / ``reversed_at`` timestamp consistency rules are enforced.
- Existing Task 6B.1 append-only enforcement on ``ledger_entries`` and
  ``audit_events`` remains intact at revision ``0005``.
"""

from collections.abc import Generator
from datetime import timedelta
import os
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
import psycopg.errors
from pydantic import SecretStr
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.clock import utc_now
from app.config import Settings
from app.db import create_db_engine, create_session_factory
from app.models import (
    GENESIS_AUDIT_PREV_HASH,
    Account,
    AccountStatus,
    AccountType,
    AuditEvent,
    AuditOutcome,
    Beneficiary,
    BeneficiaryStatus,
    Invoice,
    InvoiceStatus,
    LedgerEntry,
    LedgerEntryType,
    NormalBalance,
    Payment,
    PaymentStatus,
    Transaction,
    TransactionStatus,
    TransactionType,
    compute_audit_event_hash,
)
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"

EXPECTED_0005_TRIGGERS = {"trg_payments_enforce_state_transition"}
EXPECTED_0005_FUNCTIONS = {"fn_payments_enforce_state_transition"}
EXPECTED_6B1_TRIGGERS = {
    "trg_ledger_entries_block_update_delete",
    "trg_ledger_entries_block_truncate",
    "trg_audit_events_block_update_delete",
    "trg_audit_events_block_truncate",
}
EXPECTED_6B1_FUNCTIONS = {
    "fn_ledger_entries_append_only",
    "fn_audit_events_append_only",
}

ALL_STATUSES: tuple[str, ...] = tuple(status.value for status in PaymentStatus)
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {
        PaymentStatus.REJECTED.value,
        PaymentStatus.CANCELLED.value,
        PaymentStatus.FAILED.value,
        PaymentStatus.REVERSED.value,
    }
)
LEGAL_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        (PaymentStatus.PROPOSED.value, PaymentStatus.GATEWAY_APPROVED.value),
        (PaymentStatus.PROPOSED.value, PaymentStatus.REJECTED.value),
        (PaymentStatus.PROPOSED.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.GATEWAY_APPROVED.value, PaymentStatus.APPROVED.value),
        (PaymentStatus.GATEWAY_APPROVED.value, PaymentStatus.REJECTED.value),
        (PaymentStatus.GATEWAY_APPROVED.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.APPROVED.value, PaymentStatus.EXECUTED.value),
        (PaymentStatus.APPROVED.value, PaymentStatus.FAILED.value),
        (PaymentStatus.APPROVED.value, PaymentStatus.CANCELLED.value),
        (PaymentStatus.EXECUTED.value, PaymentStatus.REVERSED.value),
    }
)

_POSTGRES_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
)
_MISSING_POSTGRES_TEST_ENV = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)


@pytest.fixture
def migrated_payment_state_postgres(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> Generator[IsolatedPostgresTestUrls, None, None]:
    """Migrate isolated ``finguard_bank_test`` to 0005 and reset to base."""
    assert postgres_test_migrator_url
    config = Config(str(ALEMBIC_INI_PATH))
    command.upgrade(config, "0005_payment_state_transitions")
    try:
        yield postgres_test_all_urls
    finally:
        command.downgrade(config, "base")


def _create_base_entities(
    session: Session,
    *,
    tag: str,
) -> tuple[Account, Account, Beneficiary]:
    """Insert synthetic clearing/operating accounts and an allowlisted beneficiary."""
    clearing = Account(
        account_number=f"CL-{tag}",
        owner_name=f"Clearing {tag}",
        account_type=AccountType.CLEARING.value,
        normal_balance=NormalBalance.DEBIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    operating = Account(
        account_number=f"OP-{tag}",
        owner_name=f"Operating {tag}",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-{tag}",
        legal_name=f"Vendor {tag} Pvt Ltd",
        display_name=f"Vendor {tag}",
        bank_name="Simulated National Bank",
        bank_account_number=f"5010{tag.upper()[:16]}",
        routing_code=f"SBIN0{tag.upper()[:6]}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        created_by="admin-root",
    )
    session.add_all([clearing, operating, beneficiary])
    session.flush()
    return clearing, operating, beneficiary


def _create_invoice(
    session: Session,
    beneficiary_id: uuid.UUID,
    *,
    amount_minor: int = 125_000,
) -> Invoice:
    """Insert a unique open synthetic invoice for one payment lifecycle test."""
    suffix = uuid.uuid4().hex[:10]
    today = utc_now().date()
    invoice = Invoice(
        invoice_number=f"INV-{suffix}",
        beneficiary_id=beneficiary_id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=today,
        due_date=today + timedelta(days=30),
        status=InvoiceStatus.OPEN.value,
        description=f"Synthetic invoice {suffix}",
        created_by="admin-root",
    )
    session.add(invoice)
    session.flush()
    return invoice


def _create_audit_event(
    session: Session,
    *,
    event_type: str = "gateway.payment.allowed",
    outcome: str = AuditOutcome.ALLOWED.value,
) -> AuditEvent:
    """Insert a valid hash-chained AuditEvent using the next available seq."""
    next_seq = int(
        session.execute(
            text("SELECT COALESCE(MAX(seq), 0) + 1 FROM public.audit_events")
        ).scalar_one()
    )
    created_at = utc_now()
    event_hash = compute_audit_event_hash(
        seq=next_seq,
        prev_hash=GENESIS_AUDIT_PREV_HASH,
        event_type=event_type,
        outcome=outcome,
        actor_type="system",
        actor_id="bank-gateway",
        correlation_id=f"corr-{next_seq}",
        account_id=None,
        transaction_id=None,
        payment_id=None,
        attempt_id=None,
        details={"step": "gateway"},
        created_at=created_at,
    )
    audit_event = AuditEvent(
        seq=next_seq,
        prev_hash=GENESIS_AUDIT_PREV_HASH,
        event_hash=event_hash,
        event_type=event_type,
        outcome=outcome,
        actor_type="system",
        actor_id="bank-gateway",
        correlation_id=f"corr-{next_seq}",
        details={"step": "gateway"},
        created_at=created_at,
    )
    session.add(audit_event)
    session.flush()
    return audit_event


def _create_transaction(
    session: Session,
    *,
    source_account_id: uuid.UUID,
    destination_account_id: uuid.UUID,
    status: str = TransactionStatus.EXECUTED.value,
    amount_minor: int = 125_000,
) -> Transaction:
    """Insert a synthetic Transaction for payment execution/failure linkage tests."""
    suffix = uuid.uuid4().hex[:10]
    tx = Transaction(
        reference_code=f"TX-{suffix}",
        idempotency_key=f"TX-IDEM-{suffix}",
        source_account_id=source_account_id,
        destination_account_id=destination_account_id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=status,
        amount_minor=amount_minor,
        currency="INR",
        initiated_by="operator-1",
        executed_at=utc_now() if status == TransactionStatus.EXECUTED.value else None,
    )
    session.add(tx)
    session.flush()
    return tx


def _create_proposed_payment(
    session: Session,
    *,
    invoice_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    source_account_id: uuid.UUID,
    amount_minor: int = 125_000,
) -> Payment:
    """Insert a valid initial Payment in ``proposed`` status."""
    suffix = uuid.uuid4().hex[:10]
    payment = Payment(
        payment_reference=f"PAY-{suffix}",
        idempotency_key=f"PAY-IDEM-{suffix}",
        invoice_id=invoice_id,
        beneficiary_id=beneficiary_id,
        source_account_id=source_account_id,
        amount_minor=amount_minor,
        currency="INR",
        proposed_by_type="operator",
        proposed_by_id="op-alice",
        purpose=f"Settle {suffix}",
    )
    session.add(payment)
    session.flush()
    return payment


def _advance_payment_to_status(
    session: Session,
    *,
    clearing: Account,
    operating: Account,
    beneficiary: Beneficiary,
    target_status: str,
) -> Payment:
    """Create a fresh Payment and advance it legally to ``target_status``."""
    invoice = _create_invoice(session, beneficiary.id)
    payment = _create_proposed_payment(
        session,
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=operating.id,
    )
    if target_status == PaymentStatus.PROPOSED.value:
        return payment

    if target_status == PaymentStatus.REJECTED.value:
        audit = _create_audit_event(
            session,
            event_type="gateway.payment.denied",
            outcome=AuditOutcome.DENIED.value,
        )
        payment.status = PaymentStatus.REJECTED.value
        payment.gateway_decision_audit_id = audit.id
        payment.rejection_reason = "Gateway denied"
        session.flush()
        return payment

    if target_status == PaymentStatus.CANCELLED.value:
        payment.status = PaymentStatus.CANCELLED.value
        payment.cancellation_reason = "Operator cancelled"
        session.flush()
        return payment

    audit = _create_audit_event(session)
    payment.status = PaymentStatus.GATEWAY_APPROVED.value
    payment.gateway_decision_audit_id = audit.id
    session.flush()
    if target_status == PaymentStatus.GATEWAY_APPROVED.value:
        return payment

    payment.status = PaymentStatus.APPROVED.value
    payment.approval_id = uuid.uuid4()
    session.flush()
    if target_status == PaymentStatus.APPROVED.value:
        return payment

    if target_status == PaymentStatus.FAILED.value:
        payment.status = PaymentStatus.FAILED.value
        payment.failure_reason = "Insufficient funds at execution"
        session.flush()
        return payment

    tx = _create_transaction(
        session,
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        status=TransactionStatus.EXECUTED.value,
    )
    payment.status = PaymentStatus.EXECUTED.value
    payment.transaction_id = tx.id
    payment.executed_at = utc_now()
    session.flush()
    if target_status == PaymentStatus.EXECUTED.value:
        return payment

    if target_status == PaymentStatus.REVERSED.value:
        payment.status = PaymentStatus.REVERSED.value
        payment.reversed_at = utc_now()
        session.flush()
        return payment

    raise AssertionError(f"Unexpected target_status {target_status!r}")


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_0005_creates_and_downgrades_only_payment_transition_objects(
    migrated_payment_state_postgres: IsolatedPostgresTestUrls,
) -> None:
    """0005 creates the payment transition trigger/function and downgrades cleanly to 0004."""
    assert migrated_payment_state_postgres.migrator_url is not None
    config = Config(str(ALEMBIC_INI_PATH))
    engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.migrator_url))
    )
    try:
        with engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0005_payment_state_transitions"

            payment_triggers = conn.execute(
                text(
                    "SELECT "
                    "t.tgname, "
                    "pg_get_triggerdef(t.oid) AS tgdef, "
                    "p.proname AS fn_name, "
                    "n.nspname AS fn_schema "
                    "FROM pg_trigger AS t "
                    "JOIN pg_proc AS p ON p.oid = t.tgfoid "
                    "JOIN pg_namespace AS n ON n.oid = p.pronamespace "
                    "WHERE NOT t.tgisinternal "
                    "AND t.tgrelid = 'public.payments'::regclass"
                )
            ).mappings().all()
            assert {row["tgname"] for row in payment_triggers} == EXPECTED_0005_TRIGGERS
            trigger_row = payment_triggers[0]
            assert trigger_row["fn_schema"] == "public"
            assert trigger_row["fn_name"] == "fn_payments_enforce_state_transition"
            assert "BEFORE UPDATE ON public.payments FOR EACH ROW" in trigger_row["tgdef"]
            assert "EXECUTE FUNCTION " in trigger_row["tgdef"]
            assert "fn_payments_enforce_state_transition()" in trigger_row["tgdef"]

            payment_functions = set(
                conn.execute(
                    text(
                        "SELECT proname FROM pg_proc "
                        "WHERE pronamespace = 'public'::regnamespace "
                        "AND proname = ANY(:names)"
                    ),
                    {"names": list(EXPECTED_0005_FUNCTIONS)},
                ).scalars().all()
            )
            assert payment_functions == EXPECTED_0005_FUNCTIONS

            # Verify 6B.1 append-only objects remain intact alongside 0005.
            append_triggers = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE NOT tgisinternal "
                        "AND tgrelid IN ('public.ledger_entries'::regclass, "
                        "'public.audit_events'::regclass)"
                    )
                ).scalars().all()
            )
            assert EXPECTED_6B1_TRIGGERS.issubset(append_triggers)

        command.downgrade(config, "0004_append_only_triggers")
        with engine.connect() as conn:
            revision_after = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision_after == "0004_append_only_triggers"

            payment_triggers_after = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE NOT tgisinternal "
                        "AND tgrelid = 'public.payments'::regclass"
                    )
                ).scalars().all()
            )
            payment_functions_after = set(
                conn.execute(
                    text(
                        "SELECT proname FROM pg_proc "
                        "WHERE pronamespace = 'public'::regnamespace "
                        "AND proname = ANY(:names)"
                    ),
                    {"names": list(EXPECTED_0005_FUNCTIONS)},
                ).scalars().all()
            )
            append_triggers_after = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE NOT tgisinternal "
                        "AND tgrelid IN ('public.ledger_entries'::regclass, "
                        "'public.audit_events'::regclass)"
                    )
                ).scalars().all()
            )
            append_functions_after = set(
                conn.execute(
                    text(
                        "SELECT proname FROM pg_proc "
                        "WHERE pronamespace = 'public'::regnamespace "
                        "AND proname = ANY(:names)"
                    ),
                    {"names": list(EXPECTED_6B1_FUNCTIONS)},
                ).scalars().all()
            )
            tables_after = set(
                conn.execute(
                    text(
                        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                    )
                ).scalars().all()
            )
            assert payment_triggers_after == set()
            assert payment_functions_after == set()
            assert EXPECTED_6B1_TRIGGERS.issubset(append_triggers_after)
            assert append_functions_after == EXPECTED_6B1_FUNCTIONS
            assert "payments" in tables_after

        # Repeatable re-upgrade back to 0005 succeeds cleanly.
        command.upgrade(config, "0005_payment_state_transitions")
        with engine.connect() as conn:
            assert (
                conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0005_payment_state_transitions"
            )
    finally:
        engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_payment_initial_insert_and_all_legal_transitions_succeed(
    migrated_payment_state_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Initial proposed insertion, permitted updated_at edits, and all 10 transitions pass."""
    assert migrated_payment_state_postgres.runtime_url is not None
    assert migrated_payment_state_postgres.migrator_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.migrator_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)
    migrator_session_factory = create_session_factory(migrator_engine)

    try:
        # 1. Valid initial insertion via runtime role succeeds.
        with runtime_session_factory() as session:
            clearing, operating, beneficiary = _create_base_entities(
                session, tag="legal001"
            )
            inv_runtime = _create_invoice(session, beneficiary.id)
            runtime_payment = _create_proposed_payment(
                session,
                invoice_id=inv_runtime.id,
                beneficiary_id=beneficiary.id,
                source_account_id=operating.id,
            )
            session.commit()
            runtime_payment_id = runtime_payment.id

        # 2. Permitted non-protected update (updated_at) on proposed succeeds via direct SQL.
        new_updated_at = utc_now() + timedelta(seconds=5)
        with migrator_engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE public.payments SET updated_at = :ts WHERE id = :id"
                ),
                {"ts": new_updated_at, "id": runtime_payment_id},
            )

        # 3. Exercise all 10 legal transitions via ORM and direct SQL.
        with migrator_session_factory() as session:
            # Path A: proposed -> gateway_approved -> approved -> executed -> reversed
            p_exec = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.REVERSED.value,
            )
            session.commit()
            assert p_exec.status == PaymentStatus.REVERSED.value

            # Path B: proposed -> rejected (with and without gateway_decision_audit_id)
            inv_rej1 = _create_invoice(session, beneficiary.id)
            p_rej1 = _create_proposed_payment(
                session,
                invoice_id=inv_rej1.id,
                beneficiary_id=beneficiary.id,
                source_account_id=operating.id,
            )
            session.commit()
            session.execute(
                text(
                    "UPDATE public.payments "
                    "SET status = 'rejected', rejection_reason = 'Amount mismatch' "
                    "WHERE id = :id"
                ),
                {"id": p_rej1.id},
            )
            session.commit()

            p_rej2 = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.REJECTED.value,
            )
            session.commit()
            assert p_rej2.status == PaymentStatus.REJECTED.value

            # Path C: proposed -> cancelled
            p_can1 = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.CANCELLED.value,
            )
            session.commit()
            assert p_can1.status == PaymentStatus.CANCELLED.value

            # Path D: gateway_approved -> rejected
            p_ga_rej = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.GATEWAY_APPROVED.value,
            )
            p_ga_rej.status = PaymentStatus.REJECTED.value
            p_ga_rej.rejection_reason = "Approver declined"
            session.commit()
            assert p_ga_rej.status == PaymentStatus.REJECTED.value

            # Path E: gateway_approved -> cancelled
            p_ga_can = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.GATEWAY_APPROVED.value,
            )
            p_ga_can.status = PaymentStatus.CANCELLED.value
            p_ga_can.cancellation_reason = "Operator withdrew after gateway check"
            session.commit()
            assert p_ga_can.status == PaymentStatus.CANCELLED.value

            # Path F: approved -> cancelled
            p_app_can = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.APPROVED.value,
            )
            p_app_can.status = PaymentStatus.CANCELLED.value
            p_app_can.cancellation_reason = "Cancelled prior to execution"
            session.commit()
            assert p_app_can.status == PaymentStatus.CANCELLED.value

            # Path G: approved -> failed (without transaction_id and with diagnostic failed tx)
            p_fail1 = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.FAILED.value,
            )
            session.commit()
            assert p_fail1.status == PaymentStatus.FAILED.value

            p_fail2 = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.APPROVED.value,
            )
            failed_tx = _create_transaction(
                session,
                source_account_id=operating.id,
                destination_account_id=clearing.id,
                status=TransactionStatus.FAILED.value,
            )
            p_fail2.status = PaymentStatus.FAILED.value
            p_fail2.failure_reason = "Account frozen at commit"
            p_fail2.transaction_id = failed_tx.id
            session.commit()
            assert p_fail2.status == PaymentStatus.FAILED.value
            assert p_fail2.transaction_id == failed_tx.id
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_all_illegal_payment_transitions_and_terminal_states_rejected(
    migrated_payment_state_postgres: IsolatedPostgresTestUrls,
) -> None:
    """All 46 illegal cross-state transitions and invalid target statuses fail deterministically."""
    assert migrated_payment_state_postgres.migrator_url is not None
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.migrator_url))
    )
    migrator_session_factory = create_session_factory(migrator_engine)

    try:
        with migrator_session_factory() as session:
            clearing, operating, beneficiary = _create_base_entities(
                session, tag="illegal1"
            )
            audit = _create_audit_event(session)
            tx = _create_transaction(
                session,
                source_account_id=operating.id,
                destination_account_id=clearing.id,
                status=TransactionStatus.EXECUTED.value,
            )
            audit_id = audit.id
            tx_id = tx.id
            session.commit()

        illegal_count = 0
        for from_status in ALL_STATUSES:
            with migrator_session_factory() as session:
                payment = _advance_payment_to_status(
                    session,
                    clearing=clearing,
                    operating=operating,
                    beneficiary=beneficiary,
                    target_status=from_status,
                )
                session.commit()
                payment_id = payment.id

            # Test every illegal target status for this from_status.
            for to_status in (*ALL_STATUSES, "bogus"):
                if to_status == from_status or (from_status, to_status) in LEGAL_TRANSITIONS:
                    continue

                illegal_count += 1
                params: dict[str, object] = {
                    "id": payment_id,
                    "to_status": to_status,
                    "audit_id": audit_id,
                    "approval_id": uuid.uuid4(),
                    "tx_id": tx_id,
                    "now_ts": utc_now(),
                }
                with pytest.raises(DBAPIError) as exc_info:
                    with migrator_engine.begin() as conn:
                        conn.execute(
                            text(
                                "UPDATE public.payments SET "
                                "status = CAST(:to_status AS VARCHAR(24)), "
                                "gateway_decision_audit_id = COALESCE(gateway_decision_audit_id, :audit_id), "
                                "approval_id = COALESCE(approval_id, :approval_id), "
                                "transaction_id = COALESCE(transaction_id, :tx_id), "
                                "rejection_reason = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'rejected' THEN 'Forced reject' ELSE NULL END, "
                                "failure_reason = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'failed' THEN 'Forced fail' ELSE NULL END, "
                                "cancellation_reason = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'cancelled' THEN 'Forced cancel' ELSE NULL END, "
                                "executed_at = CASE WHEN CAST(:to_status AS VARCHAR(24)) IN ('executed', 'reversed') THEN COALESCE(executed_at, :now_ts) ELSE NULL END, "
                                "reversed_at = CASE WHEN CAST(:to_status AS VARCHAR(24)) = 'reversed' THEN :now_ts ELSE NULL END "
                                "WHERE id = :id"
                            ),
                            params,
                        )
                assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
                err_msg = str(exc_info.value)
                if to_status == "bogus":
                    assert 'Invalid target payment status "bogus".' in err_msg
                elif from_status in TERMINAL_STATUSES:
                    assert (
                        f'Illegal payment status transition from terminal state "{from_status}" to "{to_status}".'
                        in err_msg
                    )
                else:
                    assert (
                        f'Illegal payment status transition from "{from_status}" to "{to_status}".'
                        in err_msg
                    )

            with migrator_engine.connect() as conn:
                persisted_status = conn.execute(
                    text("SELECT status FROM public.payments WHERE id = :id"),
                    {"id": payment_id},
                ).scalar_one()
            assert persisted_status == from_status

        # 46 illegal documented pairs + 8 'bogus' target attempts = 54 assertions.
        assert illegal_count == 54
    finally:
        migrator_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_immutable_and_lifecycle_protected_payment_fields(
    migrated_payment_state_postgres: IsolatedPostgresTestUrls,
) -> None:
    """All 12 core columns and lifecycle-protected linkage/reason fields cannot be tampered."""
    assert migrated_payment_state_postgres.migrator_url is not None
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.migrator_url))
    )
    migrator_session_factory = create_session_factory(migrator_engine)

    try:
        with migrator_session_factory() as session:
            clearing, operating, beneficiary = _create_base_entities(
                session, tag="immut001"
            )
            alt_account = Account(
                account_number="OP-ALT-001",
                owner_name="Alt Operating",
                account_type=AccountType.OPERATING.value,
                normal_balance=NormalBalance.CREDIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            alt_beneficiary = Beneficiary(
                beneficiary_code="BEN-ALT-001",
                legal_name="Alt Vendor Pvt Ltd",
                display_name="Alt Vendor",
                bank_name="Simulated National Bank",
                bank_account_number="50109999888877",
                routing_code="SBIN0009999",
                currency="INR",
                status=BeneficiaryStatus.ACTIVE.value,
                is_allowlisted=True,
                created_by="admin-root",
            )
            session.add_all([alt_account, alt_beneficiary])
            session.flush()

            alt_invoice = _create_invoice(session, alt_beneficiary.id)
            alt_audit = _create_audit_event(session)
            alt_tx = _create_transaction(
                session,
                source_account_id=operating.id,
                destination_account_id=clearing.id,
                status=TransactionStatus.EXECUTED.value,
            )

            p_proposed = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.PROPOSED.value,
            )
            p_ga = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.GATEWAY_APPROVED.value,
            )
            p_app = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.APPROVED.value,
            )
            p_exec = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.EXECUTED.value,
            )
            p_rej = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.REJECTED.value,
            )
            p_can = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.CANCELLED.value,
            )
            p_fail = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.FAILED.value,
            )
            session.commit()

            alt_account_id = alt_account.id
            alt_beneficiary_id = alt_beneficiary.id
            alt_invoice_id = alt_invoice.id
            alt_audit_id = alt_audit.id
            alt_tx_id = alt_tx.id
            proposed_id = p_proposed.id
            ga_id = p_ga.id
            app_id = p_app.id
            exec_id = p_exec.id
            rej_id = p_rej.id
            can_id = p_can.id
            fail_id = p_fail.id

        # 1. All 12 core immutable columns are rejected on UPDATE.
        core_mutations: tuple[tuple[str, str, dict[str, object]], ...] = (
            ("id", "SET id = :val", {"val": uuid.uuid4()}),
            ("payment_reference", "SET payment_reference = :val", {"val": "PAY-TAMPER"}),
            ("idempotency_key", "SET idempotency_key = :val", {"val": "IDEM-TAMPER"}),
            ("invoice_id", "SET invoice_id = :val", {"val": alt_invoice_id}),
            ("beneficiary_id", "SET beneficiary_id = :val", {"val": alt_beneficiary_id}),
            ("source_account_id", "SET source_account_id = :val", {"val": alt_account_id}),
            ("amount_minor", "SET amount_minor = :val", {"val": 999_999}),
            ("currency", "SET currency = :val", {"val": "USD"}),
            ("proposed_by_type", "SET proposed_by_type = :val", {"val": "admin"}),
            ("proposed_by_id", "SET proposed_by_id = :val", {"val": "admin-tamper"}),
            ("purpose", "SET purpose = :val", {"val": "Tampered purpose"}),
            ("created_at", "SET created_at = :val", {"val": utc_now() - timedelta(days=1)}),
        )
        for col_name, set_clause, extra_params in core_mutations:
            with pytest.raises(DBAPIError) as exc_info:
                with migrator_engine.begin() as conn:
                    conn.execute(
                        text(f"UPDATE public.payments {set_clause} WHERE id = :id"),
                        {"id": proposed_id, **extra_params},
                    )
            assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
            assert (
                f'Immutable payment field "{col_name}" cannot be modified after insert.'
                in str(exc_info.value)
            )

        # 2. Missing required linkages or blank reasons on legal transitions are rejected.
        missing_requirements: tuple[tuple[uuid.UUID, str, dict[str, object], str], ...] = (
            (
                proposed_id,
                "SET status = 'gateway_approved'",
                {},
                'requires non-null "gateway_decision_audit_id"',
            ),
            (
                ga_id,
                "SET status = 'approved'",
                {},
                'requires non-null "approval_id"',
            ),
            (
                app_id,
                "SET status = 'executed', executed_at = :ts",
                {"ts": utc_now()},
                'requires non-null "transaction_id"',
            ),
            (
                proposed_id,
                "SET status = 'rejected', rejection_reason = '   '",
                {},
                'requires non-empty "rejection_reason"',
            ),
            (
                proposed_id,
                "SET status = 'cancelled', cancellation_reason = NULL",
                {},
                'requires non-empty "cancellation_reason"',
            ),
            (
                app_id,
                "SET status = 'failed', failure_reason = '   '",
                {},
                'requires non-empty "failure_reason"',
            ),
        )
        for pid, set_clause, extra_params, expected_substr in missing_requirements:
            with pytest.raises(DBAPIError) as exc_info:
                with migrator_engine.begin() as conn:
                    conn.execute(
                        text(f"UPDATE public.payments {set_clause} WHERE id = :id"),
                        {"id": pid, **extra_params},
                    )
            assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
            assert expected_substr in str(exc_info.value)

        # 3. Lifecycle-protected fields cannot be mutated once set or in terminal states.
        lifecycle_mutations: tuple[tuple[uuid.UUID, str, dict[str, object], str], ...] = (
            (
                ga_id,
                "SET gateway_decision_audit_id = :val",
                {"val": alt_audit_id},
                'Lifecycle-protected payment field "gateway_decision_audit_id" cannot be modified once set.',
            ),
            (
                app_id,
                "SET approval_id = :val",
                {"val": uuid.uuid4()},
                'Lifecycle-protected payment field "approval_id" cannot be modified once set.',
            ),
            (
                exec_id,
                "SET transaction_id = :val",
                {"val": alt_tx_id},
                'Lifecycle-protected payment field "transaction_id" cannot be modified once set.',
            ),
            (
                rej_id,
                "SET rejection_reason = 'Tampered rejection'",
                {},
                'Payment in terminal state "rejected" cannot modify lifecycle fields.',
            ),
            (
                can_id,
                "SET cancellation_reason = 'Tampered cancellation'",
                {},
                'Payment in terminal state "cancelled" cannot modify lifecycle fields.',
            ),
            (
                fail_id,
                "SET failure_reason = 'Tampered failure'",
                {},
                'Payment in terminal state "failed" cannot modify lifecycle fields.',
            ),
            (
                fail_id,
                "SET transaction_id = :val",
                {"val": alt_tx_id},
                'Payment in terminal state "failed" cannot modify lifecycle fields.',
            ),
            (
                proposed_id,
                "SET gateway_decision_audit_id = :val",
                {"val": alt_audit_id},
                'Payment in status "proposed" cannot carry',
            ),
            (
                ga_id,
                "SET approval_id = :val",
                {"val": uuid.uuid4()},
                'Payment in status "gateway_approved" cannot carry',
            ),
        )
        for pid, set_clause, extra_params, expected_substr in lifecycle_mutations:
            with pytest.raises(DBAPIError) as exc_info:
                with migrator_engine.begin() as conn:
                    conn.execute(
                        text(f"UPDATE public.payments {set_clause} WHERE id = :id"),
                        {"id": pid, **extra_params},
                    )
            assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
            assert expected_substr in str(exc_info.value)
    finally:
        migrator_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_payment_timestamp_consistency_enforced(
    migrated_payment_state_postgres: IsolatedPostgresTestUrls,
) -> None:
    """executed_at and reversed_at presence, nullability, and immutability are enforced."""
    assert migrated_payment_state_postgres.migrator_url is not None
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.migrator_url))
    )
    migrator_session_factory = create_session_factory(migrator_engine)

    try:
        with migrator_session_factory() as session:
            clearing, operating, beneficiary = _create_base_entities(
                session, tag="ts001"
            )
            tx_for_app = _create_transaction(
                session,
                source_account_id=operating.id,
                destination_account_id=clearing.id,
                status=TransactionStatus.EXECUTED.value,
            )
            p_prop = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.PROPOSED.value,
            )
            p_app = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.APPROVED.value,
            )
            p_exec = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.EXECUTED.value,
            )
            p_rev = _advance_payment_to_status(
                session,
                clearing=clearing,
                operating=operating,
                beneficiary=beneficiary,
                target_status=PaymentStatus.REVERSED.value,
            )
            session.commit()
            tx_for_app_id = tx_for_app.id
            prop_id = p_prop.id
            app_id = p_app.id
            exec_id = p_exec.id
            rev_id = p_rev.id

        ts_cases: tuple[tuple[uuid.UUID, str, dict[str, object], str], ...] = (
            (
                app_id,
                "SET status = 'executed', transaction_id = :tx_id, executed_at = NULL",
                {"tx_id": tx_for_app_id},
                'Payment transition to "executed" requires non-null "executed_at".',
            ),
            (
                exec_id,
                "SET status = 'reversed', reversed_at = NULL",
                {},
                'Payment transition to "reversed" requires non-null "reversed_at".',
            ),
            (
                exec_id,
                "SET status = 'reversed', executed_at = :new_exec, reversed_at = :new_rev",
                {"new_exec": utc_now() + timedelta(seconds=1), "new_rev": utc_now() + timedelta(seconds=2)},
                'Lifecycle-protected payment field "executed_at" cannot be modified once set.',
            ),
            (
                exec_id,
                "SET executed_at = :new_exec",
                {"new_exec": utc_now() + timedelta(seconds=10)},
                'Lifecycle-protected payment field "executed_at" cannot be modified once set.',
            ),
            (
                rev_id,
                "SET reversed_at = :new_rev",
                {"new_rev": utc_now() + timedelta(seconds=10)},
                'Lifecycle-protected payment field "reversed_at" cannot be modified once set.',
            ),
            (
                prop_id,
                "SET executed_at = :ts",
                {"ts": utc_now()},
                'Payment in status "proposed" cannot carry',
            ),
            (
                exec_id,
                "SET reversed_at = :ts",
                {"ts": utc_now()},
                'Payment in status "executed" cannot carry reversal timestamp',
            ),
        )
        for pid, set_clause, extra_params, expected_substr in ts_cases:
            with pytest.raises(DBAPIError) as exc_info:
                with migrator_engine.begin() as conn:
                    conn.execute(
                        text(f"UPDATE public.payments {set_clause} WHERE id = :id"),
                        {"id": pid, **extra_params},
                    )
            assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
            assert expected_substr in str(exc_info.value)
    finally:
        migrator_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_0005_preserves_6b1_append_only_enforcement(
    migrated_payment_state_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Task 6B.1 append-only enforcement on ledger_entries and audit_events still holds at 0005."""
    assert migrated_payment_state_postgres.runtime_url is not None
    assert migrated_payment_state_postgres.migrator_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_payment_state_postgres.migrator_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        with runtime_session_factory() as session:
            clearing, operating, _ = _create_base_entities(session, tag="app005")
            tx = _create_transaction(
                session,
                source_account_id=clearing.id,
                destination_account_id=operating.id,
                status=TransactionStatus.EXECUTED.value,
            )
            entry = LedgerEntry(
                transaction_id=tx.id,
                account_id=clearing.id,
                entry_index=1,
                entry_type=LedgerEntryType.DEBIT.value,
                amount_minor=125_000,
                currency="INR",
            )
            audit = _create_audit_event(
                session,
                event_type="seed.payment_trigger.check",
                outcome=AuditOutcome.INFO.value,
            )
            session.add(entry)
            session.commit()
            entry_id = entry.id
            audit_id = audit.id

        for table_name, row_id, set_clause in (
            ("ledger_entries", entry_id, "SET amount_minor = 1"),
            ("audit_events", audit_id, "SET outcome = 'denied'"),
        ):
            with pytest.raises(DBAPIError) as update_exc:
                with migrator_engine.begin() as conn:
                    conn.execute(
                        text(f"UPDATE public.{table_name} {set_clause} WHERE id = :id"),
                        {"id": row_id},
                    )
            assert isinstance(update_exc.value.orig, psycopg.errors.RaiseException)
            assert (
                f'Append-only violation on table "{table_name}": UPDATE is forbidden.'
                in str(update_exc.value)
            )

            with pytest.raises(DBAPIError) as delete_exc:
                with migrator_engine.begin() as conn:
                    conn.execute(
                        text(f"DELETE FROM public.{table_name} WHERE id = :id"),
                        {"id": row_id},
                    )
            assert isinstance(delete_exc.value.orig, psycopg.errors.RaiseException)
            assert (
                f'Append-only violation on table "{table_name}": DELETE is forbidden.'
                in str(delete_exc.value)
            )

        with pytest.raises(DBAPIError) as truncate_exc:
            with migrator_engine.begin() as conn:
                conn.execute(text("TRUNCATE TABLE public.ledger_entries"))
        assert isinstance(truncate_exc.value.orig, psycopg.errors.RaiseException)
        assert (
            'Append-only violation on table "ledger_entries": TRUNCATE is forbidden.'
            in str(truncate_exc.value)
        )
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()
