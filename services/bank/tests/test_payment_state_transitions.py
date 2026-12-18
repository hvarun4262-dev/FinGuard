"""Unit and offline migration tests for 0005 payment state-transition enforcement."""

from io import StringIO
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import SecretStr
import pytest
from sqlalchemy import event, inspect, text
from sqlalchemy.exc import IntegrityError

from app.clock import utc_now
from app.config import Settings
from app.db import Base, create_db_engine, create_session_factory
from app.models import (
    Account,
    AccountStatus,
    AccountType,
    Beneficiary,
    BeneficiaryStatus,
    Invoice,
    InvoiceStatus,
    NormalBalance,
    Payment,
    PaymentStatus,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[1] / "alembic.ini"
MIGRATION_0005_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "0005_payment_state_transitions.py"
)

# Stage 2 (revision 0005) enforces the 8 pre-pending_review payment statuses.
ALL_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {
        PaymentStatus.PROPOSED.value,
        PaymentStatus.GATEWAY_APPROVED.value,
        PaymentStatus.APPROVED.value,
        PaymentStatus.EXECUTED.value,
        PaymentStatus.REJECTED.value,
        PaymentStatus.FAILED.value,
        PaymentStatus.CANCELLED.value,
        PaymentStatus.REVERSED.value,
    }
)
TERMINAL_PAYMENT_STATUSES: frozenset[str] = frozenset(
    {
        PaymentStatus.REJECTED.value,
        PaymentStatus.CANCELLED.value,
        PaymentStatus.FAILED.value,
        PaymentStatus.REVERSED.value,
    }
)
LEGAL_PAYMENT_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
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
IMMUTABLE_CORE_COLUMNS: tuple[str, ...] = (
    "id",
    "payment_reference",
    "idempotency_key",
    "invoice_id",
    "beneficiary_id",
    "source_account_id",
    "amount_minor",
    "currency",
    "proposed_by_type",
    "proposed_by_id",
    "purpose",
    "created_at",
)


def test_alembic_0005_revision_chain_and_length() -> None:
    """Verify linear Alembic chain through 0005_payment_state_transitions."""
    config = Config(str(ALEMBIC_INI_PATH))
    script = ScriptDirectory.from_config(config)

    rev_0005 = script.get_revision("0005_payment_state_transitions")
    assert rev_0005 is not None
    assert rev_0005.down_revision == "0004_append_only_triggers"
    # Alembic's default alembic_version.version_num column is VARCHAR(32).
    assert len(rev_0005.revision) <= 32

    ordered = [
        rev.revision
        for rev in script.walk_revisions("base", "0005_payment_state_transitions")
    ]
    assert ordered == [
        "0005_payment_state_transitions",
        "0004_append_only_triggers",
        "0003_tx_reversal_lookup_index",
        "0002_stage2_domain_schema",
        "0001_baseline",
    ]


def test_payment_state_machine_matrix_completeness() -> None:
    """Confirm the documented Stage 2 8-state matrix and Stage 3 pending_review extension."""
    assert frozenset(status.value for status in PaymentStatus) == (
        ALL_PAYMENT_STATUSES | {PaymentStatus.PENDING_REVIEW.value}
    )
    assert ALL_PAYMENT_STATUSES == {
        "proposed",
        "gateway_approved",
        "approved",
        "executed",
        "rejected",
        "failed",
        "cancelled",
        "reversed",
    }
    assert len(LEGAL_PAYMENT_TRANSITIONS) == 10

    illegal_pairs = {
        (src, dst)
        for src in ALL_PAYMENT_STATUSES
        for dst in ALL_PAYMENT_STATUSES
        if src != dst and (src, dst) not in LEGAL_PAYMENT_TRANSITIONS
    }
    assert len(illegal_pairs) == 46
    for terminal in TERMINAL_PAYMENT_STATUSES:
        assert not any(src == terminal for src, _ in LEGAL_PAYMENT_TRANSITIONS)


def test_offline_postgres_ddl_emits_0005_upgrade_and_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline Alembic SQL mode emits 0005 trigger creation and clean downgrade DDL."""
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)
    monkeypatch.setenv(
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://migrator:unused@localhost:5432/finguard_bank_test",
    )

    upgrade_buf = StringIO()
    upgrade_cfg = Config(str(ALEMBIC_INI_PATH), output_buffer=upgrade_buf)
    command.upgrade(
        upgrade_cfg,
        "0004_append_only_triggers:0005_payment_state_transitions",
        sql=True,
    )
    upgrade_sql = upgrade_buf.getvalue()

    assert "CREATE OR REPLACE FUNCTION public.fn_payments_enforce_state_transition()" in upgrade_sql
    assert "CREATE TRIGGER trg_payments_enforce_state_transition" in upgrade_sql
    assert "BEFORE UPDATE ON public.payments" in upgrade_sql
    assert "FOR EACH ROW" in upgrade_sql
    for status in ALL_PAYMENT_STATUSES:
        assert f"'{status}'" in upgrade_sql
    for column in IMMUTABLE_CORE_COLUMNS:
        assert f'NEW.{column} IS DISTINCT FROM OLD.{column}' in upgrade_sql

    downgrade_buf = StringIO()
    downgrade_cfg = Config(str(ALEMBIC_INI_PATH), output_buffer=downgrade_buf)
    command.downgrade(
        downgrade_cfg,
        "0005_payment_state_transitions:0004_append_only_triggers",
        sql=True,
    )
    downgrade_sql = downgrade_buf.getvalue()

    assert "DROP TRIGGER IF EXISTS trg_payments_enforce_state_transition ON public.payments;" in downgrade_sql
    assert "DROP FUNCTION IF EXISTS public.fn_payments_enforce_state_transition();" in downgrade_sql
    assert downgrade_sql.index("DROP TRIGGER") < downgrade_sql.index("DROP FUNCTION")
    assert "trg_ledger_entries" not in downgrade_sql
    assert "trg_audit_events" not in downgrade_sql


def test_sqlite_alembic_chain_steps_through_0005_and_back_to_base() -> None:
    """SQLite migration chain upgrades to 0005, downgrades to base, and re-upgrades."""
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"))
    )
    try:
        with engine.connect() as conn:
            config = Config(str(ALEMBIC_INI_PATH))
            config.attributes["connection"] = conn

            command.upgrade(config, "head")
            tables = set(inspect(conn).get_table_names())
            assert {
                "accounts",
                "beneficiaries",
                "invoices",
                "payments",
                "transactions",
                "ledger_entries",
                "audit_events",
            }.issubset(tables)

            command.downgrade(config, "base")
            remaining = set(inspect(conn).get_table_names())
            assert "payments" not in remaining

            command.upgrade(config, "head")
            assert "payments" in set(inspect(conn).get_table_names())
    finally:
        engine.dispose()


def test_payment_model_sqlite_behavior_remains_compatible() -> None:
    """Existing Payment ORM defaults, status values, and CHECK constraints remain intact."""
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"))
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_connection: object, _record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    try:
        with session_factory() as session:
            acct = Account(
                account_number="OP-UNIT-001",
                owner_name="Operating Unit",
                account_type=AccountType.OPERATING.value,
                normal_balance=NormalBalance.CREDIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            ben = Beneficiary(
                beneficiary_code="BEN-UNIT-001",
                legal_name="Vendor Unit Pvt Ltd",
                display_name="Vendor Unit",
                bank_name="Simulated Bank",
                bank_account_number="50100099887766",
                routing_code="SBIN0009988",
                currency="INR",
                status=BeneficiaryStatus.ACTIVE.value,
                is_allowlisted=True,
                created_by="admin-root",
            )
            session.add_all([acct, ben])
            session.flush()

            inv = Invoice(
                invoice_number="INV-UNIT-001",
                beneficiary_id=ben.id,
                amount_minor=50_000,
                currency="INR",
                issued_date=utc_now().date(),
                due_date=utc_now().date(),
                status=InvoiceStatus.OPEN.value,
                description="Unit test invoice",
                created_by="admin-root",
            )
            session.add(inv)
            session.flush()

            payment = Payment(
                payment_reference="PAY-UNIT-001",
                idempotency_key="IDEM-PAY-UNIT-001",
                invoice_id=inv.id,
                beneficiary_id=ben.id,
                source_account_id=acct.id,
                amount_minor=50_000,
                currency="INR",
                proposed_by_type="operator",
                proposed_by_id="op-alice",
                purpose="Settle unit invoice",
            )
            assert payment.status == PaymentStatus.PROPOSED.value
            session.add(payment)
            session.commit()

            # Existing CHECK constraint still enforces executed_at consistency.
            payment.status = PaymentStatus.EXECUTED.value
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()

            # Verify migration file exists and defines exact revision header.
            source_text = MIGRATION_0005_PATH.read_text(encoding="utf-8")
            assert 'revision: str = "0005_payment_state_transitions"' in source_text
            assert 'down_revision: Union[str, Sequence[str], None] = "0004_append_only_triggers"' in source_text
            assert session.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()
