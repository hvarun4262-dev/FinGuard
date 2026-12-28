"""Live PostgreSQL integration tests for Stage 2 Section 6B (6B.1-6B.4).

Exercises the complete PostgreSQL database-security layer on the isolated
disposable ``finguard_bank_test`` database through revision
``0008_column_level_update_grants`` (``head``):
- Migration ``0006_ledger_reconciliation``, ``0007_audit_hash_chain``, and
  ``0008_column_level_update_grants`` upgrades, catalog inspection
  (deferrability, timing, schema-qualified trigger functions, column-level
  ``UPDATE`` grants), and clean targeted downgrades back to ``0007``,
  ``0006``, and ``0005``.
- Task 6B.3 deferred ledger & dual-path account balance reconciliation across
  ``opening_balance``, ``internal_transfer``, ``simulated_credit``,
  ``simulated_payout``, and ``reversal`` workflows, plus rejection of incomplete,
  unbalanced, non-executed, currency/type-mismatched, or direct balance edits.
- Task 6B.4 PostgreSQL-side SHA-256 canonical JSON audit hash-chain validation,
  sequence continuity, genesis/prev_hash checks, multi-event transactions,
  rollback preservation, and concurrent writer serialization.
- Task 6B.1 (append-only) and Task 6B.2 (payment state-machine) regressions at
  ``head`` (``0007_audit_hash_chain``) proving all four Section 6B controls
  operate cleanly together.
"""

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import threading
import uuid

from alembic import command
from alembic.config import Config
import psycopg.errors
from pydantic import SecretStr
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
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
from tests.db_security.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"

EXPECTED_0006_TRIGGERS = {
    "trg_transactions_reconcile_ledger",
    "trg_ledger_entries_reconcile_ledger",
    "trg_accounts_reconcile_balance",
}
EXPECTED_0006_FUNCTIONS = {
    "fn_validate_transaction_ledger",
    "fn_validate_account_balance",
    "fn_transactions_deferred_reconcile",
    "fn_ledger_entries_deferred_reconcile",
    "fn_accounts_deferred_reconcile",
}
EXPECTED_0007_TRIGGERS = {"trg_audit_events_enforce_hash_chain"}
EXPECTED_0007_FUNCTIONS = {
    "fn_canonical_jsonb_text",
    "fn_audit_events_enforce_hash_chain",
}
EXPECTED_0004_TRIGGERS = {
    "trg_ledger_entries_block_update_delete",
    "trg_ledger_entries_block_truncate",
    "trg_audit_events_block_update_delete",
    "trg_audit_events_block_truncate",
}
EXPECTED_0005_TRIGGERS = {"trg_payments_enforce_state_transition"}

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
def migrated_section_6b_postgres(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> Generator[IsolatedPostgresTestUrls, None, None]:
    """Migrate isolated ``finguard_bank_test`` to head (0008) and reset to base."""
    assert postgres_test_migrator_url
    config = Config(str(ALEMBIC_INI_PATH))
    command.upgrade(config, "head")
    try:
        yield postgres_test_all_urls
    finally:
        command.downgrade(config, "base")


def _create_zero_accounts(
    session: Session,
    *,
    tag: str,
) -> tuple[Account, Account, Account]:
    """Insert clearing, treasury, and operating accounts initialized at balance 0."""
    clearing = Account(
        account_number=f"CL-{tag}",
        owner_name=f"Clearing {tag}",
        account_type=AccountType.CLEARING.value,
        normal_balance=NormalBalance.DEBIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    treasury = Account(
        account_number=f"TR-{tag}",
        owner_name=f"Treasury {tag}",
        account_type=AccountType.TREASURY.value,
        normal_balance=NormalBalance.CREDIT.value,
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
    session.add_all([clearing, treasury, operating])
    session.flush()
    return clearing, treasury, operating


def _apply_account_posting_deltas(
    *,
    src: Account,
    dst: Account,
    amount_minor: int,
) -> None:
    """Update cached Account.balance_minor projections for DEBIT src, CREDIT dst."""
    if src.normal_balance == NormalBalance.CREDIT.value:
        src.balance_minor -= amount_minor
    else:
        src.balance_minor += amount_minor

    if dst.normal_balance == NormalBalance.CREDIT.value:
        dst.balance_minor += amount_minor
    else:
        dst.balance_minor -= amount_minor


@dataclass(frozen=True, slots=True)
class _HistoricalTxRef:
    """Reference to a ``transactions`` row inserted at historical revision 0008."""

    id: uuid.UUID
    executed_at: datetime


def _post_balanced_transaction(
    session: Session,
    *,
    tx_type: str,
    src: Account,
    dst: Account,
    amount_minor: int,
    initiated_by: str = "operator-1",
    reverses_transaction_id: uuid.UUID | None = None,
) -> Transaction:
    """Execute pending -> authorized -> executed with 2 balanced entries and balances."""
    suffix = uuid.uuid4().hex
    request_fingerprint: str | None = None
    if tx_type in (
        TransactionType.SIMULATED_PAYOUT.value,
        TransactionType.REVERSAL.value,
    ):
        request_fingerprint = hashlib.sha256(
            f"{tx_type}:{suffix}".encode("utf-8")
        ).hexdigest()
    tx = Transaction(
        reference_code=f"TX-{suffix[:10]}",
        idempotency_key=f"TX-IDEM-{suffix[:10]}",
        source_account_id=src.id,
        destination_account_id=dst.id,
        reverses_transaction_id=reverses_transaction_id,
        transaction_type=tx_type,
        status=TransactionStatus.PENDING.value,
        amount_minor=amount_minor,
        currency="INR",
        initiated_by=initiated_by,
        request_fingerprint=request_fingerprint,
    )
    session.add(tx)
    session.flush()

    tx.status = TransactionStatus.AUTHORIZED.value
    session.flush()

    e1 = LedgerEntry(
        transaction_id=tx.id,
        account_id=src.id,
        entry_index=1,
        entry_type=LedgerEntryType.DEBIT.value,
        amount_minor=amount_minor,
        currency="INR",
    )
    e2 = LedgerEntry(
        transaction_id=tx.id,
        account_id=dst.id,
        entry_index=2,
        entry_type=LedgerEntryType.CREDIT.value,
        amount_minor=amount_minor,
        currency="INR",
    )
    session.add_all([e1, e2])
    _apply_account_posting_deltas(src=src, dst=dst, amount_minor=amount_minor)

    tx.status = TransactionStatus.EXECUTED.value
    tx.executed_at = utc_now()
    session.flush()
    return tx


def _post_balanced_transaction_0008(
    session: Session,
    *,
    tx_type: str,
    src: Account,
    dst: Account,
    amount_minor: int,
    initiated_by: str = "operator-1",
    reverses_transaction_id: uuid.UUID | None = None,
) -> _HistoricalTxRef:
    """Post a balanced transaction using 0008-era columns (pre-0014 request_fingerprint)."""
    suffix = uuid.uuid4().hex[:10]
    tx_id = uuid.uuid4()
    now = utc_now()
    session.execute(
        text(
            "INSERT INTO public.transactions ("
            "id, reference_code, idempotency_key, current_attempt_id, "
            "source_account_id, destination_account_id, reverses_transaction_id, "
            "transaction_type, status, amount_minor, currency, initiated_by, created_at"
            ") VALUES ("
            ":id, :ref, :idem, :attempt_id, :src, :dst, :rev_id, "
            ":tx_type, 'pending', :amount_minor, 'INR', :initiated_by, :created_at"
            ")"
        ),
        {
            "id": tx_id,
            "ref": f"TX-{suffix}",
            "idem": f"TX-IDEM-{suffix}",
            "attempt_id": uuid.uuid4(),
            "src": src.id,
            "dst": dst.id,
            "rev_id": reverses_transaction_id,
            "tx_type": tx_type,
            "amount_minor": amount_minor,
            "initiated_by": initiated_by,
            "created_at": now,
        },
    )
    session.execute(
        text("UPDATE public.transactions SET status = 'authorized' WHERE id = :id"),
        {"id": tx_id},
    )
    e1 = LedgerEntry(
        transaction_id=tx_id,
        account_id=src.id,
        entry_index=1,
        entry_type=LedgerEntryType.DEBIT.value,
        amount_minor=amount_minor,
        currency="INR",
    )
    e2 = LedgerEntry(
        transaction_id=tx_id,
        account_id=dst.id,
        entry_index=2,
        entry_type=LedgerEntryType.CREDIT.value,
        amount_minor=amount_minor,
        currency="INR",
    )
    session.add_all([e1, e2])
    _apply_account_posting_deltas(src=src, dst=dst, amount_minor=amount_minor)
    session.flush()

    executed_at = utc_now()
    session.execute(
        text(
            "UPDATE public.transactions "
            "SET status = 'executed', executed_at = :executed_at WHERE id = :id"
        ),
        {"id": tx_id, "executed_at": executed_at},
    )
    return _HistoricalTxRef(id=tx_id, executed_at=executed_at)


def _append_valid_audit_event(
    session: Session,
    *,
    event_type: str,
    outcome: str,
    actor_type: str = "system",
    actor_id: str = "bank-seeder",
    correlation_id: str | None = "corr-1",
    account_id: uuid.UUID | None = None,
    transaction_id: uuid.UUID | None = None,
    payment_id: uuid.UUID | None = None,
    attempt_id: uuid.UUID | None = None,
    details: dict[str, object] | None = None,
    created_at: datetime | None = None,
) -> AuditEvent:
    """Read latest chain tip and append a valid hash-chained AuditEvent."""
    latest = session.execute(
        text(
            "SELECT seq, event_hash FROM public.audit_events "
            "ORDER BY seq DESC LIMIT 1"
        )
    ).mappings().first()
    if latest is None:
        next_seq = 1
        prev_hash = GENESIS_AUDIT_PREV_HASH
    else:
        next_seq = int(latest["seq"]) + 1
        prev_hash = str(latest["event_hash"])

    ts = created_at if created_at is not None else utc_now()
    payload_details = details if details is not None else {}
    event_hash = compute_audit_event_hash(
        seq=next_seq,
        prev_hash=prev_hash,
        event_type=event_type,
        outcome=outcome,
        actor_type=actor_type,
        actor_id=actor_id,
        correlation_id=correlation_id,
        account_id=account_id,
        transaction_id=transaction_id,
        payment_id=payment_id,
        attempt_id=attempt_id,
        details=payload_details,
        created_at=ts,
    )
    event = AuditEvent(
        seq=next_seq,
        prev_hash=prev_hash,
        event_hash=event_hash,
        event_type=event_type,
        outcome=outcome,
        actor_type=actor_type,
        actor_id=actor_id,
        correlation_id=correlation_id,
        account_id=account_id,
        transaction_id=transaction_id,
        payment_id=payment_id,
        attempt_id=attempt_id,
        details=payload_details,
        created_at=ts,
    )
    session.add(event)
    session.flush()
    return event


# ---------------------------------------------------------------------------
# Migration & PostgreSQL Catalog Inspection Tests (0006 and 0007)
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_0006_and_0007_upgrade_downgrade_and_catalog_inspection(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """Verify 0006/0007 catalog objects, deferrability, and clean targeted downgrades."""
    harness = isolated_base_postgres
    engine = harness.migrator_engine
    harness.upgrade("0009_stage2_security_hardening")

    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0009_stage2_security_hardening"
        )

    # Downgrade 0009 -> 0007 so 0006/0007 catalog inspection runs at 0007.
    harness.downgrade("0007_audit_hash_chain")
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0007_audit_hash_chain"
        )

        # Inspect triggers via pg_trigger + pg_proc + pg_namespace.
        rows = conn.execute(
            text(
                "SELECT "
                "c.relname AS table_name, "
                "t.tgname AS trigger_name, "
                "t.tgdeferrable, "
                "t.tginitdeferred, "
                "(t.tgconstraint <> 0) AS is_constraint_trigger, "
                "p.proname AS fn_name, "
                "n.nspname AS fn_schema, "
                "pg_catalog.pg_get_triggerdef(t.oid) AS tgdef "
                "FROM pg_trigger AS t "
                "JOIN pg_class AS c ON c.oid = t.tgrelid "
                "JOIN pg_proc AS p ON p.oid = t.tgfoid "
                "JOIN pg_namespace AS n ON n.oid = p.pronamespace "
                "WHERE NOT t.tgisinternal "
                "AND c.relnamespace = 'public'::regnamespace"
            )
        ).mappings().all()
        by_name = {row["trigger_name"]: row for row in rows}

        # Verify 0006 deferred constraint triggers.
        expected_0006_map = {
            "trg_transactions_reconcile_ledger": (
                "transactions",
                "fn_transactions_deferred_reconcile",
            ),
            "trg_ledger_entries_reconcile_ledger": (
                "ledger_entries",
                "fn_ledger_entries_deferred_reconcile",
            ),
            "trg_accounts_reconcile_balance": (
                "accounts",
                "fn_accounts_deferred_reconcile",
            ),
        }
        for trg_name, (tbl_name, fn_name) in expected_0006_map.items():
            row = by_name[trg_name]
            assert row["table_name"] == tbl_name
            assert row["fn_schema"] == "public"
            assert row["fn_name"] == fn_name
            assert row["is_constraint_trigger"] is True
            assert row["tgdeferrable"] is True
            assert row["tginitdeferred"] is True
            assert "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW" in row["tgdef"]

        # Verify 0007 immediate BEFORE INSERT audit hash-chain trigger.
        audit_chain_trg = by_name["trg_audit_events_enforce_hash_chain"]
        assert audit_chain_trg["table_name"] == "audit_events"
        assert audit_chain_trg["fn_schema"] == "public"
        assert audit_chain_trg["fn_name"] == "fn_audit_events_enforce_hash_chain"
        assert audit_chain_trg["is_constraint_trigger"] is False
        assert audit_chain_trg["tgdeferrable"] is False
        assert audit_chain_trg["tginitdeferred"] is False
        assert "BEFORE INSERT ON public.audit_events FOR EACH ROW" in audit_chain_trg["tgdef"]

        # Verify 0004 and 0005 triggers remain present.
        assert EXPECTED_0004_TRIGGERS.issubset(by_name.keys())
        assert EXPECTED_0005_TRIGGERS.issubset(by_name.keys())

        # Verify 0006 & 0007 functions exist in public schema.
        procs = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(EXPECTED_0006_FUNCTIONS | EXPECTED_0007_FUNCTIONS)},
            ).scalars().all()
        )
        assert procs == (EXPECTED_0006_FUNCTIONS | EXPECTED_0007_FUNCTIONS)

    # Downgrade 0007 -> 0006 removes ONLY 0007 objects.
    harness.downgrade("0006_ledger_reconciliation")
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0006_ledger_reconciliation"
        )
        remaining_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid IN ("
                    "'public.accounts'::regclass, "
                    "'public.payments'::regclass, "
                    "'public.transactions'::regclass, "
                    "'public.ledger_entries'::regclass, "
                    "'public.audit_events'::regclass)"
                )
            ).scalars().all()
        )
        assert EXPECTED_0007_TRIGGERS.isdisjoint(remaining_triggers)
        assert EXPECTED_0006_TRIGGERS.issubset(remaining_triggers)
        assert EXPECTED_0005_TRIGGERS.issubset(remaining_triggers)
        assert EXPECTED_0004_TRIGGERS.issubset(remaining_triggers)

        remaining_0007_procs = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(EXPECTED_0007_FUNCTIONS)},
            ).scalars().all()
        )
        assert remaining_0007_procs == set()

    # Downgrade 0006 -> 0005 removes ONLY 0006 objects.
    harness.downgrade("0005_payment_state_transitions")
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0005_payment_state_transitions"
        )
        remaining_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid IN ("
                    "'public.accounts'::regclass, "
                    "'public.payments'::regclass, "
                    "'public.transactions'::regclass, "
                    "'public.ledger_entries'::regclass, "
                    "'public.audit_events'::regclass)"
                )
            ).scalars().all()
        )
        assert EXPECTED_0006_TRIGGERS.isdisjoint(remaining_triggers)
        assert EXPECTED_0005_TRIGGERS.issubset(remaining_triggers)
        assert EXPECTED_0004_TRIGGERS.issubset(remaining_triggers)

        remaining_0006_procs = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(EXPECTED_0006_FUNCTIONS)},
            ).scalars().all()
        )
        assert remaining_0006_procs == set()

        tables = set(
            conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            ).scalars().all()
        )
        assert {
            "accounts",
            "beneficiaries",
            "invoices",
            "payments",
            "transactions",
            "ledger_entries",
            "audit_events",
        }.issubset(tables)

    # Re-upgrade cleanly back to the Stage 2 target revision (0009).
    harness.upgrade("0009_stage2_security_hardening")
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0009_stage2_security_hardening"
        )


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_0008_upgrade_downgrade_and_grant_catalog_inspection(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """Verify 0008 column-level UPDATE grants, downgrade to 0007, and re-upgrade."""
    harness = isolated_base_postgres
    engine = harness.migrator_engine
    harness.upgrade("0009_stage2_security_hardening")
    expected_0008_cols = {
        "accounts": {"balance_minor", "status", "updated_at"},
        "transactions": {"status", "current_attempt_id", "executed_at"},
        "beneficiaries": {"status", "is_allowlisted", "updated_at"},
        "invoices": {"status", "updated_at"},
        "payments": {
            "status",
            "rejection_reason",
            "failure_reason",
            "cancellation_reason",
            "gateway_decision_audit_id",
            "approval_id",
            "transaction_id",
            "updated_at",
            "executed_at",
            "reversed_at",
        },
    }
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0009_stage2_security_hardening"
        )
        table_updates = conn.execute(
            text(
                "SELECT table_name FROM information_schema.role_table_grants "
                "WHERE grantee = 'finguard_bank_runtime' "
                "AND table_schema = 'public' "
                "AND privilege_type = 'UPDATE'"
            )
        ).scalars().all()
        assert table_updates == []

        col_rows = conn.execute(
            text(
                "SELECT table_name, column_name "
                "FROM information_schema.column_privileges "
                "WHERE grantee = 'finguard_bank_runtime' "
                "AND table_schema = 'public' "
                "AND privilege_type = 'UPDATE'"
            )
        ).mappings().all()
        actual_cols: dict[str, set[str]] = {}
        for row in col_rows:
            actual_cols.setdefault(row["table_name"], set()).add(row["column_name"])
        assert actual_cols == expected_0008_cols

    # Downgrade 0009 -> 0007 removes ONLY 0008/0009 column-level UPDATE grants
    # while preserving 0006/0007 triggers and functions.
    harness.downgrade("0007_audit_hash_chain")
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0007_audit_hash_chain"
        )
        col_rows_after = conn.execute(
            text(
                "SELECT table_name, column_name "
                "FROM information_schema.column_privileges "
                "WHERE grantee = 'finguard_bank_runtime' "
                "AND table_schema = 'public' "
                "AND privilege_type = 'UPDATE'"
            )
        ).mappings().all()
        assert col_rows_after == []

        remaining_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid IN ("
                    "'public.accounts'::regclass, "
                    "'public.payments'::regclass, "
                    "'public.transactions'::regclass, "
                    "'public.ledger_entries'::regclass, "
                    "'public.audit_events'::regclass)"
                )
            ).scalars().all()
        )
        assert EXPECTED_0007_TRIGGERS.issubset(remaining_triggers)
        assert EXPECTED_0006_TRIGGERS.issubset(remaining_triggers)
        assert EXPECTED_0005_TRIGGERS.issubset(remaining_triggers)
        assert EXPECTED_0004_TRIGGERS.issubset(remaining_triggers)

    # Re-upgrade 0007 -> 0008 restores column-level UPDATE grants cleanly.
    harness.upgrade("0008_column_level_update_grants")
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            == "0008_column_level_update_grants"
        )
        col_rows_reupgraded = conn.execute(
            text(
                "SELECT table_name, column_name "
                "FROM information_schema.column_privileges "
                "WHERE grantee = 'finguard_bank_runtime' "
                "AND table_schema = 'public' "
                "AND privilege_type = 'UPDATE'"
            )
        ).mappings().all()
        reupgraded_cols: dict[str, set[str]] = {}
        for row in col_rows_reupgraded:
            reupgraded_cols.setdefault(row["table_name"], set()).add(row["column_name"])
        assert reupgraded_cols == expected_0008_cols


# ---------------------------------------------------------------------------
# Task 6B.3 — Deferred Ledger Reconciliation Tests
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_6b3_valid_multi_row_ledger_and_reversals_accepted(
    migrated_section_6b_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Balanced double-entry postings, multi-step single-tx funding, and reversals commit."""
    assert migrated_section_6b_postgres.runtime_url is not None
    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_section_6b_postgres.runtime_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        # 1. Create accounts at 0 AND fund opening_balance + internal_transfer in ONE tx.
        #    Verifies deferred triggers re-read final persisted rows instead of stale NEW images.
        with runtime_session_factory() as session:
            clearing, treasury, operating = _create_zero_accounts(
                session, tag="rec001"
            )
            _post_balanced_transaction(
                session,
                tx_type=TransactionType.OPENING_BALANCE.value,
                src=clearing,
                dst=treasury,
                amount_minor=1_000_000,
                initiated_by="system_seed",
            )
            _post_balanced_transaction(
                session,
                tx_type=TransactionType.INTERNAL_TRANSFER.value,
                src=treasury,
                dst=operating,
                amount_minor=250_000,
                initiated_by="system_seed",
            )
            session.commit()

            assert clearing.balance_minor == 1_000_000
            assert treasury.balance_minor == 750_000
            assert operating.balance_minor == 250_000

        # 2. Exercise simulated_credit, simulated_payout, and full reversal in separate commits.
        with runtime_session_factory() as session:
            cl = session.get(Account, clearing.id)
            tr = session.get(Account, treasury.id)
            op = session.get(Account, operating.id)
            assert cl is not None and tr is not None and op is not None

            _post_balanced_transaction(
                session,
                tx_type=TransactionType.SIMULATED_CREDIT.value,
                src=cl,
                dst=op,
                amount_minor=50_000,
            )
            payout_tx = _post_balanced_transaction(
                session,
                tx_type=TransactionType.SIMULATED_PAYOUT.value,
                src=op,
                dst=cl,
                amount_minor=100_000,
            )
            session.commit()

            assert cl.balance_minor == 950_000
            assert op.balance_minor == 200_000

            _post_balanced_transaction(
                session,
                tx_type=TransactionType.REVERSAL.value,
                src=cl,
                dst=op,
                amount_minor=100_000,
                reverses_transaction_id=payout_tx.id,
            )
            session.commit()

            assert cl.balance_minor == 1_050_000
            assert tr.balance_minor == 750_000
            assert op.balance_minor == 300_000
            assert cl.balance_minor == tr.balance_minor + op.balance_minor
    finally:
        runtime_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_6b3_invalid_unbalanced_incomplete_and_bypass_attempts_rejected(
    migrated_section_6b_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Incomplete, unbalanced, stray, invalid-type/reversal, and direct SQL edits roll back."""
    assert migrated_section_6b_postgres.runtime_url is not None
    assert migrated_section_6b_postgres.migrator_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_section_6b_postgres.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_section_6b_postgres.migrator_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        with runtime_session_factory() as session:
            clearing, treasury, operating = _create_zero_accounts(
                session, tag="badrec1"
            )
            closed_op = Account(
                account_number="OP-CLOSED-1",
                owner_name="Closed Operating",
                account_type=AccountType.OPERATING.value,
                normal_balance=NormalBalance.CREDIT.value,
                currency="INR",
                status=AccountStatus.CLOSED.value,
            )
            session.add(closed_op)
            session.flush()

            open_tx = _post_balanced_transaction(
                session,
                tx_type=TransactionType.OPENING_BALANCE.value,
                src=clearing,
                dst=treasury,
                amount_minor=500_000,
                initiated_by="system_seed",
            )
            _post_balanced_transaction(
                session,
                tx_type=TransactionType.SIMULATED_CREDIT.value,
                src=clearing,
                dst=operating,
                amount_minor=500_000,
                initiated_by="system_seed",
            )
            payout_tx = _post_balanced_transaction(
                session,
                tx_type=TransactionType.SIMULATED_PAYOUT.value,
                src=operating,
                dst=clearing,
                amount_minor=100_000,
            )
            session.commit()
            clearing_id = clearing.id
            treasury_id = treasury.id
            operating_id = operating.id
            closed_op_id = closed_op.id
            open_tx_id = open_tx.id
            payout_tx_id = payout_tx.id

        # 1. Incomplete ledger: executed transaction with 0 entries.
        with pytest.raises(DBAPIError) as exc0:
            with runtime_session_factory() as session:
                tx = Transaction(
                    reference_code="TX-ZERO-ENTRY",
                    idempotency_key="IDEM-ZERO-ENTRY",
                    source_account_id=clearing_id,
                    destination_account_id=operating_id,
                    transaction_type=TransactionType.SIMULATED_CREDIT.value,
                    status=TransactionStatus.EXECUTED.value,
                    amount_minor=10_000,
                    currency="INR",
                    initiated_by="operator-1",
                    executed_at=utc_now(),
                )
                session.add(tx)
                session.commit()
        assert isinstance(exc0.value.orig, psycopg.errors.RaiseException)
        assert "must have exactly 2 ledger entries, found 0" in str(exc0.value)

        # 2. Incomplete ledger: executed transaction with only 1 entry.
        with pytest.raises(DBAPIError) as exc1:
            with runtime_session_factory() as session:
                tx = Transaction(
                    reference_code="TX-ONE-ENTRY",
                    idempotency_key="IDEM-ONE-ENTRY",
                    source_account_id=clearing_id,
                    destination_account_id=operating_id,
                    transaction_type=TransactionType.SIMULATED_CREDIT.value,
                    status=TransactionStatus.EXECUTED.value,
                    amount_minor=10_000,
                    currency="INR",
                    initiated_by="operator-1",
                    executed_at=utc_now(),
                )
                session.add(tx)
                session.flush()
                session.add(
                    LedgerEntry(
                        transaction_id=tx.id,
                        account_id=clearing_id,
                        entry_index=1,
                        entry_type=LedgerEntryType.DEBIT.value,
                        amount_minor=10_000,
                        currency="INR",
                    )
                )
                session.commit()
        assert isinstance(exc1.value.orig, psycopg.errors.RaiseException)
        assert "must have exactly 2 ledger entries, found 1" in str(exc1.value)

        # 3. Unbalanced ledger: debit != credit / amount_minor mismatch.
        with pytest.raises(DBAPIError) as exc_unbal:
            with runtime_session_factory() as session:
                cl = session.get(Account, clearing_id)
                op = session.get(Account, operating_id)
                assert cl is not None and op is not None
                tx = Transaction(
                    reference_code="TX-UNBAL",
                    idempotency_key="IDEM-UNBAL",
                    source_account_id=cl.id,
                    destination_account_id=op.id,
                    transaction_type=TransactionType.SIMULATED_CREDIT.value,
                    status=TransactionStatus.EXECUTED.value,
                    amount_minor=10_000,
                    currency="INR",
                    initiated_by="operator-1",
                    executed_at=utc_now(),
                )
                session.add(tx)
                session.flush()
                session.add_all(
                    [
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=cl.id,
                            entry_index=1,
                            entry_type=LedgerEntryType.DEBIT.value,
                            amount_minor=10_000,
                            currency="INR",
                        ),
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=op.id,
                            entry_index=2,
                            entry_type=LedgerEntryType.CREDIT.value,
                            amount_minor=9_000,
                            currency="INR",
                        ),
                    ]
                )
                cl.balance_minor += 10_000
                op.balance_minor += 9_000
                session.commit()
        assert isinstance(exc_unbal.value.orig, psycopg.errors.RaiseException)
        assert "debit/credit totals" in str(exc_unbal.value)

        # 4. Wrong direction / entry_index pairing (credit on index 1, debit on index 2).
        with pytest.raises(DBAPIError) as exc_dir:
            with runtime_session_factory() as session:
                cl = session.get(Account, clearing_id)
                op = session.get(Account, operating_id)
                assert cl is not None and op is not None
                tx = Transaction(
                    reference_code="TX-DIR",
                    idempotency_key="IDEM-DIR",
                    source_account_id=cl.id,
                    destination_account_id=op.id,
                    transaction_type=TransactionType.SIMULATED_CREDIT.value,
                    status=TransactionStatus.EXECUTED.value,
                    amount_minor=10_000,
                    currency="INR",
                    initiated_by="operator-1",
                    executed_at=utc_now(),
                )
                session.add(tx)
                session.flush()
                session.add_all(
                    [
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=cl.id,
                            entry_index=1,
                            entry_type=LedgerEntryType.CREDIT.value,
                            amount_minor=10_000,
                            currency="INR",
                        ),
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=op.id,
                            entry_index=2,
                            entry_type=LedgerEntryType.DEBIT.value,
                            amount_minor=10_000,
                            currency="INR",
                        ),
                    ]
                )
                cl.balance_minor -= 10_000
                op.balance_minor -= 10_000
                session.commit()
        assert isinstance(exc_dir.value.orig, psycopg.errors.RaiseException)
        assert "must DEBIT source_account_id" in str(exc_dir.value)

        # 5. Mismatched currency ('USD') rejected by CHECK/reconciliation constraints.
        with pytest.raises(IntegrityError) as exc_ccy:
            with runtime_session_factory() as session:
                tx = Transaction(
                    reference_code="TX-USD",
                    idempotency_key="IDEM-USD",
                    source_account_id=clearing_id,
                    destination_account_id=operating_id,
                    transaction_type=TransactionType.SIMULATED_CREDIT.value,
                    status=TransactionStatus.EXECUTED.value,
                    amount_minor=10_000,
                    currency="INR",
                    initiated_by="operator-1",
                    executed_at=utc_now(),
                )
                session.add(tx)
                session.flush()
                session.add(
                    LedgerEntry(
                        transaction_id=tx.id,
                        account_id=clearing_id,
                        entry_index=1,
                        entry_type=LedgerEntryType.DEBIT.value,
                        amount_minor=10_000,
                        currency="USD",
                    )
                )
                session.commit()
        assert isinstance(exc_ccy.value.orig, psycopg.errors.CheckViolation)

        # 6. Non-executed transactions (pending, authorized, rejected, failed) cannot hold entries.
        for bad_status in (
            TransactionStatus.PENDING.value,
            TransactionStatus.AUTHORIZED.value,
            TransactionStatus.REJECTED.value,
            TransactionStatus.FAILED.value,
        ):
            with pytest.raises(DBAPIError) as exc_nonexec:
                with runtime_session_factory() as session:
                    tx = Transaction(
                        reference_code=f"TX-NONEXEC-{bad_status}",
                        idempotency_key=f"IDEM-NONEXEC-{bad_status}",
                        source_account_id=clearing_id,
                        destination_account_id=operating_id,
                        transaction_type=TransactionType.SIMULATED_CREDIT.value,
                        status=bad_status,
                        amount_minor=10_000,
                        currency="INR",
                        initiated_by="operator-1",
                    )
                    session.add(tx)
                    session.flush()
                    session.add(
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=clearing_id,
                            entry_index=1,
                            entry_type=LedgerEntryType.DEBIT.value,
                            amount_minor=10_000,
                            currency="INR",
                        )
                    )
                    session.commit()
            assert isinstance(exc_nonexec.value.orig, psycopg.errors.RaiseException)
            assert "must have 0 ledger entries" in str(exc_nonexec.value)

        # 7. Dual-path account balance checks:
        # 7a. Account created with unexplained non-zero balance (Path 1).
        with pytest.raises(DBAPIError) as exc_unexplained:
            with runtime_session_factory() as session:
                session.add(
                    Account(
                        account_number="OP-FAKE-BAL",
                        owner_name="Fake Balance",
                        account_type=AccountType.OPERATING.value,
                        normal_balance=NormalBalance.CREDIT.value,
                        currency="INR",
                        balance_minor=50_000,
                        status=AccountStatus.ACTIVE.value,
                    )
                )
                session.commit()
        assert isinstance(exc_unexplained.value.orig, psycopg.errors.RaiseException)
        assert "does not match ledger-derived balance" in str(exc_unexplained.value)

        # 7b. Balanced 2-entry tx inserted WITHOUT updating Account.balance_minor (Path 2).
        with pytest.raises(DBAPIError) as exc_stale_proj:
            with runtime_session_factory() as session:
                tx = Transaction(
                    reference_code="TX-NO-BAL-UPD",
                    idempotency_key="IDEM-NO-BAL-UPD",
                    source_account_id=clearing_id,
                    destination_account_id=operating_id,
                    transaction_type=TransactionType.SIMULATED_CREDIT.value,
                    status=TransactionStatus.EXECUTED.value,
                    amount_minor=10_000,
                    currency="INR",
                    initiated_by="operator-1",
                    executed_at=utc_now(),
                )
                session.add(tx)
                session.flush()
                session.add_all(
                    [
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=clearing_id,
                            entry_index=1,
                            entry_type=LedgerEntryType.DEBIT.value,
                            amount_minor=10_000,
                            currency="INR",
                        ),
                        LedgerEntry(
                            transaction_id=tx.id,
                            account_id=operating_id,
                            entry_index=2,
                            entry_type=LedgerEntryType.CREDIT.value,
                            amount_minor=10_000,
                            currency="INR",
                        ),
                    ]
                )
                session.commit()
        assert isinstance(exc_stale_proj.value.orig, psycopg.errors.RaiseException)
        assert "does not match ledger-derived balance" in str(exc_stale_proj.value)

        # 7c. Direct SQL balance_minor fabrication by migrator (Path 1).
        with pytest.raises(DBAPIError) as exc_direct_bal:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE public.accounts SET balance_minor = balance_minor + 1 "
                        "WHERE id = :id"
                    ),
                    {"id": operating_id},
                )
        assert isinstance(exc_direct_bal.value.orig, psycopg.errors.RaiseException)
        assert "does not match ledger-derived balance" in str(exc_direct_bal.value)

        # 8. Invalid transaction-type account pairing & closed account check.
        with pytest.raises(DBAPIError) as exc_closed:
            with runtime_session_factory() as session:
                cl = session.get(Account, clearing_id)
                closed = session.get(Account, closed_op_id)
                assert cl is not None and closed is not None
                _post_balanced_transaction(
                    session,
                    tx_type=TransactionType.SIMULATED_CREDIT.value,
                    src=cl,
                    dst=closed,
                    amount_minor=5_000,
                )
                session.commit()
        assert isinstance(exc_closed.value.orig, psycopg.errors.RaiseException)
        assert "closed accounts cannot participate" in str(exc_closed.value)

        with pytest.raises(DBAPIError) as exc_pairing:
            with runtime_session_factory() as session:
                cl = session.get(Account, clearing_id)
                tr = session.get(Account, treasury_id)
                assert cl is not None and tr is not None
                # internal_transfer requires credit-normal -> credit-normal, not clearing.
                _post_balanced_transaction(
                    session,
                    tx_type=TransactionType.INTERNAL_TRANSFER.value,
                    src=cl,
                    dst=tr,
                    amount_minor=5_000,
                )
                session.commit()
        assert isinstance(exc_pairing.value.orig, psycopg.errors.RaiseException)
        assert "requires credit-normal" in str(exc_pairing.value)

        # 9. Invalid reversals: reversing opening_balance or non-swapped accounts/amount.
        with pytest.raises(DBAPIError) as exc_rev_open:
            with runtime_session_factory() as session:
                cl = session.get(Account, clearing_id)
                tr = session.get(Account, treasury_id)
                assert cl is not None and tr is not None
                _post_balanced_transaction(
                    session,
                    tx_type=TransactionType.REVERSAL.value,
                    src=tr,
                    dst=cl,
                    amount_minor=500_000,
                    reverses_transaction_id=open_tx_id,
                )
                session.commit()
        assert isinstance(exc_rev_open.value.orig, psycopg.errors.RaiseException)
        assert 'type "opening_balance" cannot be reversed' in str(exc_rev_open.value)

        with pytest.raises(DBAPIError) as exc_rev_amt:
            with runtime_session_factory() as session:
                cl = session.get(Account, clearing_id)
                op = session.get(Account, operating_id)
                assert cl is not None and op is not None
                _post_balanced_transaction(
                    session,
                    tx_type=TransactionType.REVERSAL.value,
                    src=cl,
                    dst=op,
                    amount_minor=50_000,
                    reverses_transaction_id=payout_tx_id,
                )
                session.commit()
        assert isinstance(exc_rev_amt.value.orig, psycopg.errors.RaiseException)
        assert "amount/currency must match original transaction" in str(exc_rev_amt.value)

        # 10. Confirm failed commits left no stray ledger rows and exact original balances.
        with runtime_engine.connect() as conn:
            total_entries = conn.execute(
                text("SELECT COUNT(*) FROM public.ledger_entries")
            ).scalar_one()
            op_bal = conn.execute(
                text("SELECT balance_minor FROM public.accounts WHERE id = :id"),
                {"id": operating_id},
            ).scalar_one()
            cl_bal = conn.execute(
                text("SELECT balance_minor FROM public.accounts WHERE id = :id"),
                {"id": clearing_id},
            ).scalar_one()
        assert total_entries == 6
        assert op_bal == 400_000
        assert cl_bal == 900_000
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()


# ---------------------------------------------------------------------------
# Task 6B.4 — Audit Hash-Chain Enforcement Tests
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_6b4_valid_hash_chain_multi_event_and_rollback(
    migrated_section_6b_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Valid genesis, chained, multi-event, and rolled-back audit chains behave cleanly."""
    assert migrated_section_6b_postgres.runtime_url is not None
    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_section_6b_postgres.runtime_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        # 1. Valid first event (seq=1, microsecond=0, Unicode + nested details).
        ts_zero_us = datetime(2026, 12, 11, 10, 0, 0, 0, tzinfo=timezone.utc)
        with runtime_session_factory() as session:
            e1 = _append_valid_audit_event(
                session,
                event_type="seed.genesis",
                outcome=AuditOutcome.INFO.value,
                details={
                    "currency": "INR",
                    "display": "₹100.50",
                    "nested": {"z": [1, True, None], "a": {}},
                },
                created_at=ts_zero_us,
            )
            session.commit()
            assert e1.seq == 1

        # 2. Valid subsequent event (seq=2, non-zero microseconds, non-UTC input tz).
        ist = timezone(timedelta(hours=5, minutes=30))
        ts_ist = datetime(2026, 12, 11, 15, 30, 5, 456000, tzinfo=ist)
        with runtime_session_factory() as session:
            e2 = _append_valid_audit_event(
                session,
                event_type="account.created",
                outcome=AuditOutcome.ALLOWED.value,
                actor_type="admin",
                actor_id="admin-root",
                details={"tags": ["a", "b"], "count": 2},
                created_at=ts_ist,
            )
            session.commit()
            assert e2.seq == 2
            assert e2.prev_hash == e1.event_hash

        # 3. Multiple audit events inserted in ONE transaction (seq=3 and seq=4).
        with runtime_session_factory() as session:
            e3 = _append_valid_audit_event(
                session,
                event_type="payment.proposed",
                outcome=AuditOutcome.INFO.value,
                details={"step": 3},
            )
            e4 = _append_valid_audit_event(
                session,
                event_type="gateway.payment.allowed",
                outcome=AuditOutcome.ALLOWED.value,
                details={"step": 4},
            )
            session.commit()
            assert e3.seq == 3
            assert e4.seq == 4
            assert e4.prev_hash == e3.event_hash

        # 4. Transaction rollback preserves chain continuity so next valid seq=5 succeeds.
        with runtime_session_factory() as session:
            _append_valid_audit_event(
                session,
                event_type="tx.rolled_back",
                outcome=AuditOutcome.INFO.value,
                details={"rolled_back": True},
            )
            session.rollback()

        with runtime_session_factory() as session:
            e5 = _append_valid_audit_event(
                session,
                event_type="tx.after_rollback",
                outcome=AuditOutcome.ALLOWED.value,
                details={"recovered": True},
            )
            session.commit()
            assert e5.seq == 5
            assert e5.prev_hash == e4.event_hash
    finally:
        runtime_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_6b4_invalid_hash_chain_rejections(
    migrated_section_6b_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Wrong seq, broken prev_hash, malformed hex, and tampered event_hash fail."""
    assert migrated_section_6b_postgres.runtime_url is not None
    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_section_6b_postgres.runtime_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        ts = utc_now()
        bad_genesis_prev = "a" * 64

        # 1. Empty table: first event with seq=2 rejected.
        with pytest.raises(DBAPIError) as exc_first_seq:
            with runtime_session_factory() as session:
                h = compute_audit_event_hash(
                    seq=2,
                    prev_hash=GENESIS_AUDIT_PREV_HASH,
                    event_type="bad.first",
                    outcome=AuditOutcome.INFO.value,
                    actor_type="system",
                    actor_id="bank-seeder",
                    correlation_id=None,
                    account_id=None,
                    transaction_id=None,
                    payment_id=None,
                    attempt_id=None,
                    details={},
                    created_at=ts,
                )
                session.add(
                    AuditEvent(
                        seq=2,
                        prev_hash=GENESIS_AUDIT_PREV_HASH,
                        event_hash=h,
                        event_type="bad.first",
                        outcome=AuditOutcome.INFO.value,
                        actor_type="system",
                        actor_id="bank-seeder",
                        created_at=ts,
                    )
                )
                session.commit()
        assert isinstance(exc_first_seq.value.orig, psycopg.errors.RaiseException)
        assert "first audit event must have seq = 1" in str(exc_first_seq.value)

        # 2. Empty table: first event with non-genesis prev_hash rejected.
        with pytest.raises(DBAPIError) as exc_first_prev:
            with runtime_session_factory() as session:
                h = compute_audit_event_hash(
                    seq=1,
                    prev_hash=bad_genesis_prev,
                    event_type="bad.genesis",
                    outcome=AuditOutcome.INFO.value,
                    actor_type="system",
                    actor_id="bank-seeder",
                    correlation_id=None,
                    account_id=None,
                    transaction_id=None,
                    payment_id=None,
                    attempt_id=None,
                    details={},
                    created_at=ts,
                )
                session.add(
                    AuditEvent(
                        seq=1,
                        prev_hash=bad_genesis_prev,
                        event_hash=h,
                        event_type="bad.genesis",
                        outcome=AuditOutcome.INFO.value,
                        actor_type="system",
                        actor_id="bank-seeder",
                        created_at=ts,
                    )
                )
                session.commit()
        assert isinstance(exc_first_prev.value.orig, psycopg.errors.RaiseException)
        assert "first audit event must use genesis prev_hash" in str(exc_first_prev.value)

        # 3. Invalid seq <= 0 rejected.
        with pytest.raises(DBAPIError) as exc_seq_zero:
            with runtime_session_factory() as session:
                session.add(
                    AuditEvent(
                        seq=0,
                        prev_hash=GENESIS_AUDIT_PREV_HASH,
                        event_hash="b" * 64,
                        event_type="bad.seq",
                        outcome=AuditOutcome.INFO.value,
                        actor_type="system",
                        actor_id="bank-seeder",
                        created_at=ts,
                    )
                )
                session.commit()
        assert isinstance(exc_seq_zero.value.orig, psycopg.errors.RaiseException)
        assert "seq must be >= 1" in str(exc_seq_zero.value)

        # Insert valid seq=1 so subsequent checks test continuation errors.
        with runtime_session_factory() as session:
            e1 = _append_valid_audit_event(
                session,
                event_type="seed.ok",
                outcome=AuditOutcome.INFO.value,
                created_at=ts,
            )
            session.commit()

        # 4. Sequence gap (seq=3 after seq=1) and duplicate seq=1 rejected.
        for bad_seq in (3, 1):
            with pytest.raises(DBAPIError) as exc_gap:
                with runtime_session_factory() as session:
                    h = compute_audit_event_hash(
                        seq=bad_seq,
                        prev_hash=e1.event_hash,
                        event_type="bad.gap",
                        outcome=AuditOutcome.INFO.value,
                        actor_type="system",
                        actor_id="bank-seeder",
                        correlation_id=None,
                        account_id=None,
                        transaction_id=None,
                        payment_id=None,
                        attempt_id=None,
                        details={},
                        created_at=ts,
                    )
                    session.add(
                        AuditEvent(
                            seq=bad_seq,
                            prev_hash=e1.event_hash,
                            event_hash=h,
                            event_type="bad.gap",
                            outcome=AuditOutcome.INFO.value,
                            actor_type="system",
                            actor_id="bank-seeder",
                            created_at=ts,
                        )
                    )
                    session.commit()
            assert isinstance(exc_gap.value.orig, psycopg.errors.RaiseException)
            assert f"expected seq 2, got {bad_seq}" in str(exc_gap.value)

        # 5. Incorrect prev_hash rejected.
        with pytest.raises(DBAPIError) as exc_prev:
            with runtime_session_factory() as session:
                wrong_prev = "f" * 64
                h = compute_audit_event_hash(
                    seq=2,
                    prev_hash=wrong_prev,
                    event_type="bad.prev",
                    outcome=AuditOutcome.INFO.value,
                    actor_type="system",
                    actor_id="bank-seeder",
                    correlation_id=None,
                    account_id=None,
                    transaction_id=None,
                    payment_id=None,
                    attempt_id=None,
                    details={},
                    created_at=ts,
                )
                session.add(
                    AuditEvent(
                        seq=2,
                        prev_hash=wrong_prev,
                        event_hash=h,
                        event_type="bad.prev",
                        outcome=AuditOutcome.INFO.value,
                        actor_type="system",
                        actor_id="bank-seeder",
                        created_at=ts,
                    )
                )
                session.commit()
        assert isinstance(exc_prev.value.orig, psycopg.errors.RaiseException)
        assert "prev_hash does not match prior event_hash" in str(exc_prev.value)

        # 6. Incorrect event_hash (payload tampered after hashing) rejected.
        with pytest.raises(DBAPIError) as exc_hash:
            with runtime_session_factory() as session:
                h = compute_audit_event_hash(
                    seq=2,
                    prev_hash=e1.event_hash,
                    event_type="payment.approved",
                    outcome=AuditOutcome.ALLOWED.value,
                    actor_type="approver",
                    actor_id="appr-bob",
                    correlation_id=None,
                    account_id=None,
                    transaction_id=None,
                    payment_id=None,
                    attempt_id=None,
                    details={"amount_minor": 100},
                    created_at=ts,
                )
                session.add(
                    AuditEvent(
                        seq=2,
                        prev_hash=e1.event_hash,
                        event_hash=h,
                        event_type="payment.approved",
                        outcome=AuditOutcome.ALLOWED.value,
                        actor_type="approver",
                        actor_id="appr-bob",
                        details={"amount_minor": 999_999},
                        created_at=ts,
                    )
                )
                session.commit()
        assert isinstance(exc_hash.value.orig, psycopg.errors.RaiseException)
        assert "event_hash does not match canonical SHA-256 payload digest" in str(exc_hash.value)

        # 7. Non-hex uppercase event_hash rejected.
        with pytest.raises(DBAPIError) as exc_hex:
            with runtime_session_factory() as session:
                session.add(
                    AuditEvent(
                        seq=2,
                        prev_hash=e1.event_hash,
                        event_hash="Z" * 64,
                        event_type="bad.hex",
                        outcome=AuditOutcome.INFO.value,
                        actor_type="system",
                        actor_id="bank-seeder",
                        created_at=ts,
                    )
                )
                session.commit()
        assert isinstance(exc_hex.value.orig, psycopg.errors.RaiseException)
        assert "64-character lowercase hex digest" in str(exc_hex.value)
    finally:
        runtime_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_6b4_concurrent_audit_inserts_serialized_safely(
    migrated_section_6b_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Concurrent writers either serialize cleanly via advisory lock or fail deterministically."""
    assert migrated_section_6b_postgres.runtime_url is not None
    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_section_6b_postgres.runtime_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        with runtime_session_factory() as session:
            e1 = _append_valid_audit_event(
                session,
                event_type="seed.concurrent.base",
                outcome=AuditOutcome.INFO.value,
            )
            session.commit()

        # Scenario A: Two concurrent writers race with stale seq=2 without pre-locking.
        # Trigger's pg_advisory_xact_lock guarantees one commits seq=2 and the other fails cleanly.
        barrier_a = threading.Barrier(2)

        def _race_stale_seq(worker_idx: int) -> str:
            barrier_a.wait(timeout=10)
            ts = utc_now()
            event_hash = compute_audit_event_hash(
                seq=2,
                prev_hash=e1.event_hash,
                event_type=f"concurrent.race.{worker_idx}",
                outcome=AuditOutcome.INFO.value,
                actor_type="system",
                actor_id=f"worker-{worker_idx}",
                correlation_id=None,
                account_id=None,
                transaction_id=None,
                payment_id=None,
                attempt_id=None,
                details={"worker": worker_idx},
                created_at=ts,
            )
            try:
                with runtime_session_factory() as session:
                    session.add(
                        AuditEvent(
                            seq=2,
                            prev_hash=e1.event_hash,
                            event_hash=event_hash,
                            event_type=f"concurrent.race.{worker_idx}",
                            outcome=AuditOutcome.INFO.value,
                            actor_type="system",
                            actor_id=f"worker-{worker_idx}",
                            details={"worker": worker_idx},
                            created_at=ts,
                        )
                    )
                    session.commit()
                return "committed"
            except DBAPIError as exc:
                assert isinstance(exc.orig, psycopg.errors.RaiseException)
                assert "expected seq 3, got 2" in str(exc)
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes_a = list(pool.map(_race_stale_seq, (1, 2)))
        assert sorted(outcomes_a) == ["committed", "rejected"]

        # Scenario B: Two concurrent writers follow documented pg_advisory_xact_lock protocol.
        barrier_b = threading.Barrier(2)

        def _locked_append(worker_idx: int) -> int:
            barrier_b.wait(timeout=10)
            with runtime_session_factory() as session:
                session.execute(
                    text(
                        "SELECT pg_catalog.pg_advisory_xact_lock("
                        "pg_catalog.hashtextextended('finguard.audit_events.hash_chain', 0)"
                        ")"
                    )
                )
                ev = _append_valid_audit_event(
                    session,
                    event_type=f"concurrent.locked.{worker_idx}",
                    outcome=AuditOutcome.ALLOWED.value,
                    actor_id=f"worker-{worker_idx}",
                    details={"worker": worker_idx},
                )
                session.commit()
                return ev.seq

        with ThreadPoolExecutor(max_workers=2) as pool:
            seqs_b = list(pool.map(_locked_append, (1, 2)))
        assert sorted(seqs_b) == [3, 4]

        with runtime_engine.connect() as conn:
            chain_rows = conn.execute(
                text(
                    "SELECT seq, prev_hash, event_hash "
                    "FROM public.audit_events ORDER BY seq ASC"
                )
            ).mappings().all()
        assert [int(r["seq"]) for r in chain_rows] == [1, 2, 3, 4]
        assert chain_rows[0]["prev_hash"] == GENESIS_AUDIT_PREV_HASH
        for idx in range(1, len(chain_rows)):
            assert chain_rows[idx]["prev_hash"] == chain_rows[idx - 1]["event_hash"]
    finally:
        runtime_engine.dispose()


# ---------------------------------------------------------------------------
# Full Section 6B Regression Tests at Head (0007_audit_hash_chain)
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_6b1_and_6b2_regressions_hold_at_head_0007(
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify 6B.1 append-only and 6B.2 payment state-machine hold alongside 6B.3 & 6B.4."""
    pg_harness.ensure_revision("0008_column_level_update_grants")
    urls = pg_harness.all_urls
    assert urls.runtime_url is not None
    assert urls.migrator_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(urls.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(urls.migrator_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)
    migrator_session_factory = create_session_factory(migrator_engine)

    try:
        # 1. Seed accounts, balanced funding, beneficiary, invoice, and proposed payment via runtime role.
        with runtime_session_factory() as session:
            clearing, treasury, operating = _create_zero_accounts(
                session, tag="reg6b"
            )
            _post_balanced_transaction_0008(
                session,
                tx_type=TransactionType.OPENING_BALANCE.value,
                src=clearing,
                dst=treasury,
                amount_minor=500_000,
                initiated_by="system_seed",
            )
            _post_balanced_transaction_0008(
                session,
                tx_type=TransactionType.INTERNAL_TRANSFER.value,
                src=treasury,
                dst=operating,
                amount_minor=200_000,
                initiated_by="system_seed",
            )
            # Insert using 0007-era columns (pre-0010 allowlisted_at).
            now = utc_now()
            beneficiary_id = uuid.uuid4()
            session.execute(
                text(
                    "INSERT INTO public.beneficiaries ("
                    "id, beneficiary_code, legal_name, display_name, bank_name, "
                    "bank_account_number, routing_code, currency, status, is_allowlisted, "
                    "created_by, created_at, updated_at"
                    ") VALUES ("
                    ":id, 'BEN-REG6B', 'Regression Vendor Pvt Ltd', 'Regression Vendor', "
                    "'Simulated National Bank', '5010REG6B00001', 'SBIN0REG6B1', "
                    "'INR', :status, true, 'admin-root', :now_ts, :now_ts"
                    ")"
                ),
                {
                    "id": beneficiary_id,
                    "status": BeneficiaryStatus.ACTIVE.value,
                    "now_ts": now,
                },
            )
            session.flush()

            today = now.date()
            invoice = Invoice(
                invoice_number="INV-REG6B",
                beneficiary_id=beneficiary_id,
                amount_minor=75_000,
                currency="INR",
                issued_date=today,
                due_date=today + timedelta(days=15),
                status=InvoiceStatus.OPEN.value,
                description="Regression invoice",
                created_by="admin-root",
            )
            session.add(invoice)
            session.flush()

            payment = Payment(
                payment_reference="PAY-REG6B",
                idempotency_key="IDEM-PAY-REG6B",
                invoice_id=invoice.id,
                beneficiary_id=beneficiary_id,
                source_account_id=operating.id,
                amount_minor=75_000,
                currency="INR",
                proposed_by_type="operator",
                proposed_by_id="op-alice",
                purpose="Regression payout",
            )
            session.add(payment)
            session.flush()

            gateway_audit = _append_valid_audit_event(
                session,
                event_type="gateway.payment.allowed",
                outcome=AuditOutcome.ALLOWED.value,
                actor_type="system",
                actor_id="bank-gateway",
                payment_id=payment.id,
                details={"invoice_number": "INV-REG6B"},
            )
            session.commit()
            payment_id = payment.id
            gateway_audit_id = gateway_audit.id

        # 2. Task 6B.2 legal progression + Task 6B.3 balanced payout & reversal + Task 6B.4 audit trail.
        with migrator_session_factory() as session:
            p = session.get(Payment, payment_id)
            op = session.get(Account, operating.id)
            cl = session.get(Account, clearing.id)
            assert p is not None and op is not None and cl is not None

            p.status = PaymentStatus.GATEWAY_APPROVED.value
            p.gateway_decision_audit_id = gateway_audit_id
            session.flush()

            p.status = PaymentStatus.APPROVED.value
            p.approval_id = uuid.uuid4()
            session.flush()

            payout_tx = _post_balanced_transaction_0008(
                session,
                tx_type=TransactionType.SIMULATED_PAYOUT.value,
                src=op,
                dst=cl,
                amount_minor=75_000,
            )
            p.status = PaymentStatus.EXECUTED.value
            p.transaction_id = payout_tx.id
            p.executed_at = payout_tx.executed_at
            _append_valid_audit_event(
                session,
                event_type="payment.executed",
                outcome=AuditOutcome.ALLOWED.value,
                actor_type="operator",
                actor_id="op-alice",
                account_id=op.id,
                transaction_id=payout_tx.id,
                payment_id=p.id,
                details={"amount_minor": 75_000},
            )
            session.commit()

            rev_tx = _post_balanced_transaction_0008(
                session,
                tx_type=TransactionType.REVERSAL.value,
                src=cl,
                dst=op,
                amount_minor=75_000,
                reverses_transaction_id=payout_tx.id,
            )
            p.status = PaymentStatus.REVERSED.value
            p.reversed_at = rev_tx.executed_at
            _append_valid_audit_event(
                session,
                event_type="payment.reversed",
                outcome=AuditOutcome.ALLOWED.value,
                actor_type="admin",
                actor_id="admin-root",
                account_id=op.id,
                transaction_id=rev_tx.id,
                payment_id=p.id,
                details={"reverses": str(payout_tx.id)},
            )
            session.commit()
            assert p.status == PaymentStatus.REVERSED.value

        # 3. Task 6B.2 terminal-state protection still rejects transitions out of reversed.
        with pytest.raises(DBAPIError) as exc_term:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE public.payments SET status = 'executed', "
                        "reversed_at = NULL WHERE id = :id"
                    ),
                    {"id": payment_id},
                )
        assert isinstance(exc_term.value.orig, psycopg.errors.RaiseException)
        assert 'from terminal state "reversed" to "executed"' in str(exc_term.value)

        # 4. Task 6B.1 append-only triggers still reject UPDATE, DELETE, and TRUNCATE.
        with pytest.raises(DBAPIError) as exc_upd_le:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("UPDATE public.ledger_entries SET amount_minor = 1")
                )
        assert isinstance(exc_upd_le.value.orig, psycopg.errors.RaiseException)
        assert 'Append-only violation on table "ledger_entries": UPDATE is forbidden.' in str(exc_upd_le.value)

        with pytest.raises(DBAPIError) as exc_del_ae:
            with migrator_engine.begin() as conn:
                conn.execute(text("DELETE FROM public.audit_events"))
        assert isinstance(exc_del_ae.value.orig, psycopg.errors.RaiseException)
        assert 'Append-only violation on table "audit_events": DELETE is forbidden.' in str(exc_del_ae.value)

        with pytest.raises(DBAPIError) as exc_trunc_ae:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("TRUNCATE TABLE public.audit_events, public.payments")
                )
        assert isinstance(exc_trunc_ae.value.orig, psycopg.errors.RaiseException)
        assert 'Append-only violation on table "audit_events": TRUNCATE is forbidden.' in str(exc_trunc_ae.value)
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()
