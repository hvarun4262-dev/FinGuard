"""Live PostgreSQL tests for database-level append-only trigger enforcement.

Verifies ADR 0005 / Task 6B.1 protections on ``ledger_entries`` and
``audit_events`` against the isolated disposable ``finguard_bank_test`` database:
- Legitimate ``INSERT`` operations remain permitted (tested via runtime role).
- ``UPDATE``, ``DELETE``, and ``TRUNCATE`` are blocked by PostgreSQL triggers
  even for the table owner (``finguard_migrator``) with deterministic errors.
- Migration ``0004_append_only_triggers`` upgrade/downgrade manages only the
  append-only triggers and functions without altering schemas or data.
"""

from collections.abc import Generator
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
    LedgerEntry,
    LedgerEntryType,
    NormalBalance,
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

EXPECTED_TRIGGERS = {
    "trg_ledger_entries_block_update_delete",
    "trg_ledger_entries_block_truncate",
    "trg_audit_events_block_update_delete",
    "trg_audit_events_block_truncate",
}
EXPECTED_FUNCTIONS = {
    "fn_ledger_entries_append_only",
    "fn_audit_events_append_only",
}


@pytest.fixture
def migrated_append_only_postgres(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> Generator[IsolatedPostgresTestUrls, None, None]:
    """Migrate isolated ``finguard_bank_test`` to 0004 and reset to base."""
    assert postgres_test_migrator_url
    config = Config(str(ALEMBIC_INI_PATH))
    command.upgrade(config, "0004_append_only_triggers")
    try:
        yield postgres_test_all_urls
    finally:
        command.downgrade(config, "base")


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=(
        "Requires live PostgreSQL admin, migrator, and runtime URLs for "
        "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
    ),
)
def test_postgres_0004_creates_and_downgrades_only_append_only_objects(
    migrated_append_only_postgres: IsolatedPostgresTestUrls,
) -> None:
    """0004 creates expected triggers/functions and downgrade removes only those objects."""
    assert migrated_append_only_postgres.migrator_url is not None
    config = Config(str(ALEMBIC_INI_PATH))
    engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_append_only_postgres.migrator_url))
    )
    try:
        with engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0004_append_only_triggers"

            triggers = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE NOT tgisinternal "
                        "AND tgrelid IN ('public.ledger_entries'::regclass, "
                        "'public.audit_events'::regclass)"
                    )
                ).scalars().all()
            )
            functions = set(
                conn.execute(
                    text(
                        "SELECT proname FROM pg_proc "
                        "WHERE pronamespace = 'public'::regnamespace "
                        "AND proname = ANY(:names)"
                    ),
                    {"names": list(EXPECTED_FUNCTIONS)},
                ).scalars().all()
            )
            assert EXPECTED_TRIGGERS.issubset(triggers)
            assert functions == EXPECTED_FUNCTIONS

        command.downgrade(config, "0003_tx_reversal_lookup_index")
        with engine.connect() as conn:
            revision_after = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision_after == "0003_tx_reversal_lookup_index"

            triggers_after = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE NOT tgisinternal "
                        "AND tgrelid IN ('public.ledger_entries'::regclass, "
                        "'public.audit_events'::regclass)"
                    )
                ).scalars().all()
            )
            functions_after = set(
                conn.execute(
                    text(
                        "SELECT proname FROM pg_proc "
                        "WHERE pronamespace = 'public'::regnamespace "
                        "AND proname = ANY(:names)"
                    ),
                    {"names": list(EXPECTED_FUNCTIONS)},
                ).scalars().all()
            )
            tables_after = set(
                conn.execute(
                    text(
                        "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                    )
                ).scalars().all()
            )
            assert triggers_after == set()
            assert functions_after == set()
            assert {"ledger_entries", "audit_events"}.issubset(tables_after)
    finally:
        engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=(
        "Requires live PostgreSQL admin, migrator, and runtime URLs for "
        "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
    ),
)
def test_postgres_ledger_entries_append_only_enforcement(
    migrated_append_only_postgres: IsolatedPostgresTestUrls,
) -> None:
    """ledger_entries permits INSERT and blocks UPDATE/DELETE/TRUNCATE via triggers."""
    assert migrated_append_only_postgres.runtime_url is not None
    assert migrated_append_only_postgres.migrator_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_append_only_postgres.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_append_only_postgres.migrator_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        # 1. Valid INSERT via runtime role succeeds.
        entry_id = uuid.uuid4()
        with runtime_session_factory() as session:
            src = Account(
                account_number="CL-APPEND-001",
                owner_name="Clearing Reserve",
                account_type=AccountType.CLEARING.value,
                normal_balance=NormalBalance.DEBIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            dst = Account(
                account_number="OP-APPEND-001",
                owner_name="Operating Deposit",
                account_type=AccountType.OPERATING.value,
                normal_balance=NormalBalance.CREDIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            session.add_all([src, dst])
            session.flush()

            tx = Transaction(
                reference_code="TX-APPEND-001",
                idempotency_key="IDEM-APPEND-001",
                source_account_id=src.id,
                destination_account_id=dst.id,
                transaction_type=TransactionType.SIMULATED_CREDIT.value,
                status=TransactionStatus.EXECUTED.value,
                amount_minor=50_000,
                currency="INR",
                initiated_by="system_seed",
                executed_at=utc_now(),
            )
            session.add(tx)
            session.flush()

            entry = LedgerEntry(
                id=entry_id,
                transaction_id=tx.id,
                account_id=src.id,
                entry_index=1,
                entry_type=LedgerEntryType.DEBIT.value,
                amount_minor=50_000,
                currency="INR",
            )
            session.add(entry)
            session.commit()

        # 2. Test trigger enforcement as table owner (finguard_migrator) so SQL
        #    privileges do not mask the trigger error.
        with pytest.raises(DBAPIError) as update_exc:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE public.ledger_entries "
                        "SET amount_minor = 999999 WHERE id = :id"
                    ),
                    {"id": entry_id},
                )
        assert isinstance(update_exc.value.orig, psycopg.errors.RaiseException)
        assert (
            'Append-only violation on table "ledger_entries": UPDATE is forbidden.'
            in str(update_exc.value)
        )

        with pytest.raises(DBAPIError) as delete_exc:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("DELETE FROM public.ledger_entries WHERE id = :id"),
                    {"id": entry_id},
                )
        assert isinstance(delete_exc.value.orig, psycopg.errors.RaiseException)
        assert (
            'Append-only violation on table "ledger_entries": DELETE is forbidden.'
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

        # 3. Verify original row remains completely intact.
        with runtime_engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT amount_minor, entry_type "
                    "FROM public.ledger_entries WHERE id = :id"
                ),
                {"id": entry_id},
            ).mappings().one()
        assert row["amount_minor"] == 50_000
        assert row["entry_type"] == LedgerEntryType.DEBIT.value
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=(
        "Requires live PostgreSQL admin, migrator, and runtime URLs for "
        "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
    ),
)
def test_postgres_audit_events_append_only_enforcement(
    migrated_append_only_postgres: IsolatedPostgresTestUrls,
) -> None:
    """audit_events permits INSERT and blocks UPDATE/DELETE/TRUNCATE via triggers."""
    assert migrated_append_only_postgres.runtime_url is not None
    assert migrated_append_only_postgres.migrator_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_append_only_postgres.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_append_only_postgres.migrator_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        # 1. Valid INSERT via runtime role succeeds.
        event_id = uuid.uuid4()
        created_at = utc_now()
        event_hash = compute_audit_event_hash(
            seq=1,
            prev_hash=GENESIS_AUDIT_PREV_HASH,
            event_type="seed.append_only.check",
            outcome=AuditOutcome.INFO.value,
            actor_type="system",
            actor_id="bank-seeder",
            correlation_id="corr-append-1",
            account_id=None,
            transaction_id=None,
            payment_id=None,
            attempt_id=None,
            details={"check": "ok"},
            created_at=created_at,
        )
        with runtime_session_factory() as session:
            audit_event = AuditEvent(
                id=event_id,
                seq=1,
                prev_hash=GENESIS_AUDIT_PREV_HASH,
                event_hash=event_hash,
                event_type="seed.append_only.check",
                outcome=AuditOutcome.INFO.value,
                actor_type="system",
                actor_id="bank-seeder",
                correlation_id="corr-append-1",
                details={"check": "ok"},
                created_at=created_at,
            )
            session.add(audit_event)
            session.commit()

        # 2. Test trigger enforcement as table owner (finguard_migrator).
        with pytest.raises(DBAPIError) as update_exc:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE public.audit_events "
                        "SET outcome = 'allowed' WHERE id = :id"
                    ),
                    {"id": event_id},
                )
        assert isinstance(update_exc.value.orig, psycopg.errors.RaiseException)
        assert (
            'Append-only violation on table "audit_events": UPDATE is forbidden.'
            in str(update_exc.value)
        )

        with pytest.raises(DBAPIError) as delete_exc:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("DELETE FROM public.audit_events WHERE id = :id"),
                    {"id": event_id},
                )
        assert isinstance(delete_exc.value.orig, psycopg.errors.RaiseException)
        assert (
            'Append-only violation on table "audit_events": DELETE is forbidden.'
            in str(delete_exc.value)
        )

        # Include referencing `public.payments` in the same TRUNCATE so PostgreSQL
        # passes its FK check and reaches `trg_audit_events_block_truncate`.
        with pytest.raises(DBAPIError) as truncate_exc:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("TRUNCATE TABLE public.audit_events, public.payments")
                )
        assert isinstance(truncate_exc.value.orig, psycopg.errors.RaiseException)
        assert (
            'Append-only violation on table "audit_events": TRUNCATE is forbidden.'
            in str(truncate_exc.value)
        )

        # 3. Verify original row remains completely intact.
        with runtime_engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT event_hash, outcome "
                    "FROM public.audit_events WHERE id = :id"
                ),
                {"id": event_id},
            ).mappings().one()
        assert row["event_hash"] == event_hash
        assert row["outcome"] == AuditOutcome.INFO.value
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()
