"""Live PostgreSQL integration tests (skipped unless explicitly configured).

These tests verify actual network/driver connectivity against a running
PostgreSQL instance when FINGUARD_BANK_TEST_POSTGRES_URL is provided.
"""

import os

from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
import pytest
from sqlalchemy import inspect, text

import app.models  # noqa: F401 - register all ORM tables on Base.metadata
from app.config import get_settings
from app.db import Base, create_migration_engine, create_session_factory
from tests.conftest import PostgresDbTestHarness
from tests.postgres_guard import TEST_MIGRATOR_URL_ENV, TEST_POSTGRES_URL_ENV


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_connectivity_select_one(pg_harness: PostgresDbTestHarness) -> None:
    """Verify real PostgreSQL connection and session execution via psycopg."""
    session_factory = create_session_factory(pg_harness.admin_engine)
    with session_factory() as session:
        result = session.execute(text("SELECT 1")).scalar_one()
        assert result == 1


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_MIGRATOR_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized migrator role; set "
        "FINGUARD_BANK_TEST_MIGRATOR_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_alembic_baseline_upgrade_and_downgrade(
    isolated_base_postgres: PostgresDbTestHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Alembic runs as finguard_migrator and creates migrator-owned alembic_version."""
    harness = isolated_base_postgres

    # Verify the authenticated migration connection identity via create_migration_engine.
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)
    monkeypatch.setenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", harness.migrator_url)
    migration_engine = create_migration_engine(get_settings())
    try:
        with migration_engine.connect() as conn:
            identity = conn.execute(
                text(
                    "SELECT current_database() AS current_db, "
                    "current_user AS current_user, session_user AS session_user"
                )
            ).mappings().one()
        assert identity["current_db"] == "finguard_bank_test"
        assert identity["current_user"] == "finguard_migrator"
        assert identity["session_user"] == "finguard_migrator"
    finally:
        migration_engine.dispose()

    harness.upgrade("0001_baseline")
    with harness.migrator_engine.connect() as conn:
        revision = conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        alembic_owner = conn.execute(
            text(
                "SELECT tableowner FROM pg_tables "
                "WHERE schemaname = 'public' AND tablename = 'alembic_version'"
            )
        ).scalar_one()

    assert revision == "0001_baseline"
    assert alembic_owner == "finguard_migrator"


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_MIGRATOR_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized migrator role; set "
        "FINGUARD_BANK_TEST_MIGRATOR_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_alembic_stage2_upgrade_schema_inspection_and_downgrade(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """Verify PostgreSQL migrations (0002..head), metadata parity, and downgrade."""
    harness = isolated_base_postgres
    engine = harness.migrator_engine
    expected_tables = {
        "accounts",
        "approvals",
        "beneficiaries",
        "invoices",
        "payments",
        "payment_executions",
        "payment_reservations",
        "proposal_attempt_windows",
        "review_clearances",
        "transactions",
        "ledger_entries",
        "audit_events",
    }

    harness.upgrade("head")
    with engine.connect() as conn:
        revision = conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        assert revision == "0016_approval_grants"

        inspector = inspect(conn)
        public_tables = set(inspector.get_table_names(schema="public"))
        assert (public_tables - {"alembic_version"}) == expected_tables

        # Verify PostgreSQL column types for representative money, UUID, date, JSONB, and timestamp columns.
        col_types = {
            (row["table_name"], row["column_name"]): row["data_type"]
            for row in conn.execute(
                text(
                    "SELECT table_name, column_name, data_type "
                    "FROM information_schema.columns "
                    "WHERE table_schema = 'public'"
                )
            ).mappings().all()
        }
        assert col_types[("accounts", "id")] == "uuid"
        assert col_types[("accounts", "balance_minor")] == "bigint"
        assert col_types[("accounts", "currency")] == "character"
        assert col_types[("invoices", "issued_date")] == "date"
        assert col_types[("ledger_entries", "entry_index")] == "smallint"
        assert col_types[("audit_events", "payment_id")] == "uuid"
        assert col_types[("audit_events", "details")] == "jsonb"
        assert col_types[("payments", "executed_at")] == "timestamp with time zone"

        # Verify all foreign keys enforce ON DELETE RESTRICT (confdeltype = 'r'),
        # including the circular payments <-> audit_events constraints.
        fk_rows = conn.execute(
            text(
                "SELECT conname, conrelid::regclass::text AS table_name, "
                "confrelid::regclass::text AS ref_table, confdeltype "
                "FROM pg_constraint "
                "WHERE contype = 'f' AND connamespace = 'public'::regnamespace"
            )
        ).mappings().all()
        fk_by_name = {row["conname"]: row for row in fk_rows}
        assert "fk_audit_events_payment_id_payments" in fk_by_name
        assert (
            fk_by_name["fk_audit_events_payment_id_payments"]["ref_table"]
            == "payments"
        )
        assert "fk_payments_gateway_decision_audit_id_audit_events" in fk_by_name
        assert "fk_payments_approval_id_approvals" in fk_by_name
        assert "fk_approvals_payment_id_payments" in fk_by_name
        assert "fk_review_clearances_payment_id_payments" in fk_by_name
        assert "fk_payment_executions_payment_id_payments" in fk_by_name
        assert all(row["confdeltype"] == "r" for row in fk_rows)

        # Verify CHECK constraints and UNIQUE constraints match Stage 2 design.
        ck_rows = {
            row["conname"]: row["definition"]
            for row in conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) AS definition "
                    "FROM pg_constraint "
                    "WHERE contype = 'c' AND connamespace = 'public'::regnamespace"
                )
            ).mappings().all()
        }
        assert "ck_accounts_account_type_valid" in ck_rows
        assert "ck_transactions_transaction_type_valid" in ck_rows
        assert (
            "opening_balance"
            in ck_rows["ck_transactions_transaction_type_valid"]
        )
        assert "ck_payments_status_valid" in ck_rows
        assert not any("_ck_" in name for name in ck_rows)

        uq_names = set(
            conn.execute(
                text(
                    "SELECT conname "
                    "FROM pg_constraint "
                    "WHERE contype = 'u' AND connamespace = 'public'::regnamespace"
                )
            ).scalars().all()
        )
        assert "uq_beneficiaries_bank_account_number_routing_code" in uq_names
        assert "uq_ledger_entries_transaction_id_entry_index" in uq_names
        assert "uq_transactions_reverses_transaction_id" not in uq_names
        assert "uq_payments_approval_id" in uq_names
        assert "uq_payment_executions_idempotency_key_attempt" in uq_names

        # Verify partial unique indexes and predicates in pg_index.
        partial_indexes = {
            row["index_name"]: {
                "is_unique": row["indisunique"],
                "predicate": row["predicate"],
            }
            for row in conn.execute(
                text(
                    "SELECT idx_cls.relname AS index_name, idx.indisunique, "
                    "pg_get_expr(idx.indpred, idx.indrelid) AS predicate "
                    "FROM pg_index idx "
                    "JOIN pg_class idx_cls ON idx_cls.oid = idx.indexrelid "
                    "JOIN pg_namespace ns ON ns.oid = idx_cls.relnamespace "
                    "WHERE ns.nspname = 'public' AND idx.indpred IS NOT NULL"
                )
            ).mappings().all()
        }
        assert "uq_transactions_active_reversal" in partial_indexes
        assert partial_indexes["uq_transactions_active_reversal"]["is_unique"] is True
        tx_pred = partial_indexes["uq_transactions_active_reversal"]["predicate"].lower()
        assert "reverses_transaction_id is not null" in tx_pred
        assert "pending" in tx_pred and "authorized" in tx_pred and "executed" in tx_pred

        assert "uq_payments_active_invoice" in partial_indexes
        assert partial_indexes["uq_payments_active_invoice"]["is_unique"] is True
        pay_pred = partial_indexes["uq_payments_active_invoice"]["predicate"].lower()
        assert "proposed" in pay_pred and "pending_review" in pay_pred and "gateway_approved" in pay_pred
        assert "approved" in pay_pred and "executed" in pay_pred
        assert "uq_approvals_active_or_consumed_payment" in partial_indexes
        assert "uq_review_clearances_active_phase" in partial_indexes
        assert "uq_transactions_request_fingerprint_active" in partial_indexes
        assert "uq_payment_executions_active_payment" in partial_indexes
        assert "uq_payment_executions_active_fingerprint" in partial_indexes
        assert "uq_payment_executions_active_idempotency_key" in partial_indexes

        # Verify full non-unique lookup index on transactions.reverses_transaction_id.
        tx_lookup_idx = conn.execute(
            text(
                "SELECT idx.indisunique, "
                "pg_get_expr(idx.indpred, idx.indrelid) AS predicate, "
                "pg_get_indexdef(idx.indexrelid) AS indexdef "
                "FROM pg_index idx "
                "JOIN pg_class idx_cls ON idx_cls.oid = idx.indexrelid "
                "JOIN pg_namespace ns ON ns.oid = idx_cls.relnamespace "
                "WHERE ns.nspname = 'public' "
                "AND idx_cls.relname = 'ix_transactions_reverses_transaction_id'"
            )
        ).mappings().one()
        assert tx_lookup_idx["indisunique"] is False
        assert tx_lookup_idx["predicate"] is None
        assert "(reverses_transaction_id)" in tx_lookup_idx["indexdef"]

        # Verify ORM metadata matches migrated PostgreSQL schema.
        migration_ctx = MigrationContext.configure(
            conn,
            opts={
                "compare_type": True,
                "compare_server_default": True,
            },
        )
        diffs = compare_metadata(migration_ctx, Base.metadata)
        assert diffs == []

        # Verify 0004 append-only triggers and functions exist in PostgreSQL catalogs.
        trigger_names = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid IN ('public.ledger_entries'::regclass, 'public.audit_events'::regclass)"
                )
            ).scalars().all()
        )
        assert {
            "trg_ledger_entries_block_update_delete",
            "trg_ledger_entries_block_truncate",
            "trg_audit_events_block_update_delete",
            "trg_audit_events_block_truncate",
        }.issubset(trigger_names)

    # Verify downgrade head -> 0003 removes 0004..head triggers and functions.
    harness.downgrade("0003_tx_reversal_lookup_index")
    with engine.connect() as conn:
        revision_0003 = conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        assert revision_0003 == "0003_tx_reversal_lookup_index"
        remaining_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid IN ('public.ledger_entries'::regclass, 'public.audit_events'::regclass)"
                )
            ).scalars().all()
        )
        assert remaining_triggers == set()
        remaining_funcs = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname IN ('fn_ledger_entries_append_only', 'fn_audit_events_append_only')"
                )
            ).scalars().all()
        )
        assert remaining_funcs == set()

    # Verify downgrade 0003 -> 0002 drops only ix_transactions_reverses_transaction_id.
    harness.downgrade("0002_stage2_domain_schema")
    with engine.connect() as conn:
        revision_0002 = conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        assert revision_0002 == "0002_stage2_domain_schema"
        remaining_tx_indexes = set(
            conn.execute(
                text(
                    "SELECT indexname FROM pg_indexes "
                    "WHERE schemaname = 'public' AND tablename = 'transactions'"
                )
            ).scalars().all()
        )
        assert "ix_transactions_reverses_transaction_id" not in remaining_tx_indexes
        assert "uq_transactions_active_reversal" in remaining_tx_indexes

    # Verify downgrade to 0001_baseline removes all 7 domain tables cleanly.
    harness.downgrade("0001_baseline")
    with engine.connect() as conn:
        revision_after_down = conn.execute(
            text("SELECT version_num FROM alembic_version")
        ).scalar_one()
        assert revision_after_down == "0001_baseline"
        inspector = inspect(conn)
        assert set(inspector.get_table_names(schema="public")) == {
            "alembic_version"
        }

    # Verify re-upgrade from 0001_baseline back to head succeeds.
    harness.upgrade("head")
    with engine.connect() as conn:
        inspector = inspect(conn)
        assert (
            set(inspector.get_table_names(schema="public")) - {"alembic_version"}
        ) == expected_tables


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_MIGRATOR_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized migrator role; set "
        "FINGUARD_BANK_TEST_MIGRATOR_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_migration_0011_handles_legacy_double_prefixed_status_check(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """Verify migration 0011 drops legacy ck_payments_ck_payments_status_valid and normalizes."""
    harness = isolated_base_postgres
    harness.upgrade("0010_beneficiary_allowlisted_at")

    with harness.migrator_engine.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE public.payments "
                "RENAME CONSTRAINT ck_payments_status_valid "
                "TO ck_payments_ck_payments_status_valid"
            )
        )

    harness.upgrade("0011_payment_reservations")
    with harness.migrator_engine.connect() as conn:
        ck_rows = {
            row["conname"]: row["definition"]
            for row in conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) AS definition "
                    "FROM pg_constraint "
                    "WHERE contype = 'c' "
                    "AND conrelid = 'public.payments'::regclass"
                )
            ).mappings().all()
        }
        assert "ck_payments_ck_payments_status_valid" not in ck_rows
        assert "ck_payments_status_valid" in ck_rows
        assert "pending_review" in ck_rows["ck_payments_status_valid"]

    harness.downgrade("0010_beneficiary_allowlisted_at")
    with harness.migrator_engine.connect() as conn:
        ck_rows_down = {
            row["conname"]: row["definition"]
            for row in conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) AS definition "
                    "FROM pg_constraint "
                    "WHERE contype = 'c' "
                    "AND conrelid = 'public.payments'::regclass"
                )
            ).mappings().all()
        }
        assert "ck_payments_ck_payments_status_valid" not in ck_rows_down
        assert "ck_payments_status_valid" in ck_rows_down
        assert "pending_review" not in ck_rows_down["ck_payments_status_valid"]
