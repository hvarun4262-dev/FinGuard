"""Live PostgreSQL integration tests (skipped unless explicitly configured).

These tests verify actual network/driver connectivity against a running
PostgreSQL instance when FINGUARD_BANK_TEST_POSTGRES_URL is provided.
"""

import os
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from pydantic import SecretStr
import pytest
from sqlalchemy import inspect, text

import app.models  # noqa: F401 - register all ORM tables on Base.metadata
from app.config import Settings, get_settings
from app.db import Base, create_db_engine, create_migration_engine, create_session_factory
from tests.postgres_guard import TEST_MIGRATOR_URL_ENV, TEST_POSTGRES_URL_ENV

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_connectivity_select_one(postgres_test_admin_url: str) -> None:
    """Verify real PostgreSQL connection and session execution via psycopg."""
    settings = Settings(database_url=SecretStr(postgres_test_admin_url))
    engine = create_db_engine(settings)
    session_factory = create_session_factory(engine)

    try:
        with session_factory() as session:
            result = session.execute(text("SELECT 1")).scalar_one()
            assert result == 1
    finally:
        engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_MIGRATOR_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized migrator role; set "
        "FINGUARD_BANK_TEST_MIGRATOR_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_alembic_baseline_upgrade_and_downgrade(
    postgres_test_migrator_url: str,
) -> None:
    """Verify Alembic runs as finguard_migrator and creates migrator-owned alembic_version."""
    assert postgres_test_migrator_url

    # Verify the authenticated migration connection identity before running Alembic.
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

    config = Config(str(ALEMBIC_INI_PATH))

    command.upgrade(config, "0001_baseline")
    try:
        engine = create_migration_engine(get_settings())
        try:
            with engine.connect() as conn:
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
        finally:
            engine.dispose()
    finally:
        command.downgrade(config, "base")


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_MIGRATOR_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized migrator role; set "
        "FINGUARD_BANK_TEST_MIGRATOR_URL for finguard_bank_test to execute."
    ),
)
def test_postgres_alembic_stage2_upgrade_schema_inspection_and_downgrade(
    postgres_test_migrator_url: str,
) -> None:
    """Verify Stage 2 PostgreSQL migrations (0002 + 0003), metadata parity, and downgrade."""
    assert postgres_test_migrator_url

    config = Config(str(ALEMBIC_INI_PATH))
    expected_tables = {
        "accounts",
        "beneficiaries",
        "invoices",
        "payments",
        "transactions",
        "ledger_entries",
        "audit_events",
    }

    command.upgrade(config, "head")
    try:
        engine = create_migration_engine(get_settings())
        try:
            with engine.connect() as conn:
                revision = conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
                assert revision == "0004_append_only_triggers"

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
                assert "proposed" in pay_pred and "gateway_approved" in pay_pred
                assert "approved" in pay_pred and "executed" in pay_pred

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

            # Verify downgrade 0004 -> 0003 removes only the append-only triggers/functions.
            command.downgrade(config, "0003_tx_reversal_lookup_index")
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
            command.downgrade(config, "0002_stage2_domain_schema")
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
            command.downgrade(config, "0001_baseline")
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
            command.upgrade(config, "head")
            with engine.connect() as conn:
                inspector = inspect(conn)
                assert (
                    set(inspector.get_table_names(schema="public")) - {"alembic_version"}
                ) == expected_tables
        finally:
            engine.dispose()
    finally:
        command.downgrade(config, "base")
