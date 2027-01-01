"""Unit tests for Alembic configuration, revision discovery, and migration execution.

These tests verify Alembic setup without requiring a live PostgreSQL instance.
"""

import io
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
import pytest
from sqlalchemy import create_engine, inspect, text

from app.db import Base

BANK_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI_PATH = BANK_ROOT / "alembic.ini"


def _make_alembic_config(
    *,
    stdout: io.StringIO | None = None,
    output_buffer: io.StringIO | None = None,
) -> Config:
    """Load Bank Service alembic.ini without altering stored config credentials."""
    if stdout is None:
        return Config(str(ALEMBIC_INI_PATH), output_buffer=output_buffer)
    return Config(
        str(ALEMBIC_INI_PATH),
        stdout=stdout,
        output_buffer=output_buffer,
    )


def test_alembic_ini_has_no_hardcoded_credentials_and_resolves_paths() -> None:
    """alembic.ini must leave sqlalchemy.url empty and point to alembic/."""
    config = _make_alembic_config()

    configured_url = config.get_main_option("sqlalchemy.url")
    script_location = config.get_main_option("script_location")

    assert not configured_url
    assert script_location is not None
    assert Path(script_location).resolve() == (BANK_ROOT / "alembic").resolve()


def test_alembic_discovers_stage2_revision_chain_and_domain_metadata() -> None:
    """Revision chain links 0001 -> ... -> 0016 and registers 12 domain tables."""
    import app.models  # noqa: F401 - ensure all domain models attach to Base.metadata

    config = _make_alembic_config()
    scripts = ScriptDirectory.from_config(config)

    heads = scripts.get_heads()
    baseline = scripts.get_revision("0001_baseline")
    stage2 = scripts.get_revision("0002_stage2_domain_schema")
    reversal_idx_rev = scripts.get_revision("0003_tx_reversal_lookup_index")
    append_only_rev = scripts.get_revision("0004_append_only_triggers")
    payment_state_rev = scripts.get_revision("0005_payment_state_transitions")
    ledger_rec_rev = scripts.get_revision("0006_ledger_reconciliation")
    audit_chain_rev = scripts.get_revision("0007_audit_hash_chain")
    col_grants_rev = scripts.get_revision("0008_column_level_update_grants")
    hardening_rev = scripts.get_revision("0009_stage2_security_hardening")
    allowlisted_rev = scripts.get_revision("0010_beneficiary_allowlisted_at")
    stage3c_rev = scripts.get_revision("0011_payment_reservations")
    rate_limit_rev = scripts.get_revision("0012_proposal_attempt_windows")
    approvals_rev = scripts.get_revision("0013_approvals_and_reviews")
    exec_fp_rev = scripts.get_revision("0014_execution_fingerprint")
    exec_triggers_rev = scripts.get_revision("0015_payment_exec_transitions")
    approval_grants_rev = scripts.get_revision("0016_approval_grants")

    assert heads == ["0016_approval_grants"]
    assert baseline is not None
    assert baseline.down_revision is None
    assert stage2 is not None
    assert stage2.down_revision == "0001_baseline"
    assert reversal_idx_rev is not None
    assert reversal_idx_rev.down_revision == "0002_stage2_domain_schema"
    assert append_only_rev is not None
    assert append_only_rev.down_revision == "0003_tx_reversal_lookup_index"
    assert payment_state_rev is not None
    assert payment_state_rev.down_revision == "0004_append_only_triggers"
    assert ledger_rec_rev is not None
    assert ledger_rec_rev.down_revision == "0005_payment_state_transitions"
    assert audit_chain_rev is not None
    assert audit_chain_rev.down_revision == "0006_ledger_reconciliation"
    assert col_grants_rev is not None
    assert col_grants_rev.down_revision == "0007_audit_hash_chain"
    assert hardening_rev is not None
    assert hardening_rev.down_revision == "0008_column_level_update_grants"
    assert allowlisted_rev is not None
    assert allowlisted_rev.down_revision == "0009_stage2_security_hardening"
    assert stage3c_rev is not None
    assert stage3c_rev.down_revision == "0010_beneficiary_allowlisted_at"
    assert rate_limit_rev is not None
    assert rate_limit_rev.down_revision == "0011_payment_reservations"
    assert approvals_rev is not None
    assert approvals_rev.down_revision == "0012_proposal_attempt_windows"
    assert exec_fp_rev is not None
    assert exec_fp_rev.down_revision == "0013_approvals_and_reviews"
    assert exec_triggers_rev is not None
    assert exec_triggers_rev.down_revision == "0014_execution_fingerprint"
    assert approval_grants_rev is not None
    assert approval_grants_rev.down_revision == "0015_payment_exec_transitions"

    walked = [rev.revision for rev in scripts.walk_revisions("base", "heads")]
    assert walked == [
        "0016_approval_grants",
        "0015_payment_exec_transitions",
        "0014_execution_fingerprint",
        "0013_approvals_and_reviews",
        "0012_proposal_attempt_windows",
        "0011_payment_reservations",
        "0010_beneficiary_allowlisted_at",
        "0009_stage2_security_hardening",
        "0008_column_level_update_grants",
        "0007_audit_hash_chain",
        "0006_ledger_reconciliation",
        "0005_payment_state_transitions",
        "0004_append_only_triggers",
        "0003_tx_reversal_lookup_index",
        "0002_stage2_domain_schema",
        "0001_baseline",
    ]
    for revision_id in walked:
        assert len(revision_id) <= 32
    assert set(Base.metadata.tables.keys()) == {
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


def test_alembic_env_imports_domain_models_for_target_metadata() -> None:
    """alembic/env.py should import app.models before exposing Base.metadata."""
    env_source = (BANK_ROOT / "alembic" / "env.py").read_text(encoding="utf-8")

    assert "import app.models" in env_source
    assert "target_metadata = Base.metadata" in env_source


def test_alembic_offline_sql_generation_requires_migration_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Migrations must require FINGUARD_BANK_MIGRATION_DATABASE_URL with no runtime fallback."""
    monkeypatch.delenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", raising=False)
    monkeypatch.setenv(
        "FINGUARD_BANK_DATABASE_URL",
        "postgresql+psycopg://finguard_bank_runtime:secret@localhost:5432/finguard",
    )
    config = _make_alembic_config(output_buffer=io.StringIO())

    with pytest.raises(ValueError, match="FINGUARD_BANK_MIGRATION_DATABASE_URL"):
        command.upgrade(config, "head", sql=True)


def test_alembic_offline_sql_generation_for_postgresql_without_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline mode should emit Stage 2 PostgreSQL DDL without connecting or leaking secrets."""
    monkeypatch.setenv(
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://finguard_migrator:super-secret-pass@localhost:5432/finguard",
    )
    output = io.StringIO()
    config = _make_alembic_config(output_buffer=output)

    command.upgrade(config, "head", sql=True)
    sql_output = output.getvalue()

    assert "CREATE TABLE alembic_version" in sql_output
    assert "0001_baseline" in sql_output
    assert "0002_stage2_domain_schema" in sql_output
    assert "0003_tx_reversal_lookup_index" in sql_output
    assert "0004_append_only_triggers" in sql_output
    assert "0005_payment_state_transitions" in sql_output
    assert "0006_ledger_reconciliation" in sql_output
    assert "0007_audit_hash_chain" in sql_output
    assert "0008_column_level_update_grants" in sql_output
    assert "0009_stage2_security_hardening" in sql_output
    assert "0010_beneficiary_allowlisted_at" in sql_output
    assert "0011_payment_reservations" in sql_output
    assert "0012_proposal_attempt_windows" in sql_output
    assert "0013_approvals_and_reviews" in sql_output
    assert "0014_execution_fingerprint" in sql_output
    assert "0015_payment_exec_transitions" in sql_output
    assert "0016_approval_grants" in sql_output
    for table_name in (
        "CREATE TABLE accounts",
        "CREATE TABLE approvals",
        "CREATE TABLE beneficiaries",
        "CREATE TABLE invoices",
        "CREATE TABLE transactions",
        "CREATE TABLE ledger_entries",
        "CREATE TABLE audit_events",
        "CREATE TABLE payments",
        "CREATE TABLE payment_executions",
        "CREATE TABLE payment_reservations",
        "CREATE TABLE proposal_attempt_windows",
        "CREATE TABLE review_clearances",
    ):
        assert table_name in sql_output
    assert "opening_balance" in sql_output
    assert "CONSTRAINT ck_accounts_account_type_valid CHECK" in sql_output
    assert "CONSTRAINT ck_transactions_transaction_type_valid CHECK" in sql_output
    assert "_ck_" not in sql_output
    assert (
        "CREATE INDEX ix_transactions_reverses_transaction_id "
        "ON transactions (reverses_transaction_id)"
    ) in sql_output
    assert "uq_transactions_active_reversal" in sql_output
    assert "uq_payments_active_invoice" in sql_output
    assert "ix_audit_events_payment_id" in sql_output
    assert "fk_audit_events_payment_id_payments" in sql_output
    assert "fn_ledger_entries_append_only" in sql_output
    assert "fn_audit_events_append_only" in sql_output
    assert "trg_ledger_entries_block_update_delete" in sql_output
    assert "trg_ledger_entries_block_truncate" in sql_output
    assert "trg_audit_events_block_update_delete" in sql_output
    assert "trg_audit_events_block_truncate" in sql_output
    assert "BEFORE TRUNCATE" in sql_output
    assert "fn_payments_enforce_state_transition" in sql_output
    assert "trg_payments_enforce_state_transition" in sql_output
    assert "fn_validate_transaction_ledger" in sql_output
    assert "trg_transactions_reconcile_ledger" in sql_output
    assert "trg_ledger_entries_reconcile_ledger" in sql_output
    assert "trg_accounts_reconcile_balance" in sql_output
    assert "DEFERRABLE INITIALLY DEFERRED" in sql_output
    assert "fn_canonical_jsonb_text" in sql_output
    assert "fn_audit_events_enforce_hash_chain" in sql_output
    assert "trg_audit_events_enforce_hash_chain" in sql_output
    assert "GRANT UPDATE (balance_minor, status, updated_at) ON TABLE public.accounts TO finguard_bank_runtime" in sql_output
    assert "fn_payments_enforce_initial_state" in sql_output
    assert "trg_payments_enforce_initial_state" in sql_output
    assert "fn_transactions_require_active_accounts" in sql_output
    assert "trg_transactions_require_active_accounts" in sql_output
    assert "ck_beneficiaries_allowlisted_at_consistency" in sql_output
    assert "enforce_beneficiary_insert_allowlisted_at" in sql_output
    assert "trg_beneficiaries_insert_allowlisted_at" in sql_output
    assert "enforce_beneficiary_update_lifecycle" in sql_output
    assert "trg_beneficiaries_update_lifecycle" in sql_output
    assert "GRANT UPDATE (status, is_allowlisted, allowlisted_at, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime" in sql_output
    assert "ALTER TABLE payments DROP CONSTRAINT ck_payments_status_valid" in sql_output
    assert "ALTER TABLE payments ADD CONSTRAINT ck_payments_status_valid CHECK" in sql_output
    assert "pending_review" in sql_output
    assert "ix_payments_spend_accounting" in sql_output
    assert "ck_payment_reservations_released_at_consistency" in sql_output
    assert "ix_payment_reservations_source_account_status_created" in sql_output
    assert "ix_payment_reservations_status" in sql_output
    assert "fn_payment_reservations_enforce_insert" in sql_output
    assert "trg_payment_reservations_enforce_insert" in sql_output
    assert "fn_payment_reservations_enforce_lifecycle" in sql_output
    assert "trg_payment_reservations_enforce_lifecycle" in sql_output
    assert "fn_payment_reservations_block_truncate" in sql_output
    assert "trg_payment_reservations_block_truncate" in sql_output
    assert "fn_validate_payment_reservation_consistency" in sql_output
    assert "trg_payments_reconcile_reservation" in sql_output
    assert "trg_payment_reservations_reconcile_payment" in sql_output
    assert "GRANT UPDATE (status, released_at) ON TABLE public.payment_reservations TO finguard_bank_runtime" in sql_output
    assert "CONSTRAINT ck_proposal_attempt_windows_current_count_non_negative CHECK" in sql_output
    assert "GRANT UPDATE (window_started_at, current_count, previous_count, last_rate_limit_audit_at, updated_at) ON TABLE public.proposal_attempt_windows TO finguard_bank_runtime" in sql_output
    assert "uq_payments_approval_id" in sql_output
    assert "fk_payments_approval_id_approvals" in sql_output
    assert "uq_approvals_active_or_consumed_payment" in sql_output
    assert "uq_review_clearances_active_phase" in sql_output
    assert "uq_transactions_request_fingerprint_active" in sql_output
    assert "uq_payment_executions_idempotency_key_attempt" in sql_output
    assert "uq_payment_executions_active_fingerprint" in sql_output
    assert "fn_approvals_enforce_insert" in sql_output
    assert "fn_review_clearances_enforce_insert" in sql_output
    assert "fn_payment_executions_enforce_insert" in sql_output
    assert "fn_validate_payment_stage4_consistency" in sql_output
    assert "GRANT UPDATE (status, consumed_at, revoked_at, revocation_reason, updated_at) ON TABLE public.approvals TO finguard_bank_runtime" in sql_output
    assert "GRANT UPDATE (status, invalidated_at, invalidation_reason, consumed_at, updated_at) ON TABLE public.review_clearances TO finguard_bank_runtime" in sql_output
    assert "GRANT UPDATE (status, transaction_id, failure_code, failure_reason, updated_at, completed_at, reconciled_at, reconciled_by, audit_event_id) ON TABLE public.payment_executions TO finguard_bank_runtime" in sql_output
    assert "super-secret-pass" not in sql_output


def test_alembic_online_upgrade_current_and_downgrade_with_sqlite(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Online migrations upgrade baseline -> 0002, inspect schema, and downgrade cleanly."""
    db_file = tmp_path / "alembic_stage2_test.db"
    sqlite_url = f"sqlite+pysqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", sqlite_url)

    output = io.StringIO()
    config = _make_alembic_config(stdout=output)

    # Step 1: 0001_baseline leaves zero domain tables.
    command.upgrade(config, "0001_baseline")
    verify_engine = create_engine(sqlite_url)
    try:
        inspector = inspect(verify_engine)
        assert set(inspector.get_table_names()) == {"alembic_version"}
    finally:
        verify_engine.dispose()

    # Step 2: Upgrade to 0002_stage2_domain_schema creates all 7 domain tables.
    command.upgrade(config, "0002_stage2_domain_schema")

    expected_tables = {
        "accounts",
        "beneficiaries",
        "invoices",
        "payments",
        "transactions",
        "ledger_entries",
        "audit_events",
    }
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0002_stage2_domain_schema"

        inspector = inspect(verify_engine)
        assert expected_tables.issubset(set(inspector.get_table_names()))
        assert (set(inspector.get_table_names()) - {"alembic_version"}) == expected_tables

        audit_cols = {col["name"] for col in inspector.get_columns("audit_events")}
        assert "payment_id" in audit_cols
        audit_indexes = {idx["name"] for idx in inspector.get_indexes("audit_events")}
        assert "ix_audit_events_payment_id" in audit_indexes
        audit_fks = inspector.get_foreign_keys("audit_events")
        assert any(
            fk["referred_table"] == "payments"
            and fk["constrained_columns"] == ["payment_id"]
            and fk["options"].get("ondelete") == "RESTRICT"
            for fk in audit_fks
        )

        tx_indexes_0002 = {
            idx["name"]: idx for idx in inspector.get_indexes("transactions")
        }
        assert "ix_transactions_reverses_transaction_id" not in tx_indexes_0002
        assert "uq_transactions_active_reversal" in tx_indexes_0002
        assert tx_indexes_0002["uq_transactions_active_reversal"]["unique"] in (1, True)
        tx_uqs = {
            tuple(uq["column_names"])
            for uq in inspector.get_unique_constraints("transactions")
        }
        assert ("reverses_transaction_id",) not in tx_uqs

        payment_indexes = {idx["name"]: idx for idx in inspector.get_indexes("payments")}
        assert "uq_payments_active_invoice" in payment_indexes
        assert payment_indexes["uq_payments_active_invoice"]["unique"] in (1, True)
    finally:
        verify_engine.dispose()

    # Step 3: Upgrade to 0003_tx_reversal_lookup_index adds only the lookup index.
    command.upgrade(config, "0003_tx_reversal_lookup_index")

    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0003_tx_reversal_lookup_index"

        inspector = inspect(verify_engine)
        tx_indexes_0003 = {
            idx["name"]: idx for idx in inspector.get_indexes("transactions")
        }
        assert "ix_transactions_reverses_transaction_id" in tx_indexes_0003
        assert tx_indexes_0003["ix_transactions_reverses_transaction_id"]["unique"] in (
            0,
            False,
        )
        assert tx_indexes_0003["ix_transactions_reverses_transaction_id"][
            "column_names"
        ] == ["reverses_transaction_id"]
        assert "uq_transactions_active_reversal" in tx_indexes_0003
        assert tx_indexes_0003["uq_transactions_active_reversal"]["unique"] in (1, True)
    finally:
        verify_engine.dispose()

    # Step 4: Upgrade cleanly through 0004..0009, and head (0010_beneficiary_allowlisted_at).
    for expected_rev in (
        "0004_append_only_triggers",
        "0005_payment_state_transitions",
        "0006_ledger_reconciliation",
        "0007_audit_hash_chain",
        "0008_column_level_update_grants",
        "0009_stage2_security_hardening",
    ):
        command.upgrade(config, expected_rev)
        verify_engine = create_engine(sqlite_url)
        try:
            with verify_engine.connect() as conn:
                revision = conn.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalar_one()
            assert revision == expected_rev
        finally:
            verify_engine.dispose()

    # Seed pre-0010 beneficiaries before upgrading to 0010 to verify SQLite backfill.
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO beneficiaries ("
                    "id, beneficiary_code, legal_name, display_name, bank_name, "
                    "bank_account_number, routing_code, currency, status, is_allowlisted, "
                    "created_by, created_at, updated_at"
                    ") VALUES ("
                    "'11111111111111111111111111111111', 'BEN-BACKFILL-1', 'Alpha Co', 'Alpha', "
                    "'SimBank', '1001', 'SBIN0001', 'INR', 'active', 1, 'admin-root', "
                    "'2026-01-15 10:30:00', '2026-01-15 10:30:00'"
                    "), ("
                    "'22222222222222222222222222222222', 'BEN-BACKFILL-2', 'Beta Co', 'Beta', "
                    "'SimBank', '1002', 'SBIN0001', 'INR', 'active', 0, 'admin-root', "
                    "'2026-01-16 11:00:00', '2026-01-16 11:00:00'"
                    ")"
                )
            )
    finally:
        verify_engine.dispose()

    command.upgrade(config, "0010_beneficiary_allowlisted_at")
    command.current(config)
    assert "0010_beneficiary_allowlisted_at" in output.getvalue()

    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            rows = conn.execute(
                text(
                    "SELECT beneficiary_code, allowlisted_at, created_at "
                    "FROM beneficiaries ORDER BY beneficiary_code"
                )
            ).all()
        assert revision == "0010_beneficiary_allowlisted_at"
        assert rows[0][0] == "BEN-BACKFILL-1"
        assert rows[0][1] == rows[0][2]
        assert rows[1][0] == "BEN-BACKFILL-2"
        assert rows[1][1] is None
    finally:
        verify_engine.dispose()

    # Step 4b: Upgrade to head (0016_approval_grants) and inspect new schema.
    command.upgrade(config, "head")
    command.current(config)
    assert "0016_approval_grants" in output.getvalue()

    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0016_approval_grants"

        inspector = inspect(verify_engine)
        table_names = set(inspector.get_table_names())
        assert "payment_reservations" in table_names
        assert "proposal_attempt_windows" in table_names
        assert "approvals" in table_names
        assert "review_clearances" in table_names
        assert "payment_executions" in table_names
        tx_cols = {col["name"] for col in inspector.get_columns("transactions")}
        assert "request_fingerprint" in tx_cols
        res_cols = {col["name"] for col in inspector.get_columns("payment_reservations")}
        assert res_cols == {
            "id",
            "payment_id",
            "source_account_id",
            "amount_minor",
            "currency",
            "status",
            "created_at",
            "released_at",
        }
        rl_cols = {
            col["name"] for col in inspector.get_columns("proposal_attempt_windows")
        }
        assert rl_cols == {
            "principal_type",
            "principal_id",
            "window_started_at",
            "current_count",
            "previous_count",
            "last_rate_limit_audit_at",
            "updated_at",
        }
        res_indexes = {idx["name"] for idx in inspector.get_indexes("payment_reservations")}
        assert "ix_payment_reservations_source_account_status_created" in res_indexes
        assert "ix_payment_reservations_status" in res_indexes
        payment_indexes_0011 = {idx["name"] for idx in inspector.get_indexes("payments")}
        assert "ix_payments_spend_accounting" in payment_indexes_0011
        assert "uq_payments_active_invoice" in payment_indexes_0011
    finally:
        verify_engine.dispose()

    # Step 5: Downgrade 0016 -> 0015 -> 0014 -> 0013 -> 0012 -> 0011 -> ... -> 0002.
    command.downgrade(config, "0013_approvals_and_reviews")
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0013_approvals_and_reviews"
        inspector = inspect(verify_engine)
        assert "payment_executions" not in set(inspector.get_table_names())
        assert "approvals" in set(inspector.get_table_names())
        assert "review_clearances" in set(inspector.get_table_names())
        tx_cols_0013 = {col["name"] for col in inspector.get_columns("transactions")}
        assert "request_fingerprint" not in tx_cols_0013
    finally:
        verify_engine.dispose()

    command.downgrade(config, "0012_proposal_attempt_windows")
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0012_proposal_attempt_windows"
        inspector = inspect(verify_engine)
        assert "approvals" not in set(inspector.get_table_names())
        assert "review_clearances" not in set(inspector.get_table_names())
    finally:
        verify_engine.dispose()

    command.downgrade(config, "0011_payment_reservations")
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0011_payment_reservations"
        inspector = inspect(verify_engine)
        assert "proposal_attempt_windows" not in set(inspector.get_table_names())
        assert "payment_reservations" in set(inspector.get_table_names())
    finally:
        verify_engine.dispose()

    command.downgrade(config, "0010_beneficiary_allowlisted_at")
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            rows = conn.execute(
                text("SELECT beneficiary_code FROM beneficiaries ORDER BY beneficiary_code")
            ).all()
        assert revision == "0010_beneficiary_allowlisted_at"
        assert [r[0] for r in rows] == ["BEN-BACKFILL-1", "BEN-BACKFILL-2"]
        inspector = inspect(verify_engine)
        assert "payment_reservations" not in set(inspector.get_table_names())
        payment_indexes_0010 = {idx["name"] for idx in inspector.get_indexes("payments")}
        assert "ix_payments_spend_accounting" not in payment_indexes_0010
        assert "uq_payments_active_invoice" in payment_indexes_0010
    finally:
        verify_engine.dispose()

    command.downgrade(config, "0009_stage2_security_hardening")
    command.downgrade(config, "0008_column_level_update_grants")
    command.downgrade(config, "0007_audit_hash_chain")
    command.downgrade(config, "0006_ledger_reconciliation")
    command.downgrade(config, "0005_payment_state_transitions")
    command.downgrade(config, "0004_append_only_triggers")
    command.downgrade(config, "0003_tx_reversal_lookup_index")
    command.downgrade(config, "0002_stage2_domain_schema")
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0002_stage2_domain_schema"
        inspector = inspect(verify_engine)
        assert (set(inspector.get_table_names()) - {"alembic_version"}) == expected_tables
        tx_indexes_after_down = {
            idx["name"]: idx for idx in inspector.get_indexes("transactions")
        }
        assert "ix_transactions_reverses_transaction_id" not in tx_indexes_after_down
        assert "uq_transactions_active_reversal" in tx_indexes_after_down
        assert tx_indexes_after_down["uq_transactions_active_reversal"]["unique"] in (
            1,
            True,
        )
    finally:
        verify_engine.dispose()

    # Step 5: Downgrade to 0001_baseline drops all 7 domain tables cleanly.
    command.downgrade(config, "0001_baseline")
    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0001_baseline"
        inspector = inspect(verify_engine)
        assert set(inspector.get_table_names()) == {"alembic_version"}
    finally:
        verify_engine.dispose()

    # Step 6: Re-upgrade to head and downgrade to base.
    command.upgrade(config, "head")
    command.downgrade(config, "base")

    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            remaining = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).fetchall()
        assert remaining == []
        inspector = inspect(verify_engine)
        assert expected_tables.isdisjoint(set(inspector.get_table_names()))
    finally:
        verify_engine.dispose()
