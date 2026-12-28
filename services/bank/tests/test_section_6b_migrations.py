"""Unit, offline-DDL, and SQLite-chain tests for Stage 2 Section 6B (0006 & 0007)."""

from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import SecretStr
import pytest
from sqlalchemy import inspect

from app.config import Settings
from app.db import create_db_engine
from app.models import GENESIS_AUDIT_PREV_HASH, compute_audit_event_hash

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[1] / "alembic.ini"


def test_alembic_section_6b_full_revision_chain_and_lengths() -> None:
    """Verify linear Alembic chain from 0001_baseline through 0016_approval_grants."""
    config = Config(str(ALEMBIC_INI_PATH))
    script = ScriptDirectory.from_config(config)

    assert script.get_heads() == ["0016_approval_grants"]

    rev_0006 = script.get_revision("0006_ledger_reconciliation")
    rev_0007 = script.get_revision("0007_audit_hash_chain")
    rev_0008 = script.get_revision("0008_column_level_update_grants")
    rev_0009 = script.get_revision("0009_stage2_security_hardening")
    rev_0010 = script.get_revision("0010_beneficiary_allowlisted_at")
    rev_0011 = script.get_revision("0011_payment_reservations")
    rev_0012 = script.get_revision("0012_proposal_attempt_windows")
    rev_0013 = script.get_revision("0013_approvals_and_reviews")
    rev_0014 = script.get_revision("0014_execution_fingerprint")
    rev_0015 = script.get_revision("0015_payment_exec_transitions")
    rev_0016 = script.get_revision("0016_approval_grants")
    assert rev_0006 is not None
    assert rev_0007 is not None
    assert rev_0008 is not None
    assert rev_0009 is not None
    assert rev_0010 is not None
    assert rev_0011 is not None
    assert rev_0012 is not None
    assert rev_0013 is not None
    assert rev_0014 is not None
    assert rev_0015 is not None
    assert rev_0016 is not None
    assert rev_0006.down_revision == "0005_payment_state_transitions"
    assert rev_0007.down_revision == "0006_ledger_reconciliation"
    assert rev_0008.down_revision == "0007_audit_hash_chain"
    assert rev_0009.down_revision == "0008_column_level_update_grants"
    assert rev_0010.down_revision == "0009_stage2_security_hardening"
    assert rev_0011.down_revision == "0010_beneficiary_allowlisted_at"
    assert rev_0012.down_revision == "0011_payment_reservations"
    assert rev_0013.down_revision == "0012_proposal_attempt_windows"
    assert rev_0014.down_revision == "0013_approvals_and_reviews"
    assert rev_0015.down_revision == "0014_execution_fingerprint"
    assert rev_0016.down_revision == "0015_payment_exec_transitions"

    ordered = [rev.revision for rev in script.walk_revisions("base", "heads")]
    assert ordered == [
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
    for revision_id in ordered:
        assert len(revision_id) <= 32


def test_offline_postgres_ddl_emits_0006_and_0007_upgrade_and_downgrade(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline Alembic SQL mode emits 0006 and 0007 triggers and clean downgrades."""
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)
    monkeypatch.setenv(
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://migrator:unused@localhost:5432/finguard_bank_test",
    )

    # 0006 upgrade & downgrade
    up_0006_buf = StringIO()
    command.upgrade(
        Config(str(ALEMBIC_INI_PATH), output_buffer=up_0006_buf),
        "0005_payment_state_transitions:0006_ledger_reconciliation",
        sql=True,
    )
    up_0006_sql = up_0006_buf.getvalue()
    assert "CREATE OR REPLACE FUNCTION public.fn_validate_transaction_ledger(" in up_0006_sql
    assert "CREATE OR REPLACE FUNCTION public.fn_validate_account_balance(" in up_0006_sql
    assert "CREATE CONSTRAINT TRIGGER trg_transactions_reconcile_ledger" in up_0006_sql
    assert "CREATE CONSTRAINT TRIGGER trg_ledger_entries_reconcile_ledger" in up_0006_sql
    assert "CREATE CONSTRAINT TRIGGER trg_accounts_reconcile_balance" in up_0006_sql
    assert up_0006_sql.count("DEFERRABLE INITIALLY DEFERRED") == 3

    down_0006_buf = StringIO()
    command.downgrade(
        Config(str(ALEMBIC_INI_PATH), output_buffer=down_0006_buf),
        "0006_ledger_reconciliation:0005_payment_state_transitions",
        sql=True,
    )
    down_0006_sql = down_0006_buf.getvalue()
    assert "DROP TRIGGER IF EXISTS trg_accounts_reconcile_balance ON public.accounts;" in down_0006_sql
    assert "DROP TRIGGER IF EXISTS trg_ledger_entries_reconcile_ledger ON public.ledger_entries;" in down_0006_sql
    assert "DROP TRIGGER IF EXISTS trg_transactions_reconcile_ledger ON public.transactions;" in down_0006_sql
    assert "DROP FUNCTION IF EXISTS public.fn_validate_transaction_ledger(uuid);" in down_0006_sql
    assert "trg_payments_enforce_state_transition" not in down_0006_sql

    # 0007 upgrade & downgrade
    up_0007_buf = StringIO()
    command.upgrade(
        Config(str(ALEMBIC_INI_PATH), output_buffer=up_0007_buf),
        "0006_ledger_reconciliation:0007_audit_hash_chain",
        sql=True,
    )
    up_0007_sql = up_0007_buf.getvalue()
    assert "CREATE OR REPLACE FUNCTION public.fn_canonical_jsonb_text(" in up_0007_sql
    assert "CREATE OR REPLACE FUNCTION public.fn_audit_events_enforce_hash_chain(" in up_0007_sql
    assert "CREATE TRIGGER trg_audit_events_enforce_hash_chain" in up_0007_sql
    assert "BEFORE INSERT ON public.audit_events" in up_0007_sql
    assert "pg_advisory_xact_lock" in up_0007_sql
    assert "pg_catalog.sha256" in up_0007_sql

    down_0007_buf = StringIO()
    command.downgrade(
        Config(str(ALEMBIC_INI_PATH), output_buffer=down_0007_buf),
        "0007_audit_hash_chain:0006_ledger_reconciliation",
        sql=True,
    )
    down_0007_sql = down_0007_buf.getvalue()
    assert "DROP TRIGGER IF EXISTS trg_audit_events_enforce_hash_chain ON public.audit_events;" in down_0007_sql
    assert "DROP FUNCTION IF EXISTS public.fn_audit_events_enforce_hash_chain();" in down_0007_sql
    assert "DROP FUNCTION IF EXISTS public.fn_canonical_jsonb_text(jsonb);" in down_0007_sql
    assert "trg_audit_events_block_update_delete" not in down_0007_sql


def test_sqlite_alembic_chain_steps_through_0007_and_back_to_base() -> None:
    """SQLite migration chain upgrades cleanly through 0007 and downgrades to base."""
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
            assert "audit_events" not in set(inspect(conn).get_table_names())

            command.upgrade(config, "head")
            assert "audit_events" in set(inspect(conn).get_table_names())
    finally:
        engine.dispose()


def test_compute_audit_event_hash_determinism_and_timestamp_formatting() -> None:
    """Python canonical hash produces 64-char hex digests across zero/non-zero microseconds."""
    payment_id = uuid.uuid4()
    ts_zero_us = datetime(2026, 12, 11, 16, 20, 0, 0, tzinfo=timezone.utc)
    ts_nonzero_us = datetime(2026, 12, 11, 16, 20, 0, 123456, tzinfo=timezone.utc)

    h1 = compute_audit_event_hash(
        seq=1,
        prev_hash=GENESIS_AUDIT_PREV_HASH,
        event_type="payment.proposed",
        outcome="info",
        actor_type="operator",
        actor_id="op-alice",
        correlation_id="corr-1",
        account_id=None,
        transaction_id=None,
        payment_id=payment_id,
        attempt_id=None,
        details={"amount": "₹100.50", "nested": {"b": 2, "a": 1}},
        created_at=ts_zero_us,
    )
    h2 = compute_audit_event_hash(
        seq=1,
        prev_hash=GENESIS_AUDIT_PREV_HASH,
        event_type="payment.proposed",
        outcome="info",
        actor_type="operator",
        actor_id="op-alice",
        correlation_id="corr-1",
        account_id=None,
        transaction_id=None,
        payment_id=payment_id,
        attempt_id=None,
        details={"nested": {"a": 1, "b": 2}, "amount": "₹100.50"},
        created_at=ts_zero_us,
    )
    h3 = compute_audit_event_hash(
        seq=1,
        prev_hash=GENESIS_AUDIT_PREV_HASH,
        event_type="payment.proposed",
        outcome="info",
        actor_type="operator",
        actor_id="op-alice",
        correlation_id="corr-1",
        account_id=None,
        transaction_id=None,
        payment_id=payment_id,
        attempt_id=None,
        details={"nested": {"a": 1, "b": 2}, "amount": "₹100.50"},
        created_at=ts_nonzero_us,
    )

    assert len(h1) == 64
    assert h1 == h2
    assert h1 != h3
