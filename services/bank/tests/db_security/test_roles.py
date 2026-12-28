"""PostgreSQL role and least-privilege security tests for FinGuard Bank Service.

Static artifact checks always run to verify configuration isolation and script
hygiene, while actual PostgreSQL privilege enforcement tests run against a live
PostgreSQL instance when configured via environment variables.
"""

import os
from pathlib import Path
import re

from fastapi.testclient import TestClient
import psycopg.errors
from pydantic import SecretStr
import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from app.config import Settings
from app.db_security import DatabasePrivilegeError
from app.main import create_app
from tests.db_security.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
INFRA_DB_DIR = REPO_ROOT / "infra" / "db"

EXPECTED_ROLES = {
    "finguard_db_owner",
    "finguard_migrator",
    "finguard_bank_runtime",
}


# ---------------------------------------------------------------------------
# Static artifact checks (do NOT prove live PostgreSQL runtime enforcement)
# ---------------------------------------------------------------------------


def test_role_scripts_exist_without_hardcoded_passwords_or_agent_roles() -> None:
    """Verify infra/db scripts exist, avoid secrets, and exclude Agent DB roles."""
    init_script = (INFRA_DB_DIR / "init_roles.sh").read_text(encoding="utf-8")
    grants_sql = (INFRA_DB_DIR / "grants.sql").read_text(encoding="utf-8")
    defaults_sql = (INFRA_DB_DIR / "default_privileges.sql").read_text(encoding="utf-8")

    for role_name in EXPECTED_ROLES:
        assert role_name in init_script
        assert role_name in grants_sql

    assert "FOR ROLE finguard_migrator" in defaults_sql
    assert "REVOKE ALL ON TABLES FROM finguard_bank_runtime" in defaults_sql
    assert "GRANT SELECT, INSERT ON TABLES TO finguard_bank_runtime" in defaults_sql
    assert "GRANT SELECT, INSERT, UPDATE ON TABLES TO finguard_bank_runtime" not in defaults_sql
    assert "GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO finguard_bank_runtime" in grants_sql
    assert "GRANT SELECT, INSERT, UPDATE ON ALL TABLES" not in grants_sql
    assert "GRANT UPDATE ON TABLE public.accounts TO finguard_bank_runtime" not in grants_sql
    assert "GRANT UPDATE ON TABLE public.transactions TO finguard_bank_runtime" not in grants_sql
    assert "GRANT UPDATE (balance_minor, status, updated_at) ON TABLE public.accounts TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, current_attempt_id, executed_at) ON TABLE public.transactions TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, is_allowlisted, allowlisted_at, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, updated_at) ON TABLE public.invoices TO finguard_bank_runtime" in grants_sql
    assert "ON TABLE public.payments TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, released_at) ON TABLE public.payment_reservations TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (window_started_at, current_count, previous_count, last_rate_limit_audit_at, updated_at) ON TABLE public.proposal_attempt_windows TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, consumed_at, revoked_at, revocation_reason, updated_at) ON TABLE public.approvals TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, invalidated_at, invalidation_reason, consumed_at, updated_at) ON TABLE public.review_clearances TO finguard_bank_runtime" in grants_sql
    assert "GRANT UPDATE (status, transaction_id, failure_code, failure_reason, updated_at, completed_at, reconciled_at, reconciled_by, audit_event_id) ON TABLE public.payment_executions TO finguard_bank_runtime" in grants_sql
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.ledger_entries" in grants_sql
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events" in grants_sql
    assert "GRANT USAGE, SELECT ON SEQUENCES TO finguard_bank_runtime" in defaults_sql

    # Ensure scripts never grant SUPERUSER or hardcode static passwords.
    combined = "\n".join((init_script, grants_sql, defaults_sql))
    assert re.search(r"\bWITH\b.*\bSUPERUSER\b", combined) is None
    assert "GRANT ALL PRIVILEGES ON DATABASE" not in combined
    assert "finguard_agent" not in combined.lower()
    assert not re.search(r"PASSWORD\s+'[^'$][^']*'", grants_sql + "\n" + defaults_sql)


def test_bank_settings_exposes_no_agent_db_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bank Settings must have no agent DB fields and default database_url to None."""
    monkeypatch.delenv("FINGUARD_BANK_DATABASE_URL", raising=False)
    monkeypatch.delenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", raising=False)
    settings = Settings(_env_file=None)

    assert settings.database_url is None
    assert settings.migration_database_url is None
    assert not any("agent" in field_name for field_name in Settings.model_fields)


# ---------------------------------------------------------------------------
# Live PostgreSQL integration security tests
# ---------------------------------------------------------------------------


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized roles; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL for finguard_bank_test to execute."
    ),
)
def test_live_postgres_required_roles_exist_and_no_agent_role(
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify required Bank roles exist, login flags match, and no agent role exists."""
    engine = pg_harness.admin_engine
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, "
                "rolcreaterole, rolreplication, rolbypassrls "
                "FROM pg_roles WHERE rolname = ANY(:roles)"
            ),
            {"roles": list(EXPECTED_ROLES)},
        ).mappings().all()

        agent_roles = conn.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname ILIKE '%agent%'")
        ).scalars().all()

    roles_by_name = {row["rolname"]: row for row in rows}
    assert set(roles_by_name.keys()) == EXPECTED_ROLES
    assert agent_roles == []

    assert roles_by_name["finguard_db_owner"]["rolcanlogin"] is False
    assert roles_by_name["finguard_migrator"]["rolcanlogin"] is True
    assert roles_by_name["finguard_bank_runtime"]["rolcanlogin"] is True

    for role_name in EXPECTED_ROLES:
        role = roles_by_name[role_name]
        assert role["rolsuper"] is False
        assert role["rolcreatedb"] is False
        assert role["rolcreaterole"] is False
        assert role["rolreplication"] is False
        assert role["rolbypassrls"] is False


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized roles; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL for finguard_bank_test to execute."
    ),
)
def test_live_postgres_database_ownership_and_schema_privileges(
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify DB ownership and catalog schema/database privileges match least privilege."""
    engine = pg_harness.admin_engine
    with engine.connect() as conn:
        db_owner = conn.execute(
            text(
                "SELECT pg_get_userbyid(datdba) "
                "FROM pg_database WHERE datname = current_database()"
            )
        ).scalar_one()
        schema_owner = conn.execute(
            text(
                "SELECT pg_get_userbyid(nspowner) "
                "FROM pg_namespace WHERE nspname = 'public'"
            )
        ).scalar_one()

        checks = conn.execute(
            text(
                "SELECT "
                "has_database_privilege('finguard_bank_runtime', current_database(), 'CONNECT') AS rt_db_connect, "
                "has_database_privilege('finguard_bank_runtime', current_database(), 'CREATE') AS rt_db_create, "
                "has_database_privilege('finguard_bank_runtime', current_database(), 'TEMP') AS rt_db_temp, "
                "has_schema_privilege('finguard_bank_runtime', 'public', 'USAGE') AS rt_schema_usage, "
                "has_schema_privilege('finguard_bank_runtime', 'public', 'CREATE') AS rt_schema_create, "
                "has_schema_privilege('finguard_migrator', 'public', 'USAGE') AS mig_schema_usage, "
                "has_schema_privilege('finguard_migrator', 'public', 'CREATE') AS mig_schema_create, "
                "has_schema_privilege('public', 'public', 'CREATE') AS public_schema_create"
            )
        ).mappings().one()

    assert db_owner == "finguard_db_owner"
    assert schema_owner == "finguard_db_owner"
    assert checks["rt_db_connect"] is True
    assert checks["rt_db_create"] is False
    assert checks["rt_db_temp"] is False
    assert checks["rt_schema_usage"] is True
    assert checks["rt_schema_create"] is False
    assert checks["mig_schema_usage"] is True
    assert checks["mig_schema_create"] is True
    assert checks["public_schema_create"] is False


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
def test_live_postgres_migrator_and_runtime_enforcement(
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify migrator DDL, default privileges, and runtime restrictions empirically."""
    migrator_engine = pg_harness.migrator_engine
    runtime_engine = pg_harness.runtime_engine

    probe_table = "finguard_role_security_probe"
    try:
        # 1. Migrator must be able to create and alter tables.
        with migrator_engine.begin() as conn:
            conn.execute(text(f"DROP TABLE IF EXISTS {probe_table}"))
            conn.execute(
                text(
                    f"CREATE TABLE {probe_table} ("
                    "id SERIAL PRIMARY KEY, "
                    "label TEXT NOT NULL"
                    ")"
                )
            )
            conn.execute(
                text(
                    f"ALTER TABLE {probe_table} ADD COLUMN amount INTEGER NOT NULL DEFAULT 0"
                )
            )

        # 2. Verify default privileges grant ONLY SELECT and INSERT (deny UPDATE by default).
        with migrator_engine.connect() as conn:
            table_privs = set(
                conn.execute(
                    text(
                        "SELECT privilege_type "
                        "FROM information_schema.role_table_grants "
                        "WHERE grantee = 'finguard_bank_runtime' "
                        "AND table_schema = 'public' "
                        "AND table_name = :table_name"
                    ),
                    {"table_name": probe_table},
                ).scalars().all()
            )
        assert table_privs == {"SELECT", "INSERT"}

        # 3. Runtime must succeed on intended SELECT/INSERT (including sequence usage).
        with runtime_engine.begin() as conn:
            inserted_id = conn.execute(
                text(
                    f"INSERT INTO {probe_table} (label, amount) "
                    "VALUES ('probe', 100) RETURNING id"
                )
            ).scalar_one()
            fetched_amount = conn.execute(
                text(f"SELECT amount FROM {probe_table} WHERE id = :id"),
                {"id": inserted_id},
            ).scalar_one()
        assert fetched_amount == 100

        # 4. Runtime must be blocked from default UPDATE, DELETE, TRUNCATE, DDL, and role DDL.
        forbidden_statements = (
            f"UPDATE {probe_table} SET amount = 200 WHERE id = 1",
            f"DELETE FROM {probe_table} WHERE id = 1",
            f"TRUNCATE TABLE {probe_table}",
            f"ALTER TABLE {probe_table} ADD COLUMN rogue TEXT",
            f"DROP TABLE {probe_table}",
            "CREATE TABLE finguard_unauthorized_table (id INTEGER)",
            "CREATE SCHEMA finguard_unauthorized_schema",
            "CREATE ROLE finguard_rogue_role",
        )
        with runtime_engine.begin() as conn:
            for sql in forbidden_statements:
                with pytest.raises(ProgrammingError) as exc_info:
                    with conn.begin_nested():
                        conn.execute(text(sql))
                assert isinstance(exc_info.value.orig, psycopg.errors.InsufficientPrivilege)
    finally:
        with migrator_engine.begin() as conn:
            conn.execute(text(f"DROP TABLE IF EXISTS {probe_table}"))


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None,
    reason=(
        "Requires a running PostgreSQL instance with initialized roles; set "
        "FINGUARD_BANK_TEST_POSTGRES_URL for finguard_bank_test to execute."
    ),
)
def test_live_postgres_catalog_table_grants_are_deny_by_default(
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Inspect PostgreSQL catalog table grants to verify deny-by-default enforcement."""
    engine = pg_harness.admin_engine
    justified_update_tables = {"accounts", "transactions"}
    with engine.connect() as conn:
        grants = conn.execute(
            text(
                "SELECT table_name, privilege_type "
                "FROM information_schema.role_table_grants "
                "WHERE grantee = 'finguard_bank_runtime' "
                "AND table_schema = 'public'"
            )
        ).mappings().all()

    for row in grants:
        table_name = row["table_name"]
        privilege = row["privilege_type"]
        assert privilege not in {"DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
        if table_name in {"ledger_entries", "audit_events", "alembic_version"}:
            assert privilege != "UPDATE"
        if privilege == "UPDATE":
            assert table_name in justified_update_tables


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=(
        "Requires live PostgreSQL admin, migrator, and runtime URLs for "
        "finguard_bank_test to verify Decision #2 column-level UPDATE grants."
    ),
)
def test_live_postgres_column_level_update_grants_at_head(
    migrated_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """At head, runtime has zero table-wide UPDATE and exact column-level UPDATE."""
    assert migrated_head_postgres.runtime_url is not None
    runtime_engine = pg_harness.runtime_engine

    with runtime_engine.connect() as conn:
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

    assert actual_cols == {
        "accounts": {"balance_minor", "status", "updated_at"},
        "transactions": {"status", "current_attempt_id", "executed_at"},
        "beneficiaries": {"status", "is_allowlisted", "allowlisted_at", "updated_at"},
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
        "payment_reservations": {"status", "released_at"},
        "proposal_attempt_windows": {
            "window_started_at",
            "current_count",
            "previous_count",
            "last_rate_limit_audit_at",
            "updated_at",
        },
        "approvals": {
            "status",
            "consumed_at",
            "revoked_at",
            "revocation_reason",
            "updated_at",
        },
        "review_clearances": {
            "status",
            "invalidated_at",
            "invalidation_reason",
            "consumed_at",
            "updated_at",
        },
        "payment_executions": {
            "status",
            "transaction_id",
            "failure_code",
            "failure_reason",
            "updated_at",
            "completed_at",
            "reconciled_at",
            "reconciled_by",
            "audit_event_id",
        },
    }

    # Updating an immutable column as runtime must fail with InsufficientPrivilege.
    with runtime_engine.begin() as conn:
        for bad_sql in (
            "UPDATE public.accounts SET account_type = 'treasury'",
            "UPDATE public.transactions SET amount_minor = 1",
            "UPDATE public.transactions SET request_fingerprint = repeat('a', 64)",
            "UPDATE public.beneficiaries SET bank_account_number = '0000'",
            "UPDATE public.invoices SET amount_minor = 1",
            "UPDATE public.payments SET amount_minor = 1",
            "UPDATE public.payment_reservations SET amount_minor = 1",
            "UPDATE public.proposal_attempt_windows SET principal_id = 'spoof'",
            "UPDATE public.approvals SET payload_hash = repeat('b', 64)",
            "UPDATE public.approvals SET signature = repeat('b', 64)",
            "UPDATE public.review_clearances SET bound_payload_hash = repeat('b', 64)",
            "UPDATE public.payment_executions SET execution_fingerprint = repeat('b', 64)",
        ):
            with pytest.raises(ProgrammingError) as exc_info:
                with conn.begin_nested():
                    conn.execute(text(bad_sql))
            assert isinstance(exc_info.value.orig, psycopg.errors.InsufficientPrivilege)


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=(
        "Requires live PostgreSQL admin, migrator, and runtime URLs for "
        "finguard_bank_test to verify startup privilege guard enforcement."
    ),
)
def test_live_postgres_startup_privilege_guard_enforcement(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Bank Service startup must accept runtime role and reject admin/migrator roles."""
    assert migrated_head_postgres.admin_url is not None
    assert migrated_head_postgres.migrator_url is not None
    assert migrated_head_postgres.runtime_url is not None

    runtime_app = create_app(
        Settings(database_url=SecretStr(migrated_head_postgres.runtime_url))
    )
    with TestClient(runtime_app) as client:
        response = client.get("/health")
    assert response.status_code == 200

    for privileged_url in (
        migrated_head_postgres.admin_url,
        migrated_head_postgres.migrator_url,
    ):
        rejected_app = create_app(
            Settings(database_url=SecretStr(privileged_url))
        )
        with pytest.raises(DatabasePrivilegeError):
            with TestClient(rejected_app):
                pass
