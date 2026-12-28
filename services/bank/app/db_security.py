"""Fail-closed runtime database privilege verification for Bank Service startup.

Verifies effective PostgreSQL role attributes, role memberships, database/schema
privileges, table-level privileges, and column-level privileges using PostgreSQL
privilege-inspection functions (``has_database_privilege``, ``has_schema_privilege``,
``has_table_privilege``, ``has_any_column_privilege``, ``has_column_privilege``,
and ``pg_has_role``), accounting for direct grants, ``PUBLIC`` grants, and
inherited role memberships.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Any

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

_FORBIDDEN_TABLE_PRIVILEGES = frozenset({"DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"})
_APPEND_ONLY_TABLES = frozenset({"ledger_entries", "audit_events"})
_MIGRATION_METADATA_TABLE = "alembic_version"

APPROVED_DOMAIN_INSERT_TABLES: frozenset[str] = frozenset(
    {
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
)

APPROVED_MUTABLE_UPDATE_COLUMNS: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "accounts": frozenset({"balance_minor", "status", "updated_at"}),
        "transactions": frozenset({"status", "current_attempt_id", "executed_at"}),
        "beneficiaries": frozenset({"status", "is_allowlisted", "allowlisted_at", "updated_at"}),
        "invoices": frozenset({"status", "updated_at"}),
        "payments": frozenset(
            {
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
            }
        ),
        "payment_reservations": frozenset({"status", "released_at"}),
        "proposal_attempt_windows": frozenset(
            {
                "window_started_at",
                "current_count",
                "previous_count",
                "last_rate_limit_audit_at",
                "updated_at",
            }
        ),
        "approvals": frozenset(
            {
                "status",
                "consumed_at",
                "revoked_at",
                "revocation_reason",
                "updated_at",
            }
        ),
        "review_clearances": frozenset(
            {
                "status",
                "invalidated_at",
                "invalidation_reason",
                "consumed_at",
                "updated_at",
            }
        ),
        "payment_executions": frozenset(
            {
                "status",
                "transaction_id",
                "failure_code",
                "failure_reason",
                "updated_at",
                "completed_at",
                "reconciled_at",
                "reconciled_by",
                "audit_event_id",
            }
        ),
    }
)


class DatabasePrivilegeError(RuntimeError):
    """Raised when the configured runtime database role violates least privilege."""


def evaluate_runtime_privileges(
    *,
    role_row: Mapping[str, Any] | None,
    table_priv_rows: Sequence[Mapping[str, Any]],
    updatable_column_rows: Iterable[Mapping[str, Any]],
) -> None:
    """Validate queried effective PostgreSQL privileges fail-closed.

    Separated from SQL execution so unit tests can exhaustively verify every
    privilege-rejection rule without needing a live PostgreSQL server.
    """
    if role_row is None:
        raise DatabasePrivilegeError(
            "Bank Service startup refused: current database role metadata unavailable."
        )

    excessive_flags = (
        ("rolsuper", "PostgreSQL superuser role is prohibited at runtime"),
        ("rolcreatedb", "CREATEDB role attribute is prohibited at runtime"),
        ("rolcreaterole", "CREATEROLE role attribute is prohibited at runtime"),
        ("rolreplication", "REPLICATION role attribute is prohibited at runtime"),
        ("rolbypassrls", "BYPASSRLS role attribute is prohibited at runtime"),
        ("member_db_owner", "membership in finguard_db_owner is prohibited at runtime"),
        ("member_migrator", "membership in finguard_migrator is prohibited at runtime"),
        (
            "inherited_privileged_role",
            "inherited membership in a privileged PostgreSQL role is prohibited at runtime",
        ),
        ("db_create", "database CREATE privilege is prohibited at runtime"),
        ("db_temp", "database TEMP privilege is prohibited at runtime"),
        ("schema_create", "schema CREATE privilege is prohibited at runtime"),
    )
    for key, reason in excessive_flags:
        if bool(role_row.get(key)):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: {reason}."
            )

    if not bool(role_row.get("db_connect")) or not bool(role_row.get("schema_usage")):
        raise DatabasePrivilegeError(
            "Bank Service startup refused: runtime role lacks required CONNECT or schema USAGE privilege."
        )

    existing_tables = {str(row["table_name"]) for row in table_priv_rows}
    stage2_schema_present = "payments" in existing_tables

    for row in table_priv_rows:
        table_name = str(row["table_name"])

        if bool(row.get("has_delete")):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden DELETE privilege on table '{table_name}'."
            )
        if bool(row.get("has_truncate")):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden TRUNCATE privilege on table '{table_name}'."
            )
        if bool(row.get("has_references")) or bool(row.get("has_any_col_references")):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden REFERENCES privilege on table '{table_name}'."
            )
        if bool(row.get("has_trigger")):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden TRIGGER privilege on table '{table_name}'."
            )
        if bool(row.get("has_table_update")):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden table-level UPDATE privilege on table '{table_name}'."
            )

        has_any_insert = bool(row.get("has_insert")) or bool(row.get("has_any_col_insert"))
        has_any_col_update = bool(row.get("has_any_col_update"))

        if table_name == _MIGRATION_METADATA_TABLE:
            if has_any_col_update:
                raise DatabasePrivilegeError(
                    "Bank Service startup refused: forbidden UPDATE privilege on protected table 'alembic_version'."
                )
            if stage2_schema_present and (has_any_insert or bool(row.get("has_select"))):
                raise DatabasePrivilegeError(
                    "Bank Service startup refused: runtime role must have zero privileges on 'alembic_version'."
                )
            continue

        if table_name not in APPROVED_DOMAIN_INSERT_TABLES:
            if has_any_insert:
                raise DatabasePrivilegeError(
                    f"Bank Service startup refused: unexpected INSERT privilege on table '{table_name}'."
                )
            if has_any_col_update:
                raise DatabasePrivilegeError(
                    f"Bank Service startup refused: forbidden UPDATE privilege on table '{table_name}'."
                )
            continue

        if table_name in _APPEND_ONLY_TABLES and has_any_col_update:
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden UPDATE privilege on protected table '{table_name}'."
            )

    for col_row in updatable_column_rows:
        if not bool(col_row.get("can_update")):
            continue
        table_name = str(col_row["table_name"])
        column_name = str(col_row["column_name"])
        allowed_cols = APPROVED_MUTABLE_UPDATE_COLUMNS.get(table_name)
        if allowed_cols is None or column_name not in allowed_cols:
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: unexpected column-level UPDATE privilege on '{table_name}.{column_name}'."
            )


def verify_runtime_database_privileges(
    engine: Engine,
    *,
    schema_name: str = "public",
) -> None:
    """Verify the runtime Engine's effective PostgreSQL privileges are least-privilege.

    Fails closed on non-PostgreSQL engines, connection/query failures, superuser
    attributes, privileged role memberships, schema/database CREATE privileges,
    unexpected table-level privileges, or unexpected column-level UPDATE grants
    (including those inherited via roles or granted to ``PUBLIC``). Never
    includes database URLs or credentials in raised error messages.
    """
    if engine.dialect.name != "postgresql":
        raise DatabasePrivilegeError(
            "Bank Service startup refused: runtime privilege verification requires PostgreSQL."
        )

    role_query = text(
        "SELECT "
        "r.rolsuper, "
        "r.rolcreatedb, "
        "r.rolcreaterole, "
        "r.rolreplication, "
        "r.rolbypassrls, "
        "CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'finguard_db_owner') "
        "     THEN pg_catalog.pg_has_role(current_user, 'finguard_db_owner', 'MEMBER') "
        "     ELSE false END AS member_db_owner, "
        "CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'finguard_migrator') "
        "     THEN pg_catalog.pg_has_role(current_user, 'finguard_migrator', 'MEMBER') "
        "     ELSE false END AS member_migrator, "
        "EXISTS ("
        "    SELECT 1 FROM pg_catalog.pg_roles AS pr "
        "    WHERE pr.rolname <> current_user "
        "      AND pg_catalog.pg_has_role(current_user, pr.rolname, 'MEMBER') "
        "      AND (pr.rolsuper OR pr.rolcreatedb OR pr.rolcreaterole OR pr.rolreplication OR pr.rolbypassrls)"
        ") AS inherited_privileged_role, "
        "pg_catalog.has_database_privilege(current_user, current_database(), 'CONNECT') AS db_connect, "
        "pg_catalog.has_database_privilege(current_user, current_database(), 'CREATE') AS db_create, "
        "pg_catalog.has_database_privilege(current_user, current_database(), 'TEMP') AS db_temp, "
        "pg_catalog.has_schema_privilege(current_user, :schema_name, 'USAGE') AS schema_usage, "
        "pg_catalog.has_schema_privilege(current_user, :schema_name, 'CREATE') AS schema_create "
        "FROM pg_catalog.pg_roles AS r "
        "WHERE r.rolname = current_user"
    )

    table_privs_query = text(
        "SELECT "
        "t.tablename AS table_name, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'SELECT') AS has_select, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'INSERT') AS has_insert, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'UPDATE') AS has_table_update, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'DELETE') AS has_delete, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'TRUNCATE') AS has_truncate, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'REFERENCES') AS has_references, "
        "pg_catalog.has_table_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'TRIGGER') AS has_trigger, "
        "pg_catalog.has_any_column_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'INSERT') AS has_any_col_insert, "
        "pg_catalog.has_any_column_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'UPDATE') AS has_any_col_update, "
        "pg_catalog.has_any_column_privilege(current_user, pg_catalog.format('%I.%I', t.schemaname, t.tablename), 'REFERENCES') AS has_any_col_references "
        "FROM pg_catalog.pg_tables AS t "
        "WHERE t.schemaname = :schema_name"
    )

    column_update_query = text(
        "SELECT "
        "c.table_name AS table_name, "
        "c.column_name AS column_name, "
        "pg_catalog.has_column_privilege("
        "    current_user, "
        "    pg_catalog.format('%I.%I', c.table_schema, c.table_name), "
        "    c.column_name, "
        "    'UPDATE'"
        ") AS can_update "
        "FROM information_schema.columns AS c "
        "WHERE c.table_schema = :schema_name"
    )

    try:
        with engine.connect() as conn:
            role_row = conn.execute(
                role_query,
                {"schema_name": schema_name},
            ).mappings().first()
            table_priv_rows = conn.execute(
                table_privs_query,
                {"schema_name": schema_name},
            ).mappings().all()
            updatable_column_rows = conn.execute(
                column_update_query,
                {"schema_name": schema_name},
            ).mappings().all()
    except SQLAlchemyError:
        raise DatabasePrivilegeError(
            "Bank Service startup refused: unable to verify runtime database privileges."
        ) from None

    evaluate_runtime_privileges(
        role_row=role_row,
        table_priv_rows=table_priv_rows,
        updatable_column_rows=updatable_column_rows,
    )
