"""Fail-closed runtime database privilege verification for Bank Service startup.

Verifies actual PostgreSQL role attributes, database/schema privileges, and
table grants via system catalogs rather than trusting username strings.
"""

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

_FORBIDDEN_TABLE_PRIVILEGES = frozenset({"DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"})
_APPEND_ONLY_OR_MIGRATION_TABLES = frozenset(
    {"ledger_entries", "audit_events", "alembic_version"}
)


class DatabasePrivilegeError(RuntimeError):
    """Raised when the configured runtime database role violates least privilege."""


def verify_runtime_database_privileges(
    engine: Engine,
    *,
    schema_name: str = "public",
) -> None:
    """Verify the runtime Engine's PostgreSQL identity has strictly least privilege.

    Fails closed on non-PostgreSQL engines, connection/query failures, superuser
    attributes, schema/database CREATE privileges, or forbidden table grants.
    Never includes database URLs or credentials in raised error messages.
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
        "has_database_privilege(current_user, current_database(), 'CONNECT') AS db_connect, "
        "has_database_privilege(current_user, current_database(), 'CREATE') AS db_create, "
        "has_database_privilege(current_user, current_database(), 'TEMP') AS db_temp, "
        "has_schema_privilege(current_user, :schema_name, 'USAGE') AS schema_usage, "
        "has_schema_privilege(current_user, :schema_name, 'CREATE') AS schema_create "
        "FROM pg_roles AS r "
        "WHERE r.rolname = current_user"
    )
    table_grants_query = text(
        "SELECT table_name, privilege_type "
        "FROM information_schema.role_table_grants "
        "WHERE grantee = current_user "
        "AND table_schema = :schema_name"
    )

    try:
        with engine.connect() as conn:
            role_row = conn.execute(
                role_query,
                {"schema_name": schema_name},
            ).mappings().first()
            table_grants = conn.execute(
                table_grants_query,
                {"schema_name": schema_name},
            ).mappings().all()
    except SQLAlchemyError:
        raise DatabasePrivilegeError(
            "Bank Service startup refused: unable to verify runtime database privileges."
        ) from None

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
        ("db_create", "database CREATE privilege is prohibited at runtime"),
        ("db_temp", "database TEMP privilege is prohibited at runtime"),
        ("schema_create", "schema CREATE privilege is prohibited at runtime"),
    )
    for key, reason in excessive_flags:
        if bool(role_row[key]):
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: {reason}."
            )

    if not bool(role_row["db_connect"]) or not bool(role_row["schema_usage"]):
        raise DatabasePrivilegeError(
            "Bank Service startup refused: runtime role lacks required CONNECT or schema USAGE privilege."
        )

    for grant in table_grants:
        table_name = str(grant["table_name"])
        privilege = str(grant["privilege_type"]).upper()
        if privilege in _FORBIDDEN_TABLE_PRIVILEGES:
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden {privilege} privilege on table '{table_name}'."
            )
        if table_name in _APPEND_ONLY_OR_MIGRATION_TABLES and privilege == "UPDATE":
            raise DatabasePrivilegeError(
                f"Bank Service startup refused: forbidden UPDATE privilege on protected table '{table_name}'."
            )
