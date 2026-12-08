#!/usr/bin/env bash
# Initialize FinGuard PostgreSQL roles, database ownership, grants, and default privileges.
#
# Intended execution context:
#   Run manually inside WSL (or a PostgreSQL client/bootstrap container) against a
#   running PostgreSQL instance using an administrative/bootstrap account.
#
# Required environment variables:
#   FINGUARD_DB_NAME               Target simulated bank database name (valid SQL identifier).
#   FINGUARD_DB_ADMIN_USER         Bootstrap PostgreSQL admin/superuser username.
#   FINGUARD_DB_ADMIN_PASSWORD     Password for the bootstrap admin user.
#   FINGUARD_MIGRATOR_PASSWORD     Password for the Alembic migration role (finguard_migrator).
#   FINGUARD_BANK_RUNTIME_PASSWORD Password for the runtime role (finguard_bank_runtime).
#
# Optional environment variables:
#   FINGUARD_DB_HOST                  PostgreSQL host (default: localhost)
#   FINGUARD_DB_PORT                  PostgreSQL port (default: 5432)
#   FINGUARD_DB_ADMIN_MAINTENANCE_DB  Maintenance database for initial connection (default: postgres)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cleanup() {
    unset PGPASSWORD || true
    unset FINGUARD_DB_ADMIN_PASSWORD || true
    unset FINGUARD_MIGRATOR_PASSWORD || true
    unset FINGUARD_BANK_RUNTIME_PASSWORD || true
}
trap cleanup EXIT

require_env() {
    local var_name="$1"
    if [[ -z "${!var_name:-}" ]]; then
        echo "Error: required environment variable '$var_name' is not set or empty." >&2
        exit 1
    fi
}

require_env "FINGUARD_DB_NAME"
require_env "FINGUARD_DB_ADMIN_USER"
require_env "FINGUARD_DB_ADMIN_PASSWORD"
require_env "FINGUARD_MIGRATOR_PASSWORD"
require_env "FINGUARD_BANK_RUNTIME_PASSWORD"

if ! [[ "$FINGUARD_DB_NAME" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
    echo "Error: FINGUARD_DB_NAME must be a valid PostgreSQL identifier (letters, digits, underscores)." >&2
    exit 1
fi

DB_HOST="${FINGUARD_DB_HOST:-localhost}"
DB_PORT="${FINGUARD_DB_PORT:-5432}"
MAINTENANCE_DB="${FINGUARD_DB_ADMIN_MAINTENANCE_DB:-postgres}"

if ! command -v psql >/dev/null 2>&1; then
    echo "Error: 'psql' client is required but was not found in PATH." >&2
    exit 1
fi

# Supply bootstrap password via PGPASSWORD so no password appears in process args.
export PGPASSWORD="$FINGUARD_DB_ADMIN_PASSWORD"

# Escape single quotes for safe PostgreSQL string literals (standard_conforming_strings=on).
escaped_migrator_pw="${FINGUARD_MIGRATOR_PASSWORD//\'/\'\'}"
escaped_runtime_pw="${FINGUARD_BANK_RUNTIME_PASSWORD//\'/\'\'}"

echo "Initializing FinGuard PostgreSQL roles and database '$FINGUARD_DB_NAME' on $DB_HOST:$DB_PORT..."

# Step 1: Idempotently create or update the three Bank Service roles (no Agent Service role).
psql \
    -X \
    -h "$DB_HOST" \
    -p "$DB_PORT" \
    -U "$FINGUARD_DB_ADMIN_USER" \
    -d "$MAINTENANCE_DB" \
    -v ON_ERROR_STOP=1 \
    --quiet <<SQL
DO \$finguard_role_setup\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_db_owner') THEN
        CREATE ROLE finguard_db_owner WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    ELSE
        ALTER ROLE finguard_db_owner WITH NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_migrator') THEN
        CREATE ROLE finguard_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped_migrator_pw}';
    ELSE
        ALTER ROLE finguard_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped_migrator_pw}';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
        CREATE ROLE finguard_bank_runtime WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped_runtime_pw}';
    ELSE
        ALTER ROLE finguard_bank_runtime WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '${escaped_runtime_pw}';
    END IF;
END
\$finguard_role_setup\$;

SELECT format('CREATE DATABASE %I OWNER finguard_db_owner', '${FINGUARD_DB_NAME}')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '${FINGUARD_DB_NAME}')\gexec
SQL

# Step 2: Apply explicit database, schema, and existing-object permissions.
psql \
    -X \
    -h "$DB_HOST" \
    -p "$DB_PORT" \
    -U "$FINGUARD_DB_ADMIN_USER" \
    -d "$FINGUARD_DB_NAME" \
    -v ON_ERROR_STOP=1 \
    --quiet \
    -f "$SCRIPT_DIR/grants.sql"

# Step 3: Apply default privileges for future tables and sequences created by finguard_migrator.
psql \
    -X \
    -h "$DB_HOST" \
    -p "$DB_PORT" \
    -U "$FINGUARD_DB_ADMIN_USER" \
    -d "$FINGUARD_DB_NAME" \
    -v ON_ERROR_STOP=1 \
    --quiet \
    -f "$SCRIPT_DIR/default_privileges.sql"

echo "FinGuard PostgreSQL role initialization complete."
