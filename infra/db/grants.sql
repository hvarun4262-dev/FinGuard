-- Explicit least-privilege database, schema, and object grants for FinGuard Bank Service.
-- Executed against the target bank database after roles exist.
-- No passwords or credentials belong in this file.

-- 1. Database ownership and connection boundaries:
--    Assign ownership of the bank database to the NOLOGIN owner role, revoke
--    default PUBLIC connect/temp access, and grant minimum database privileges.
DO $$
DECLARE
    target_db text := current_database();
BEGIN
    EXECUTE format('ALTER DATABASE %I OWNER TO finguard_db_owner', target_db);
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', target_db);
    EXECUTE format('GRANT CONNECT, TEMP ON DATABASE %I TO finguard_migrator', target_db);
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO finguard_bank_runtime', target_db);
END
$$;

-- 2. Schema boundary:
--    Ensure finguard_db_owner owns schema public, prevent unprivileged PUBLIC
--    object creation, allow finguard_migrator to create/alter objects during
--    Alembic migrations, and allow finguard_bank_runtime only name lookup (USAGE).
ALTER SCHEMA public OWNER TO finguard_db_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT USAGE, CREATE ON SCHEMA public TO finguard_migrator;
GRANT USAGE ON SCHEMA public TO finguard_bank_runtime;

-- 3. Existing objects in schema public (defensive for repeatable runs):
--    Remove any broad PUBLIC grants and apply least-privilege DML to runtime.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM finguard_bank_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM finguard_bank_runtime;

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO finguard_migrator;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO finguard_migrator;

-- Runtime receives only SELECT, INSERT, UPDATE (no DELETE, TRUNCATE, REFERENCES, TRIGGER).
-- Future append-only tables (e.g., ledger and audit tables) must additionally REVOKE UPDATE.
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO finguard_bank_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO finguard_bank_runtime;

-- Ensure the Bank Service runtime cannot tamper with Alembic version tracking if present.
DO $$
BEGIN
    IF to_regclass('public.alembic_version') IS NOT NULL THEN
        EXECUTE 'REVOKE ALL ON TABLE public.alembic_version FROM finguard_bank_runtime';
    END IF;
END
$$;
