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

-- Runtime receives only SELECT and INSERT by default (no DELETE, TRUNCATE,
-- REFERENCES, TRIGGER, and no blanket UPDATE).
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA public TO finguard_bank_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO finguard_bank_runtime;

-- Explicitly revoke table-level UPDATE and grant column-level UPDATE only
-- on approved mutable columns (ADR 0005 / docs/LEDGER_DESIGN.md §7.5).
-- Append-only tables (ledger_entries, audit_events) and alembic_version never get UPDATE.
DO $$
BEGIN
    IF to_regclass('public.accounts') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE ON TABLE public.accounts FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (balance_minor, status, updated_at) ON TABLE public.accounts TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.transactions') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE ON TABLE public.transactions FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, current_attempt_id, executed_at) ON TABLE public.transactions TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.beneficiaries') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, is_allowlisted, allowlisted_at, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.invoices') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE ON TABLE public.invoices FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, updated_at) ON TABLE public.invoices TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.payments') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE ON TABLE public.payments FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, rejection_reason, failure_reason, cancellation_reason, gateway_decision_audit_id, approval_id, transaction_id, updated_at, executed_at, reversed_at) ON TABLE public.payments TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.payment_reservations') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.payment_reservations FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, released_at) ON TABLE public.payment_reservations TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.proposal_attempt_windows') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.proposal_attempt_windows FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (window_started_at, current_count, previous_count, last_rate_limit_audit_at, updated_at) ON TABLE public.proposal_attempt_windows TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.approvals') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.approvals FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, consumed_at, revoked_at, revocation_reason, updated_at) ON TABLE public.approvals TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.review_clearances') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.review_clearances FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, invalidated_at, invalidation_reason, consumed_at, updated_at) ON TABLE public.review_clearances TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.payment_executions') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.payment_executions FROM finguard_bank_runtime';
        EXECUTE 'GRANT UPDATE (status, transaction_id, failure_code, failure_reason, updated_at, completed_at, reconciled_at, reconciled_by, audit_event_id) ON TABLE public.payment_executions TO finguard_bank_runtime';
    END IF;
    IF to_regclass('public.ledger_entries') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.ledger_entries FROM finguard_bank_runtime';
    END IF;
    IF to_regclass('public.audit_events') IS NOT NULL THEN
        EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events FROM finguard_bank_runtime';
    END IF;
    IF to_regclass('public.alembic_version') IS NOT NULL THEN
        EXECUTE 'REVOKE ALL ON TABLE public.alembic_version FROM finguard_bank_runtime';
    END IF;
END
$$;
