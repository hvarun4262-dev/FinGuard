-- Default privileges for future tables and sequences created by finguard_migrator.
--
-- Why this matters:
--   GRANT ... ON ALL TABLES only applies to objects that already exist when
--   grants.sql runs. Because Alembic (running as finguard_migrator) creates new
--   tables and sequences in future migrations, ALTER DEFAULT PRIVILEGES ensures
--   those future objects automatically grant minimal runtime permissions to
--   finguard_bank_runtime without manual privilege leakage.
--
-- Note for future migrations:
--   Append-only tables (such as ledger_entries and audit_logs) and
--   alembic_version must explicitly REVOKE UPDATE from finguard_bank_runtime
--   when created.

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    REVOKE ALL ON TABLES FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE ON TABLES TO finguard_bank_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO finguard_bank_runtime;
