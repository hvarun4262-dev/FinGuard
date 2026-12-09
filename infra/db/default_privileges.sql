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
--   Default privileges follow deny-by-default for UPDATE/DELETE/TRUNCATE.
--   Future tables created by finguard_migrator grant ONLY SELECT and INSERT
--   to finguard_bank_runtime; mutable tables requiring UPDATE (such as
--   accounts and transactions) must receive explicit GRANT UPDATE in their
--   migration and grants.sql.

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    REVOKE ALL ON TABLES FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM PUBLIC;

-- PostgreSQL default privileges are additive; explicitly revoke prior global and
-- schema-level defaults for finguard_bank_runtime before granting SELECT, INSERT.
ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator
    REVOKE ALL ON TABLES FROM finguard_bank_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    REVOKE ALL ON TABLES FROM finguard_bank_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator
    REVOKE ALL ON SEQUENCES FROM finguard_bank_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM finguard_bank_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    GRANT SELECT, INSERT ON TABLES TO finguard_bank_runtime;

ALTER DEFAULT PRIVILEGES FOR ROLE finguard_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO finguard_bank_runtime;
