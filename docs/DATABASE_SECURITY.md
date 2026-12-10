# FinGuard Database Security

> **Project Status:** Stage 1 Database Security Foundation Completed; Stage 2 Schema, Column-Level Grants & Trigger Design Approved ([ADR 0005](adr/0005-append-only-enforcement.md)).  
> Stage 1 established SQLAlchemy engine/session management, empty Alembic baseline `0001_baseline`, PostgreSQL roles (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`), `infra/db/grants.sql` & `infra/db/default_privileges.sql`, fail-closed runtime startup verification, Docker Compose PostgreSQL setup, and Stage 1 database-security tests. Stage 2 domain tables (`beneficiaries`, `invoices`, `payments`), nullable indexed `audit_events.payment_id`, column-level `UPDATE` hardening, and append-only/deferred double-entry & balance-reconciliation triggers are **approved and pending Stage 2 migration `0002` implementation**.

## 1. Purpose

This document defines the database security model for FinGuard's simulated bank database. Because FinGuard models a financial institution, protecting data integrity—especially preventing unauthorized transfers, beneficiary tampering, and ledger alteration—is a primary requirement.

## 2. Database Ownership

- **Single Owner:** The **Bank Service** exclusively owns the simulated bank PostgreSQL database.
- **No Shared Database Access:** No other service—including the future **Agent Service** and the frontend—may connect directly to the bank database.
- **Schema Authority:** All tables, constraints, and migrations (via SQLAlchemy and Alembic) belong to the Bank Service repository boundary.

## 3. Database Access Separation

FinGuard enforces strict separation between services at the data layer:

- **API-Only Integration:** External callers (and the future Agent Service) interact with financial state solely through the Bank Service HTTP API.
- **Credential Isolation:** Database connection strings and credentials are provided *only* to the Bank Service environment (see [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md)).
- **Network / Container Isolation (Planned):** When containerized via Docker through WSL, database network exposure should be restricted so that only authorized Bank Service processes (and explicit administrative/migration workflows) can reach PostgreSQL.

## 4. Least-Privilege Principles

**Least privilege** means every component and database identity receives only the minimum permissions required to perform its intended job, and nothing more.

In FinGuard, least-privilege applies at two levels:
1. **Service Level:** The Agent Service has **zero** database privileges because it does not need direct database access to propose actions.
2. **Database Role Level (Stage 1 Roles Active; Stage 2 Column-Level Hardening Approved):** Within the Bank Service, database permissions should be scoped so that:
   - Application runtime connections can only read and write the specific tables and operations required for normal API handling.
   - Append-only tables (such as the financial ledger and audit log) must not allow updates or deletes during normal runtime.
   - Schema modification privileges (`CREATE`, `ALTER`, `DROP` tables) are withheld from the runtime application role.

## 5. Application Runtime vs. Migration Privileges

Separating **runtime** privileges from **migration** privileges is a standard backend security control:

- **Migration Privileges (Alembic):**
  - Used only during controlled schema setup or upgrade steps.
  - Permitted to create, alter, and manage tables, indexes, and constraints.
  - Should not be used by the running FastAPI web server.
- **Application Runtime Privileges (FastAPI):**
  - Used by the Bank Service while serving API requests.
  - Restricted to data manipulation operations (such as reading records and inserting new rows), with **no** ability to alter schema structure or drop tables.
  - Even if a bug or injection vulnerability occurred in the application layer, the runtime connection could not destroy or restructure the database schema.

*(Stage 1 finalized roles `finguard_db_owner`, `finguard_migrator`, and `finguard_bank_runtime` with deny-by-default table `SELECT, INSERT` (`infra/db/grants.sql`, `infra/db/default_privileges.sql`). Under approved Stage 2 Decision #2 ([LEDGER_DESIGN.md](LEDGER_DESIGN.md) §7.5 & [ADR 0005](adr/0005-append-only-enforcement.md)), migrations revoke Stage 1 table-level `UPDATE` and apply explicit column-level `GRANT UPDATE (...)` only on approved mutable columns—because PostgreSQL `ALTER DEFAULT PRIVILEGES` cannot express column-level grants—verified by catalog tests detecting unexpected `UPDATE` privileges.)*

## 6. Bank Service Migration Workflow (Alembic)

All schema migrations live under `services/bank/alembic/` and belong exclusively to the **Bank Service**. The future **Agent Service** must never receive migration credentials or run Alembic commands.

> **Current Migration Status:** Only the empty Stage 1 baseline revision (`0001_baseline`) exists in Alembic. Stage 1 ORM models (`Account`, `Transaction`, `LedgerEntry`, `AuditEvent`) exist in `services/bank/app/models/`, and approved Stage 2 tables, column-level `UPDATE` grants, and database triggers await Stage 2 migration `0002`.

Once `FINGUARD_BANK_MIGRATION_DATABASE_URL` (pointing to `finguard_migrator`) is configured in your shell and a target PostgreSQL instance is available, run Alembic commands from `services/bank`. Alembic reads `FINGUARD_BANK_MIGRATION_DATABASE_URL` exclusively and never falls back to `FINGUARD_BANK_DATABASE_URL`:

- **Generate a migration (after adding or updating SQLAlchemy models inheriting from `Base`):**
  ```powershell
  alembic revision --autogenerate -m "describe_change"
  ```
  *(Use `alembic revision -m "describe_change"` without `--autogenerate` for manual or data-only migrations.)*

- **Review a migration before applying it:**
  1. Open the newly generated file in `services/bank/alembic/versions/` and verify both `upgrade()` and `downgrade()` match your exact intent (never apply an autogenerated migration blindly).
  2. Optionally preview the SQL without executing it using offline mode:
     ```powershell
     alembic upgrade head --sql
     ```

- **Apply migrations:**
  ```powershell
  alembic upgrade head
  ```

- **Check the current migration revision and history:**
  ```powershell
  alembic current
  alembic history --verbose
  ```

- **Roll back one migration (where supported):**
  ```powershell
  alembic downgrade -1
  ```
  *(Note: Only roll back when a migration's `downgrade()` step is safe and supported; destructive schema drops or append-only audit/ledger changes require extra care.)*

## 7. Local PostgreSQL Environment (Docker through WSL)

### Prerequisites
- Docker Desktop (configured with the WSL2 backend) or Docker Engine running inside WSL.
- Docker Compose v2 (`docker compose`).
- Existing Python virtual environment for `services/bank`.

### Configure Local Environment Variables
1. Copy `.env.example` to `.env` in the repository root (`.gitignore` already ignores `.env`; never commit it).
2. Replace every `CHANGE_ME_*` placeholder in `.env` with distinct local passwords for the bootstrap admin, `finguard_migrator`, and `finguard_bank_runtime`.
3. Keep `FINGUARD_BANK_DATABASE_URL` pointed at `finguard_bank_runtime` for Bank Service runtime execution, and set `FINGUARD_BANK_MIGRATION_DATABASE_URL` to `finguard_migrator` for Alembic schema migrations. On startup, Bank Service enforces a fail-closed privilege guard verifying the runtime identity is not a superuser and lacks `CREATE` or forbidden table privileges.

### Start, Inspect Health, and Stop PostgreSQL
Run from the repository root in PowerShell (or use the `Makefile` targets `make db-up`, `make db-status`, `make db-down` inside WSL):
```powershell
# Start PostgreSQL in the background (first run initializes roles via infra/db/init_roles.sh)
docker compose up -d postgres

# Check container status and confirm the health status shows "(healthy)"
docker compose ps postgres

# Optional direct readiness probe inside the container
docker compose exec postgres sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB" -h 127.0.0.1 -p 5432'

# Stop PostgreSQL while preserving the named data volume
docker compose down
```

### Run Live PostgreSQL Tests
Because `.env` is not loaded automatically into your PowerShell session or Pytest, export the test URLs in PowerShell (or run `make test-bank-postgres` in WSL) before running Pytest against `services/bank`:
```powershell
cd services\bank
pytest -v -m postgres
```

## 8. Why the Future Agent Service Must Not Have Database Access

Granting the Agent Service direct access to the bank database—even read-only access or limited table access—would weaken FinGuard's security guarantees:

1. **Bypassing the Deterministic Security Gateway:** If the agent held database write credentials, a prompt-injected or malfunctioning agent could insert ledger entries, mark proposals as approved, or alter invoice amounts without passing through gateway validation.
2. **Beneficiary & Bank Detail Tampering:** FinGuard requires that the agent must never create, modify, or delete beneficiaries or bank details. Removing database access enforces this structurally rather than relying on LLM prompt instructions.
3. **Blast Radius Containment:** If the Agent Service is compromised via untrusted invoice text or a dependency vulnerability, database credential isolation ensures the attacker cannot exfiltrate raw database contents or run arbitrary SQL queries.
4. **Enforcing Auditability:** Routing every interaction through the Bank Service API guarantees a single, auditable chokepoint where all proposals, rejections, and approvals are logged consistently.

## 9. Database Security Controls (Stage 1 Baseline & Approved Stage 2 Hardening)

The following controls enforce least privilege across Stage 1 foundations and approved Stage 2 hardening:

| Control | Intended Purpose | Status |
|---|---|---|
| **Bank Service Exclusive DB Ownership** | Only the Bank Service holds DB credentials and connects to PostgreSQL (no Agent DB role exists). | Active (Stage 1 Foundation) |
| **Runtime vs. Migration Privilege Separation** | Prevent the runtime app from altering schemas; separate `FINGUARD_BANK_DATABASE_URL` (`finguard_bank_runtime`) from `FINGUARD_BANK_MIGRATION_DATABASE_URL` (`finguard_migrator`) and enforce a fail-closed startup privilege guard. | Active (Stage 1 Foundation) |
| **Deny-by-Default Grants & Column-Level `UPDATE` Hardening** | `default_privileges.sql` grants table-level `SELECT, INSERT` only (`ALTER DEFAULT PRIVILEGES` cannot express column-level grants). Stage 2 migrations explicitly `REVOKE` Stage 1 table-level `UPDATE`, apply column-level `GRANT UPDATE (...)` only on permitted columns, stay aligned with `grants.sql` and `test_roles.py`, and include catalog tests detecting any unexpected `UPDATE` privileges. | Stage 1 Baseline Active; Stage 2 Column Hardening Approved |
| **Append-Only, Transition & Balance-Reconciliation Triggers + Hash Chain** | `ledger_entries` and `audit_events` grant no runtime `UPDATE`/`DELETE`/`TRUNCATE` and gain Stage 2 row/statement triggers; `payments` requires a mandatory `BEFORE UPDATE` transition trigger (grants cannot enforce legal state progressions); deferred constraint triggers verify balanced entries and `accounts.balance_minor == ledger-derived balance` at `COMMIT`; `audit_events` hash chain includes nullable indexed `payment_id` FK (`ON DELETE RESTRICT`). | Stage 1 Hash Chain Active; Stage 2 Triggers & `payment_id` FK Approved |
| **Idempotency / Replay Constraints** | Enforce unique `idempotency_key` on `payments` and `transactions`, partial unique `reverses_transaction_id` (`WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')`), and single active/executed payment per invoice (`uq_payments_active_invoice`). | Stage 2 Approved |
| **Authoritative Invoice & Beneficiary Storage** | Store original invoices and beneficiaries in the Bank Service DB with column-level immutability so Stage 3 gateway validates proposals against trusted records. | Stage 2 Approved (Stage 3 Gateway Pending) |
| **Synthetic Data Only** | Use only generated/synthetic accounts, beneficiaries, invoices, and transactions. | Policy Active |

## 10. Resolved & Deferred Decisions

Stage 1/Stage 2 database security decisions resolved in [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md), [ADR 0005](adr/0005-append-only-enforcement.md), and [LEDGER_DESIGN.md](LEDGER_DESIGN.md):
- **Resolved:** PostgreSQL roles (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`) and local Docker/WSL `.env` separation.
- **Resolved:** Defense-in-depth append-only and integrity enforcement combining privilege `REVOKE`/column-level `UPDATE` grants (kept aligned across migrations, `grants.sql`, and catalog tests) with PostgreSQL row/statement immutability triggers, mandatory `payments` transition triggers, and commit-time deferred double-entry & `accounts.balance_minor` reconciliation triggers.
- **Deferred (Stage 5 Agent Service):** Whether the future Agent Service will later require its own separate, isolated persistence (e.g., for LangGraph checkpoints) completely distinct from the Bank Service database.
