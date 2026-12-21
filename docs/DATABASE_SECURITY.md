# FinGuard Database Security

> **Project Status:** Stage 1, Stage 2, and Stage 3 (`0010_beneficiary_allowlisted_at`, `0011_payment_reservations`) Database Security Implemented ([ADR 0005](adr/0005-append-only-enforcement.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md)).  
> Stage 1 established SQLAlchemy engine/session management, Alembic baseline `0001_baseline`, PostgreSQL roles (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`), `infra/db/grants.sql` & `infra/db/default_privileges.sql`, fail-closed runtime startup verification, Docker Compose PostgreSQL setup, and database-security tests. Stage 2 implemented domain tables (`beneficiaries`, `invoices`, `payments`), nullable indexed `audit_events.payment_id`, column-level `UPDATE` hardening (`grants.sql` + `db_security.py` + migrations through `0009_stage2_security_hardening`), append-only/transition/deferred double-entry & balance-reconciliation triggers, and the `0007_audit_hash_chain` PostgreSQL trigger. Stage 3 added `beneficiaries.allowlisted_at` + lifecycle triggers (`0010_beneficiary_allowlisted_at`) and `payment_reservations` + `pending_review` trigger/index hardening (`0011_payment_reservations`).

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

> **Current Migration Status:** Stage 1 (`0001_baseline`), Stage 2 migrations (including `0006_ledger_reconciliation`, `0007_audit_hash_chain`, `0008_column_level_update_grants`, and `0009_stage2_security_hardening`), and Stage 3 migrations (`0010_beneficiary_allowlisted_at` and current head `0011_payment_reservations`) are implemented under `services/bank/alembic/versions/` alongside `infra/db/grants.sql` and `services/bank/app/db_security.py`.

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
| **Authoritative Invoice & Beneficiary Storage** | Store original invoices and beneficiaries in the Bank Service DB with column-level immutability so Stage 3 gateway validates proposals against trusted records. | Stage 2 & Stage 3 Gateway Active |
| **Synthetic Data Only** | Use only generated/synthetic accounts, beneficiaries, invoices, and transactions. | Policy Active |

## 10. Resolved & Deferred Decisions

Stage 1/Stage 2 database security decisions resolved in [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md), [ADR 0005](adr/0005-append-only-enforcement.md), and [LEDGER_DESIGN.md](LEDGER_DESIGN.md):
- **Resolved:** PostgreSQL roles (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`) and local Docker/WSL `.env` separation.
- **Resolved:** Defense-in-depth append-only and integrity enforcement combining privilege `REVOKE`/column-level `UPDATE` grants (kept aligned across migrations, `grants.sql`, and catalog tests) with PostgreSQL row/statement immutability triggers, mandatory `payments` transition triggers, and commit-time deferred double-entry & `accounts.balance_minor` reconciliation triggers.
- **Deferred (Stage 5 Agent Service):** Whether the future Agent Service will later require its own separate, isolated persistence (e.g., for LangGraph checkpoints) completely distinct from the Bank Service database.

---

## 11. Stage 3 Gateway & Policy Database Security Requirements

Stage 3 introduces the Deterministic Security Gateway, policy evaluation, decision persistence, and concurrency reservations ([THREAT_MODEL.md](THREAT_MODEL.md), [POLICY_RULES.md](POLICY_RULES.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md)). PostgreSQL must enforce the following database security properties without introducing new PostgreSQL login roles or weakening Stage 1/2 least privilege:

1. **Policy Decision Persistence & Immutability:**
   - Every gateway decision (`ALLOW`, `DENY`, or `REVIEW`) must be recorded atomically with the `Payment` state update (`Payment.gateway_decision_audit_id` referencing `audit_events.id` with `ON DELETE RESTRICT`).
   - Any dedicated Stage 3 decision table introduced in a future migration (e.g., persisting per-rule verdicts, reason codes, and evidence snapshots) must be **strictly append-only** (`SELECT, INSERT` only for `finguard_bank_runtime`; zero `UPDATE`, `DELETE`, or `TRUNCATE` privileges, reinforced with `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers), matching `ledger_entries` and `audit_events`.
- **Dedicated `payment_reservations` Table & Concurrency Protection:**
   - `uq_payments_active_invoice` already guarantees at most one active/executed `Payment` per `invoice_id` at the PostgreSQL index layer (proposed to include `pending_review` once confirmed).
   - To protect available-balance (`POL-005`), cumulative spend (`POL-004`), and velocity (`POL-006`) checks against concurrent proposals across *different* invoices without Redis or background workers, Stage 3 introduces a dedicated **`payment_reservations`** table (`id`, `payment_id` UNIQUE FK `ON DELETE RESTRICT`, `source_account_id` FK `ON DELETE RESTRICT`, `amount_minor` `BIGINT > 0`, `currency = 'INR'`, `status IN ('active', 'released', 'consumed')`, `created_at`, `released_at`).
   - Gateway evaluation, reservation insertion, `Payment` status transition, and `AuditEvent` append execute inside **one atomic PostgreSQL transaction** under deterministic `SELECT ... FOR UPDATE` row locking (`Account` in ascending UUID order -> `Invoice` -> `Beneficiary` -> `Payment`).
   - `payment_reservations` financial terms (`payment_id`, `source_account_id`, `amount_minor`, `currency`, `created_at`) must be immutable after insert (column-level `GRANT UPDATE (status, released_at)` only after revoking table-level `UPDATE`, reinforced by `BEFORE UPDATE` trigger blocking `DELETE`/`TRUNCATE` and illegal status transitions).
   - Reservations do not autonomously expire in Stage 3; autonomous/TTL expiry depends on Stage 4 approval-expiry workflows (until Stage 4, `operator`/`admin` clear stale reservations via `/cancel`).
3. **Stage 3 Schema Extensions & Startup Privilege Guard Lockstep:**
   - `infra/db/default_privileges.sql` grants `SELECT, INSERT` automatically to `finguard_bank_runtime` on new tables created by `finguard_migrator`, while `services/bank/app/db_security.py` (`verify_runtime_database_privileges()`) **fails closed at startup** if any table outside `APPROVED_DOMAIN_INSERT_TABLES` grants `INSERT` or any unexpected column grants `UPDATE`.
   - Accordingly, Stage 3 migrations `0010_beneficiary_allowlisted_at` and `0011_payment_reservations` (and remediation migration `0012_proposal_attempt_windows` for bounded per-principal proposal-attempt rate-limit counters) updated `APPROVED_DOMAIN_INSERT_TABLES`, `APPROVED_MUTABLE_UPDATE_COLUMNS`, `infra/db/grants.sql`, and `services/bank/tests/db_security/test_roles.py` in lockstep, preserving zero `DELETE`/`TRUNCATE`/`TRIGGER`/`DDL` privileges for `finguard_bank_runtime`.
   - `beneficiaries.allowlisted_at` (for `POL-003` cooling-off) is enforced strictly via allowlist lifecycle triggers and column grants so unrelated updates cannot overwrite it.
   - `proposal_attempt_windows` holds at most one row per `(principal_type, principal_id)` with column-level `GRANT UPDATE (window_started_at, current_count, previous_count, last_rate_limit_audit_at, updated_at)` and immutable primary-key columns, avoiding unbounded storage growth without introducing Redis.
4. **Audit Event Integrity & Single Hash-Chain Reuse:**
   - Stage 3 **reuses** the Stage 2 `audit_events` table, `AuditService.append_event()`, `compute_audit_event_hash()`, and PostgreSQL trigger `0007_audit_hash_chain` (`pg_advisory_xact_lock`) as the **sole** audit hash chain—no second hash chain may be created.
   - Pre-gateway proposal validation rejections emit distinct `payment.proposal.rejected` (`outcome='denied'`) events in a separate transaction with `payment_id = NULL` (no fake `Payment` rows), keeping them semantically distinct from `gateway.payment.denied` and `gateway.payment.failed_closed`.
   - Policy/context/configuration failures while PostgreSQL is available commit `Payment.status = 'rejected'` and `AuditEvent(outcome='error')` atomically. Conversely, **if the PostgreSQL transaction fails and rolls back**, no durable `AuditEvent` is claimed to exist in DB (sanitized operational logging only).
   - Stage 3 exposes `GET /api/v1/audit-events/verify` (`audit:read`, `403`-denied to `agent_service`) backed by bounded-memory keyset-batched `AuditService.verify_chain()` to verify continuous sequence and digest integrity.
   - **Trust-Boundary Limitation (Database-Only Hash Chain):** Because `audit_events` and its verification reference live inside the same PostgreSQL database, the hash chain detects tampering by unprivileged runtime roles, application bugs, and storage corruption, **but cannot prove integrity against a privileged PostgreSQL superuser, table owner, or compromised DB host** capable of disabling triggers and rewriting the entire chain from `seq = 1`. Stronger tamper evidence requires an externally stored checkpoint or anchor (e.g., WORM storage or SIEM forwarding), which is not implemented in Stage 3 (see [THREAT_MODEL.md](THREAT_MODEL.md) Threat 16).
5. **Protection Against Direct SQL Bypass:**
   - Because `finguard_agent` does not exist and `finguard_bank_runtime` holds only column-level `UPDATE` grants, runtime sessions cannot mutate `Payment` financial terms (`invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`), `Invoice` terms, `Beneficiary` bank coordinates, or `payment_reservations` amounts.
   - The PostgreSQL `payments` `BEFORE UPDATE` transition trigger independently rejects illegal state jumps (such as `proposed -> executed`, `pending_review -> approved` skipping `gateway_approved`, or transitioning to `pending_review`/`gateway_approved` without `gateway_decision_audit_id IS NOT NULL`), ensuring even a buggy Bank Service code path cannot bypass the Security Gateway at the database layer.
