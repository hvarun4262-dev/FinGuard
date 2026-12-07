# FinGuard Database Security

> **Project Status:** Planning / Pre-Implementation (Stage 1 preparation).  
> No database tables, PostgreSQL roles, SQL scripts, or Alembic migrations have been created yet. All controls described below are **planned** for Stage 1 and beyond.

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
2. **Database Role Level (Planned):** Within the Bank Service, database permissions should be scoped so that:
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

*(Exact PostgreSQL role names, credential injection mechanisms, and SQL privilege grants are **open decisions** to be finalized when Stage 1 database setup is approved.)*

## 6. Why the Future Agent Service Must Not Have Database Access

Granting the Agent Service direct access to the bank database—even read-only access or limited table access—would weaken FinGuard's security guarantees:

1. **Bypassing the Deterministic Security Gateway:** If the agent held database write credentials, a prompt-injected or malfunctioning agent could insert ledger entries, mark proposals as approved, or alter invoice amounts without passing through gateway validation.
2. **Beneficiary & Bank Detail Tampering:** FinGuard requires that the agent must never create, modify, or delete beneficiaries or bank details. Removing database access enforces this structurally rather than relying on LLM prompt instructions.
3. **Blast Radius Containment:** If the Agent Service is compromised via untrusted invoice text or a dependency vulnerability, database credential isolation ensures the attacker cannot exfiltrate raw database contents or run arbitrary SQL queries.
4. **Enforcing Auditability:** Routing every interaction through the Bank Service API guarantees a single, auditable chokepoint where all proposals, rejections, and approvals are logged consistently.

## 7. Intended Database Security Controls (Planned)

The following controls are planned for Stage 1 implementation:

| Control | Intended Purpose | Status |
|---|---|---|
| **Bank Service Exclusive DB Ownership** | Only the Bank Service holds DB credentials and connects to PostgreSQL. | Planned |
| **Runtime vs. Migration Privilege Separation** | Prevent the runtime app from altering schemas; restrict Alembic DDL to migration runs. | Planned |
| **Append-Only Ledger & Audit Tables** | Ensure committed financial ledger entries and audit records cannot be updated or deleted. | Planned |
| **Idempotency / Replay Constraints** | Enforce uniqueness on transaction/idempotency identifiers to block duplicate execution at the DB level as well as the gateway level. | Planned |
| **Authoritative Invoice & Beneficiary Storage** | Store original invoices and beneficiaries in the Bank Service DB so the gateway validates proposals against trusted records. | Planned |
| **Synthetic Data Only** | Use only generated/synthetic accounts, beneficiaries, invoices, and transactions. | Policy Active |

## 8. Open Decisions

The following details are not yet settled and will be decided before Stage 1 database implementation:
- Exact PostgreSQL role names for migration vs. runtime connections.
- Exact mechanism for enforcing append-only behavior on ledger/audit tables (e.g., role privileges, database triggers, or both).
- Whether the future Agent Service will later require its own separate, isolated storage (e.g., for LangGraph state) completely distinct from the Bank Service database.
- Exact environment variable and secret-management conventions for local Docker/WSL development.
