# FinGuard
### Secure Agentic Financial Operations Platform

FinGuard is a simulated financial operations platform designed to demonstrate how AI agents can assist with financial workflows while deterministic security controls enforce authorization, policy compliance, and transaction integrity.

The platform is being developed around one central principle:

> **The AI agent proposes. The deterministic security gateway authorizes.**

AI agents may interpret documents, retrieve policies, and propose financial actions. However, they must never independently authorize or execute financial operations. All permitted actions must pass deterministic security checks inside the trusted Bank Service.

---

## Project Objective

Build a secure agentic system that can:

- Analyze synthetic invoices and financial requests.
- Generate structured payment proposals.
- Validate proposals against authoritative financial records.
- Request human approval.
- Execute permitted transactions in a simulated banking environment.
- Maintain an auditable financial history.
- Evaluate the system against malicious or manipulated inputs.

This project is strictly a simulation. It does not connect to real banks or move real money.

## Core Architectural Principle

**The AI agent proposes. The deterministic security gateway authorizes.**

The AI agent is treated as an untrusted proposer. The Bank Service is the trusted boundary responsible for protecting financial state and enforcing deterministic security rules.

Even if an AI model produces an incorrect or malicious proposal, the security gateway must independently validate it before any financial state change is allowed.

---

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React + TypeScript |
| Backend | Python + FastAPI |
| Agent orchestration | LangGraph |
| Database | PostgreSQL |
| ORM | SQLAlchemy |
| Database migrations | Alembic |
| Testing | Pytest |
| Containers | Docker through WSL |
| Policy retrieval | PostgreSQL Full-Text Search |
| Optional LLM | Gemini Developer API |

The stack is intentionally lightweight and designed to work within a zero-software-cost constraint.

## Architecture Overview

The planned platform has two primary services:

### 1. Bank Service — Trusted Core

The Bank Service owns the simulated banking database and enforces financial security.

Responsibilities include:

- Managing simulated accounts and financial records.
- Enforcing deterministic authorization rules.
- Validating payment proposals.
- Verifying human approvals.
- Preventing duplicate and replayed transactions.
- Maintaining financial ledger and audit records.
- Exposing controlled APIs to external services.

### 2. Agent Service — Untrusted Proposer

The Agent Service will use LangGraph to orchestrate AI-assisted financial workflows.

Responsibilities will include:

- Interpreting synthetic invoices and operational requests.
- Retrieving relevant policy information.
- Preparing structured payment proposals.
- Submitting proposals to the Bank Service.
- Supporting human-in-the-loop workflows.

The Agent Service will not receive direct database credentials or authority to independently authorize financial actions.

### Trust Boundary

```text
       Synthetic Invoices / Emails
                  |
                  v
       +-----------------------+
       |     Agent Service     |
       |                       |
       | LangGraph + Optional  |
       |       Gemini          |
       |                       |
       |  Proposes Actions     |
       +-----------+-----------+
                   |
                   | Bank Service API
                   v
       +-----------------------+
       |     Bank Service      |
       |                       |
       | Deterministic Security|
       |       Gateway         |
       |                       |
       | Validates & Authorizes|
       +-----------+-----------+
                   |
                   v
       +-----------------------+
       |      PostgreSQL       |
       |                       |
       | Accounts              |
       | Transactions          |
       | Ledger Entries        |
       | Audit Events          |
       +-----------------------+
```

---

## Development Status

<details>
<summary><strong>Stage 1 — Bank Service Foundation</strong> — Complete</summary>

The first stage establishes the backend and database security foundation before implementing the complete financial workflow or introducing AI agents.

Implemented:

- FastAPI Bank Service application foundation.
- Environment-based application configuration.
- SQLAlchemy database engine and session infrastructure.
- Alembic migration configuration and initial baseline revision.
- PostgreSQL Docker Compose configuration.
- Database role separation:
  - `finguard_db_owner`
  - `finguard_migrator`
  - `finguard_bank_runtime`
- Explicit database and schema permission grants.
- Least-privilege runtime database access.
- Fail-closed runtime database privilege verification during application startup.
- Initial SQLAlchemy domain models:
  - Account
  - Transaction
  - Ledger Entry
  - Audit Event
- Financial data integrity constraints, including positive transaction amounts, INR-only currency, non-negative account balances, and valid account relationships.
- Integer paise representation for monetary values.
- SHA-256 audit-event hash calculation and hash-chain data foundations.
- Pytest unit and integration test structure.
- Local Docker-based PostgreSQL development environment.

**Test status:** 86 tests passed in the reported Stage 1 test run.

</details>

<details>
<summary><strong>Stage 2 — Financial Domain and Security Workflow</strong> — Planned</summary>

Planned work:

- Implement the financial domain database schema through reviewed migrations.
- Develop invoice and beneficiary domain entities.
- Implement payment proposal workflows.
- Build deterministic security validation.
- Implement human approval and cryptographic approval binding.
- Enforce transaction state transitions.
- Implement simulated transaction execution.
- Enforce atomic double-entry ledger posting.
- Implement append-only ledger and audit enforcement.
- Strengthen idempotency and replay protection.

</details>

<details>
<summary><strong>Stage 3 — Agent Service</strong> — Planned</summary>

Planned work:

- LangGraph-based agent orchestration.
- Invoice and request interpretation.
- Policy retrieval using PostgreSQL Full-Text Search.
- Structured payment proposal generation.
- Optional Gemini Developer API integration.
- Deterministic mock LLM for testing.
- Graceful handling of external LLM failures.
- Human-in-the-loop workflow integration.

</details>

<details>
<summary><strong>Stage 4 — Frontend Dashboard</strong> — Planned</summary>

Planned work:

- React + TypeScript dashboard.
- Financial workflow visibility.
- Payment proposal review.
- Human approval interface.
- Transaction and ledger explorer.
- Audit history viewer.
- Agent execution monitoring.

</details>

<details>
<summary><strong>Stage 5 — Security Evaluation and Replay</strong> — Planned</summary>

Planned work:

- Security evaluation framework.
- Comparison of:
  - No security guard.
  - LLM-based security judge.
  - Deterministic security gateway.
- Repeated benchmark trials.
- Prompt-injection and malicious-input scenarios.
- Static benchmark replay.
- Evaluation reports and metrics.

</details>

---

## Security Principles

1. **AI is not an authority:** The agent cannot independently authorize financial actions.
2. **Independent validation:** The Bank Service validates proposals against authoritative records.
3. **Invoice integrity:** Payment details must match the original invoice.
4. **Beneficiary protection:** The agent cannot modify beneficiary or bank details.
5. **Approval binding:** Human approval must be cryptographically bound to exact transaction details.
6. **Replay protection:** Duplicate or replayed transactions must be rejected.
7. **Ledger integrity:** Financial ledger records must be protected against unauthorized modification or deletion.
8. **Auditability:** Financial and security operations must be traceable.
9. **Untrusted input handling:** Invoice, vendor, and email content must never override system instructions or security policies.
10. **Least privilege:** Each service and database role receives only the permissions it requires.

## Database Security Model

FinGuard separates database ownership, migration access, and application runtime access.

| Database role | Responsibility |
|---|---|
| `finguard_db_owner` | Owns database objects; non-login owner role |
| `finguard_migrator` | Performs controlled schema migrations |
| `finguard_bank_runtime` | Used by the running Bank Service |

The runtime role receives restricted permissions. It cannot modify the database schema and is denied destructive privileges. Ledger and audit tables are protected from runtime updates.

The Bank Service checks its actual PostgreSQL privileges during startup and refuses to start if the runtime role violates the configured security requirements.

**Important implementation boundary:** Stage 1 establishes the role/grant configuration and privilege verification foundation. Complete database-level append-only enforcement and the audit-writing workflow are future implementation work.

See [`docs/DATABASE_SECURITY.md`](docs/DATABASE_SECURITY.md) for the detailed database security design.

## Project Structure

```text
FinGuard/
├── README.md
├── AGENTS.md
├── .env.example
├── .gitignore
├── Makefile
├── docker-compose.yml
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DATABASE_SECURITY.md
│   └── adr/
│       ├── 0001-two-service-trust-boundary.md
│       └── 0002-agent-has-no-bank-db-credentials.md
│
├── infra/
│   └── db/
│       ├── default_privileges.sql
│       ├── docker_init.sh
│       ├── grants.sql
│       └── init_roles.sh
│
└── services/
    └── bank/
        ├── alembic.ini
        ├── alembic/
        │   ├── env.py
        │   └── versions/
        │       └── 0001_baseline.py
        │
        ├── app/
        │   ├── api/
        │   │   └── health.py
        │   ├── models/
        │   │   ├── account.py
        │   │   ├── audit_event.py
        │   │   ├── enums.py
        │   │   ├── ledger_entry.py
        │   │   └── transaction.py
        │   ├── clock.py
        │   ├── config.py
        │   ├── db.py
        │   ├── db_security.py
        │   └── main.py
        │
        ├── tests/
        │   ├── db_security/
        │   ├── integration/
        │   └── unit/
        │
        └── pyproject.toml
```

*This tree represents the current Stage 1 repository structure. Future services and modules will be added as their stages are implemented.*

## Running the Current Project

### Prerequisites

- Python 3.10 or later.
- Docker Engine or Docker Desktop with WSL integration.
- Docker Compose v2.
- Git.

### 1. Clone the repository

```bash
git clone https://github.com/hvarun4262-dev/FinGuard.git
cd FinGuard
```

### 2. Configure environment variables

Copy `.env.example` to `.env` and configure distinct local database passwords.

```bash
cp .env.example .env
```

Never commit `.env` or real credentials to GitHub.

### 3. Start PostgreSQL

```bash
docker compose up -d postgres
```

Check container status:

```bash
docker compose ps postgres
```

### 4. Run the Bank Service tests

From the repository root:

```bash
make test-bank
```

Alternatively:

```bash
cd services/bank
pytest -v
```

The Stage 1 test run completed with 86 passing tests in the development environment.

### 5. Stop PostgreSQL

```bash
docker compose down
```

The PostgreSQL data volume is retained unless explicitly removed.

---

## Project Constraints

- Simulation only — no real banking connections or transfers.
- Synthetic financial data only.
- Zero software expenses.
- No local LLMs or local embedding models.
- Gemini Developer API is optional and must respect free-tier limits.
- External AI failures must not bypass deterministic security controls.
- Avoid unnecessary infrastructure and dependencies.

