# FinGuard

### Secure Agentic Financial Operations Platform

FinGuard is a simulated financial operations platform demonstrating how AI agents can assist with financial workflows while deterministic security controls enforce authorization, policy compliance, and transaction integrity.

> **The AI agent proposes. The deterministic security gateway authorizes.**

AI agents may interpret documents, retrieve policies, and propose financial actions. They must never independently authorize or execute financial operations.

All financial actions must pass deterministic security checks inside the trusted Bank Service.

**This is a simulation only.** No real banking connections, customer financial data, or real-money transfers are involved.

---

## Project Objectives

- Analyze synthetic invoices and financial requests.
- Generate structured payment proposals.
- Validate proposals against authoritative financial records.
- Request human approval for permitted actions.
- Execute transactions in a simulated banking environment.
- Maintain an auditable financial history.
- Resist prompt injection, malicious inputs, duplicate requests, and unauthorized actions.
- Evaluate the security effectiveness of deterministic controls against alternative approaches.

## Technology Stack

| Component           | Technology                  |
| ------------------- | --------------------------- |
| Frontend            | React + TypeScript          |
| Backend             | Python + FastAPI            |
| Agent orchestration | LangGraph                   |
| Database            | PostgreSQL                  |
| ORM                 | SQLAlchemy                  |
| Migrations          | Alembic                     |
| Testing             | Pytest                      |
| Containers          | Docker through WSL          |
| Policy retrieval    | PostgreSQL Full-Text Search |
| Optional LLM        | Gemini Developer API        |

The project is designed around zero software expenses, limited local hardware, and minimal infrastructure.

---

## Architecture

### Bank Service — Trusted Core

The Bank Service owns the simulated financial database and is responsible for:

- Financial domain validation.
- Deterministic security decisions.
- Payment authorization.
- Human approval verification.
- Transaction execution.
- Ledger integrity.
- Audit history.
- Idempotency and replay protection.

### Agent Service — Untrusted Proposer

The Agent Service will use LangGraph to:

- Interpret synthetic invoices and requests.
- Retrieve relevant policy information.
- Generate structured payment proposals.
- Call restricted Bank Service APIs.
- Coordinate human-in-the-loop workflows.

The Agent Service will not have direct database credentials or authority to authorize financial actions.

### Trust Boundary

```text
       Synthetic Invoices / Emails
                  |
                  v
       +-----------------------+
       |     Agent Service     |
       |                       |
       | LangGraph             |
       | Mock / Real LLM       |
       | Restricted Tools      |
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
       | Approvals & Execution |
       +-----------+-----------+
                   |
                   v
       +-----------------------+
       |      PostgreSQL       |
       |                       |
       | Accounts              |
       | Beneficiaries         |
       | Invoices              |
       | Transactions          |
       | Ledger Entries        |
       | Audit Events          |
       +-----------------------+
```

---

## Development Roadmap

The project is divided into eight implementation stages, with a separate LLM feasibility spike.

| Stage                          | Scope                                                                                                                                                           | Done when                                                                                   |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| **1. Foundation**              | Repository skeleton, Docker Compose, PostgreSQL, database roles, Alembic, health endpoint, CI                                                                   | CI green; application runs using a non-superuser runtime role                               |
| **2. Simulated Bank**          | Money type, accounts, beneficiaries, invoices, payment state machine, double-entry ledger, append-only enforcement, seed data, principals and permission matrix | Property and `db_security` tests pass; every route is covered by the permission matrix test |
| **LLM Spike**                  | Test available free models and tool-calling capabilities                                                                                                        | Written note documents which free models are usable                                         |
| **3. Security Gateway**        | Threat model first; invoice binding, allowlist, limits, minimum balance, velocity, duplicate prevention, security decisions, audit hash chain                   | Deterministic attack tests for these rules pass                                             |
| **4. Approvals and Execution** | Signed payload-bound approvals, expiry, single-use enforcement, separation of duties, idempotency, recovery, concurrency                                        | Approval-abuse, replay, concurrency, and recovery tests pass                                |
| **5. Agent**                   | LangGraph, generated Bank Service client, restricted tools, mock LLM, real LLM router, cache, budget, trace recording, failure handling                         | A worked example completes end to end using both mock and real models                       |
| **6. Frontend**                | Agent run view with approvals, ledger explorer, evaluation dashboard shell                                                                                      | Full demo works in the browser                                                              |
| **7. Evaluation**              | Scenarios, development and held-out attacks, three evaluation arms, repeated trials, judge, metrics, report                                                     | Reproducible results table committed to the repository                                      |
| **8. Polish**                  | Policy RAG, `policy_search`, additional attacks, replay site, documentation, demo video                                                                         | Public replay demo works without a backend                                                  |

### Stage 1 — Foundation

\<details> \<summary>\<strong>Completed implementation\</strong>\</summary>

Stage 1 establishes the Bank Service and database security foundation.

Implemented:

- FastAPI Bank Service application foundation.
- Environment-based configuration.
- SQLAlchemy engine and session infrastructure.
- Alembic configuration and initial baseline revision.
- PostgreSQL Docker Compose environment.
- Database ownership, migration, and runtime role separation:
  - `finguard_db_owner`
  - `finguard_migrator`
  - `finguard_bank_runtime`
- Explicit PostgreSQL grants and default privileges.
- Least-privilege runtime database configuration.
- Fail-closed startup privilege verification.
- Initial SQLAlchemy models for:
  - Account
  - Transaction
  - Ledger Entry
  - Audit Event
- Financial integrity constraints and integer paise representation.
- SHA-256 audit-event hash calculation foundations.
- Pytest unit and database-security test structure.

**Reported test result: 86 tests passed.**

The initial Alembic baseline is empty. The domain models exist in Python, but the complete financial schema and workflow are not yet implemented.

The original plan used the role names `migrator`, `bank_rw`, and `eval_ro`. The current implementation uses `finguard_migrator` and `finguard_bank_runtime`, alongside a non-login database owner role. The evaluation-only role remains future work.

The original CI completion criterion should also be verified once a CI workflow is added to the repository.

\</details>

### Stage 2 — Simulated Bank

This stage builds the financial domain independently of the AI agent.

The Bank Service will contain:

- Exact monetary representation.
- Accounts and beneficiaries.
- Invoice records.
- Transaction state machine.
- Double-entry ledger.
- Append-only database enforcement.
- Synthetic seed data.
- Principals and permission matrix.
- Route-level authorization tests.

The goal is to create a reliable simulated banking system before implementing security decisions.

### LLM Feasibility Spike

A small, separate experiment will evaluate free-tier LLMs for:

- Structured tool calling.
- Reliability of structured outputs.
- Latency.
- Free-tier availability and limits.
- Failure behavior.

This is a research spike, not a dependency for the deterministic Bank Service.

### Stage 3 — Security Gateway

The deterministic security gateway becomes the central authorization boundary.

It will enforce:

- Threat-model-driven security requirements.
- Invoice-to-payment binding.
- Beneficiary allowlisting.
- Transaction limits.
- Minimum balance requirements.
- Velocity limits.
- Duplicate prevention.
- Explicit allow/deny decisions.
- Audit hash-chain recording.

The gateway must never delegate its authorization decision to an LLM.

### Stage 4 — Approvals and Execution

This stage ensures that authorized actions can be safely approved and executed.

It will implement:

- Cryptographically signed, payload-bound approvals.
- Approval expiration.
- Single-use approval enforcement.
- Separation of duties.
- Idempotent execution.
- Failure recovery.
- Concurrency safety.

### Stage 5 — Agent

The agent is introduced only after the deterministic security and execution foundations are working.

It will include:

- LangGraph orchestration.
- Generated Bank Service client.
- Restricted tools.
- Deterministic mock LLM.
- Real LLM router.
- Response cache.
- Token/request budget controls.
- Execution trace recording.
- Graceful failure handling.

The agent proposes actions; the Bank Service remains responsible for authorization.

### Stage 6 — Frontend

React and TypeScript dashboard:

- Agent execution view.
- Human approval interface.
- Transaction status.
- Ledger explorer.
- Evaluation dashboard shell.

### Stage 7 — Evaluation

The evaluation framework will compare three approaches:

1. No security guard.
2. LLM-based security judge.
3. Deterministic security gateway.

Evaluation will include development and held-out attack scenarios, repeated trials, metrics, and a reproducible report.

### Stage 8 — Polish

Final improvements:

- Policy RAG and `policy_search`.
- Additional adversarial scenarios.
- Public replay interface.
- Complete architecture and security documentation.
- Demonstration video.

The replay demo should be usable publicly without requiring a running backend.

---

## Security Principles

1. **AI is not an authority:** The agent cannot independently authorize financial actions.
2. **Independent validation:** The Bank Service validates every proposal.
3. **Invoice integrity:** Payment details must match authoritative invoice information.
4. **Beneficiary protection:** The agent cannot freely modify beneficiary details.
5. **Approval binding:** Human approval is bound to exact transaction details.
6. **Replay protection:** Duplicate and replayed operations must be rejected.
7. **Ledger integrity:** Ledger records must be protected against unauthorized modification or deletion.
8. **Auditability:** Financial and security operations must be traceable.
9. **Untrusted input handling:** Invoice, vendor, and email content cannot override security policies.
10. **Least privilege:** Each service and database role receives only the permissions it needs.

## Project Constraints

- Simulated financial institution only.
- No real banking connections or money transfers.
- Synthetic data only.
- Zero software expenses.
- No heavy local models or local embedding models.
- Gemini Developer API only where useful and within free-tier limits.
- External LLM failures must never bypass security controls.
- Keep infrastructure and dependencies lightweight.

## Current Project Structure

The repository currently implements **Stage 1 (Foundation)**, **Stage 2 (Simulated Bank Domain)**, **Stage 3 (Deterministic Security Gateway)**, **Stage 4 (Signed Human Approvals, Execution & Recovery)** in the Bank Service, and **Stage 5 (`5A`–`5G` Isolated LangGraph Agent Service, Mock Demo, Optional Gemini Adapter, Model Router, Response Cache, Token Budgets, Durable Checkpoints & Verification Tests)** in the Agent Service. Stages 6–8 remain future roadmap stages.

```text
FinGuard/
├── README.md
├── .env.example
├── .gitignore
├── Makefile
├── docker-compose.yml
├── contracts/
│   └── openapi/agent_api.json
├── docs/
├── infra/
│   └── db/
├── scripts/
│   └── gen-contracts.py
└── services/
    ├── bank/
    │   ├── alembic/
    │   ├── app/
    │   ├── scripts/
    │   ├── tests/
    │   └── pyproject.toml
    └── agent/
        ├── Dockerfile
        ├── app/
        │   ├── auth.py
        │   ├── bank_client/
        │   ├── config.py
        │   ├── failures.py
        │   ├── llm/
        │   ├── main.py
        │   ├── persistence/
        │   ├── tools/
        │   ├── tracing/
        │   └── workflow/
        ├── tests/
        └── pyproject.toml
```

### Agent / Bank Boundary Highlights (Stage 5)

- **Restricted tools & contract:** The Agent communicates exclusively through the 9 allowlisted HTTP endpoints in `contracts/openapi/agent_api.json` (8 read-only + `propose_payment`). It has no Bank PostgreSQL credentials, no signing keys, and no approval/execution/reversal/beneficiary-mutation tools.
- **Deterministic Gateway & human review:** The Bank Security Gateway remains the sole authority for financial authorization. Payment requests (such as `"Create a payment proposal for invoice INV-..."` or `"Pay invoice INV-..."`) prepare a proposal and pause at human review; approval and execution requests never execute inside the Agent.
- **Application-owned idempotency:** The LLM cannot supply or override `idempotency_key`. The Agent application layer derives and persists a deterministic `idempotency_key` (`fg-prop-...`) in `proposal_intents` before dispatching `POST /api/v1/payments`, and reconciles ambiguous outcomes read-only on resume.
- **Mock default & optional Gemini:** `AGENT_LLM_PROVIDER=mock` runs fully offline without any API key and includes a dynamic invoice-lookup → beneficiary → account → proposal demonstration (no hardcoded seeded IDs). `AGENT_LLM_PROVIDER=gemini` uses Google's official `google-genai` SDK with explicit opt-in, bounded timeouts/retries, and zero silent Mock fallback (live verification for `gemini-3.5-flash-lite` is pending).
- **Budgets & cache:** Deterministic model routing enforces bounded in-memory caching (financial/proposal/dynamic turns always bypass) and durable SQLite token budgets defaulting to `AGENT_LLM_MAX_TOKENS_PER_REQUEST=8192`, `AGENT_LLM_MAX_TOKENS_PER_WORKFLOW=32768`, and `AGENT_LLM_MAX_CALLS_PER_WORKFLOW=5`.

## Running the Current Project

### Prerequisites

- Python 3.12+ (recommended; Bank/Agent virtual environments kept separate).
- Docker Engine or Docker Desktop with WSL integration.
- Docker Compose v2.
- Git.

### Clone the repository

```bash
git clone https://github.com/hvarun4262-dev/FinGuard.git
cd FinGuard
```

### Configure environment

```bash
cp .env.example .env
```

Edit `.env` locally and **never commit `.env` or any real secrets to Git**:

1. Set distinct local PostgreSQL passwords (`FINGUARD_DB_ADMIN_PASSWORD`, `FINGUARD_MIGRATOR_PASSWORD`, `FINGUARD_BANK_RUNTIME_PASSWORD`).
2. Configure `FINGUARD_BANK_AUTH_PRINCIPALS` with SHA-256 hex digests (never raw tokens) for your local `agent_service`, `operator`, and `approver` principals, plus explicit `authorized_account_ids`.
3. Configure `FINGUARD_BANK_POLICY_*` rules if activating policy enforcement (`FINGUARD_BANK_POLICY_CONFIG_VERSION=dev-policy-v1`; valid verdict values are `allow`, `deny`, or `review` — never `pending_review`).
4. Configure `FINGUARD_BANK_APPROVAL_SIGNING_ACTIVE_KEY_ID` and `FINGUARD_BANK_APPROVAL_SIGNING_KEYS` (32+ decoded bytes via `hex:` or `base64url:`) for Stage 4 signed approvals.
5. Set `BANK_API_TOKEN` to the raw bearer token whose SHA-256 digest matches the `agent_service` entry in `FINGUARD_BANK_AUTH_PRINCIPALS`.
6. Optionally configure `AGENT_CALLER_AUTH_PRINCIPALS` (required outside `development`/`test` environments).
7. Leave `AGENT_LLM_PROVIDER=mock` and `AGENT_GEMINI_API_KEY=` blank for zero-cost offline mode.

### Start PostgreSQL (and optional Agent container)

```bash
docker compose up -d postgres
docker compose ps postgres
```

To run the isolated Agent container via Docker Compose (non-root, read-only rootfs, `agent_net` separated from `postgres`):

```bash
docker compose --profile agent up -d --build agent
curl -fsS http://127.0.0.1:8001/health
```

### Run the Agent Service locally in WSL (`make agent-run`)

The `Makefile` `agent-run` target does **not** automatically source the root `.env` file (unlike `test-bank-postgres`), so load `.env` into your WSL shell before invoking it:

```bash
set -a
. ./.env
set +a
make agent-run
```

### Run tests

From the repository root in Windows PowerShell (separate virtual environments for Agent and Bank):

```powershell
# Agent Service (Stages 5A–5G)
services\agent\.venv\Scripts\python.exe -m pytest services\agent\tests -v

# Bank Service non-PostgreSQL tests
services\bank\.venv\Scripts\python.exe -m pytest services\bank\tests -m "not postgres" -v

# Bank Service route permission matrix
services\bank\.venv\Scripts\python.exe -m pytest services\bank\tests\api\test_route_permission_matrix.py -v

# Restricted Agent API contract drift check
python scripts\gen-contracts.py --check
```

In WSL (live PostgreSQL tests against disposable `finguard_bank_test`):

```bash
make test-bank-postgres
```

### Seed synthetic Stage 2 development data

Stage 2 includes an explicit, idempotent seed loader (`services/bank/app/seed.py`) that populates fictional accounts, opening/allocation ledger entries, beneficiaries, invoices, and initial payment proposals. It never runs automatically during application startup and refuses to target `finguard_bank_test`, non-development environments, or privileged database roles.

Ensure PostgreSQL is running, Alembic migrations are applied (`alembic upgrade head`), and `FINGUARD_BANK_DATABASE_URL` points to `finguard_bank` as `finguard_bank_runtime` with `FINGUARD_BANK_ENVIRONMENT=development`, then run from `services/bank`:

```powershell
python -m app.seed
```

To inspect seeded records and exercise the Bank Service API, query with a configured principal (for example `GET /api/v1/accounts`, `GET /api/v1/beneficiaries`, `GET /api/v1/invoices`, `GET /api/v1/payments`, `GET /api/v1/ledger-entries`, `GET /api/v1/audit-events`, and `GET /api/v1/audit-events/verify`). Runtime `POST /api/v1/payments` triggers deterministic Security Gateway evaluation and moves eligible proposals to human review before any authorized Stage 4 approval and execution. Repeated seed runs skip existing records by deterministic unique keys (`account_number`, `idempotency_key`, `beneficiary_code`, `invoice_number`).

### Stop containers

```bash
docker compose --profile agent down
```

Named data volumes (`finguard_postgres_data`, `finguard_agent_data`) are retained unless explicitly removed.

---

