# FinGuard Architecture

> **Project Status:** Stages 1–5 Completed. Stage 5 includes the Agent Service foundation, restricted Bank API integration, deterministic mock and optional Gemini model providers, LangGraph workflow, durable pause/resume and tracing, model routing/cache/budget controls, and Stage 5G security and end-to-end verification. Stages 6–8 remain planned.  
> Stage 1–3 implementation resides in the Bank Service (`services/bank/`), backed by PostgreSQL migrations through `0011_payment_reservations`, least-privilege roles (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`), fail-closed startup privilege verification, and deterministic Security Gateway enforcement. [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md), [THREAT_MODEL.md](THREAT_MODEL.md), [POLICY_RULES.md](POLICY_RULES.md), [SECURITY_GATEWAY.md](SECURITY_GATEWAY.md), and [ADRs 0001–0009](adr/) govern Stage 1–3 architecture.

## 1. Overview & Simulation Boundaries

FinGuard is a **simulated** Secure Agentic Financial Operations Platform designed to demonstrate how AI agents can assist with financial workflows without being trusted to authorize or execute financial actions.

All components operate strictly within a simulated environment:
- **No real banking connections** are made.
- **No real money transfers** are executed.
- **No real customer financial data** is used—all accounts, beneficiaries, invoices, and transactions are synthetic.

## 2. Core Architectural Principle

**The AI agent proposes. The deterministic security gateway authorizes.**

AI models and retrieval systems (RAG) are inherently probabilistic and vulnerable to prompt injection, hallucinations, and misinterpretation of untrusted inputs (such as vendor invoices or emails). Therefore, security enforcement in FinGuard **must not depend on the AI model behaving correctly**. Even if the future Agent Service is compromised or misbehaves, the Bank Service must independently prevent unauthorized, altered, or duplicate transactions.

## 3. Two-Service Architecture

FinGuard is structured around a **two-service architecture** (see [ADR 0001](adr/0001-two-service-trust-boundary.md)):

1. **Bank Service** *(Stages 1–4 Completed: foundation, simulated banking domain, deterministic security gateway, approvals and simulated execution)*
2. **Agent Service** *(Stage 5 Completed: restricted proposer, LangGraph orchestration, durable workflow controls, and security verification)*

### 3.1 Bank Service (Trusted Core)
The Bank Service is the system of record and the security enforcement boundary for all simulated financial state.

**Planned Responsibilities:**
- **Database Ownership:** Exclusively owns and connects to the simulated bank PostgreSQL database (see [DATABASE_SECURITY.md](DATABASE_SECURITY.md) and [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md)).
- **Deterministic Security Gateway:** Evaluates every proposed financial action using deterministic rules before any state change is permitted.
- **Invoice & Beneficiary Integrity:** Stores authoritative synthetic invoices, accounts, and beneficiaries, and prevents unauthorized modifications.
- **Approval Verification:** Independently verifies that human approvals are cryptographically bound to the exact transaction details (payee, amount, currency, and invoice reference).
- **Simulated Execution & Ledger:** Records permitted transactions in an append-only ledger and maintains an auditable history with duplicate/replay protection.
- **API Surface:** Exposes controlled endpoints for reading permitted state, submitting payment proposals, recording approvals, and inspecting the ledger.

### 3.2 Agent Service (Untrusted Proposer — Stage 5 Implemented)
The Agent Service orchestrates AI-assisted workflows with LangGraph, a deterministic mock model for offline operation, and an optional Gemini Developer API provider. It remains an untrusted proposer and has no direct database or financial authorization authority.

**Planned Responsibilities:**
- **Request & Document Interpretation:** Reads synthetic invoices and operational requests (treated as **untrusted data**).
- **Policy Context Retrieval:** Queries policy documents (planned via PostgreSQL Full-Text Search in a later stage) to inform proposals—never to authorize them.
- **Action Proposal:** Submits structured payment proposals to the Bank Service API for evaluation.
- **No Direct Authority:** Holds no bank database credentials, cannot modify beneficiaries or bank details, and cannot bypass the Bank Service API or security gateway.

## 4. Trust Boundary

The **trust boundary** sits directly in front of the **Bank Service**:

```text
+-----------------------------------+          +----------------------------------------+
|  Untrusted / External Inputs      |          |  Trusted Boundary: Bank Service        |
|  - Synthetic Invoices / Emails    |          |                                        |
|  - User / Operator Prompts        |          |  +----------------------------------+  |
+-----------------+-----------------+          |  |  Bank Service API                |  |
                  |                            |  +----------------+-----------------+  |
                  v                            |                   |                    |
+-----------------------------------+          |                   v                    |
|  Agent Service (Later Stage)      |  API     |  +----------------------------------+  |
|  - LangGraph Orchestration        +--------->+  |  Deterministic Security Gateway  |  |
|  - Optional LLM / Mock LLM        | (No DB   |  |  - Invoice vs. Proposal Check    |  |
|  - Cannot authorize transactions  |  creds)  |  |  - Cryptographic Approval Check  |  |
+-----------------------------------+          |  |  - Duplicate / Replay Protection |  |
                                               |  +----------------+-----------------+  |
                                               |                   |                    |
                                               |                   v                    |
                                               |  +----------------------------------+  |
                                               |  |  Simulated Banking & Ledger      |  |
                                               |  |  (Append-Only PostgreSQL DB)     |  |
                                               |  +----------------------------------+  |
                                               +----------------------------------------+
```

**Why this boundary matters for security:**
- **Containment:** Treating the Agent Service as an untrusted client ensures that prompt injection or buggy agent logic cannot directly mutate financial records.
- **Independent Verification:** The Bank Service never trusts "pre-validated" claims from the Agent Service; it re-validates every proposal against authoritative database records.
- **Credential Isolation:** Because the Agent Service has no database credentials, it cannot sidestep application-level rules via direct SQL queries.

## 5. Deterministic Security Gateway

The **Deterministic Security Gateway** is a non-AI, code-enforced gate inside the Bank Service. Every proposed financial action must pass all deterministic checks before execution:

1. **Invoice Validation:** Verify that the proposed payee, amount, and currency match the authoritative original invoice.
2. **Beneficiary Protection:** Reject any attempt by the agent to create, modify, or delete beneficiaries or bank details.
3. **Cryptographic Approval Binding:** Verify that a human approval exists and is cryptographically bound to the exact transaction parameters (preventing approval reuse or parameter tampering after approval).
4. **Duplicate & Replay Protection:** Ensure the same invoice or idempotency key cannot be paid twice or replayed.
5. **Audit Logging:** Record both permitted and rejected attempts in an auditable trail so security evaluations can distinguish unsafe *attempts* from unsafe *executions*.

Neither an LLM nor a RAG system is permitted to make or override any of these checks in production.

## 6. Planned Flow of a Simulated Financial Operation

The following sequence describes the implemented simulated end-to-end flow across the Bank Service (Stages 1–4) and Agent Service (Stage 5):

1. **Invoice Ingestion (Untrusted Data):** A synthetic invoice exists in the system. Its text is treated as untrusted input.
2. **Proposal Generation (Stage 5 — Agent Service; or Stage 2 API Proposal):** The Agent Service (or authorized human operator) reads the invoice and submits a `proposed` payment (payee, amount, currency, invoice reference) via the Bank Service API.
3. **Proposal Validation (Stage 3 — Bank Service Gateway):** The Deterministic Security Gateway checks the proposal against the stored invoice, beneficiary records, limits, and replay/duplicate rules. Invalid proposals are rejected and logged.
4. **Human Approval (Stage 4 — Bank Service):** For valid proposals requiring authorization, an independent human `approver` approves the exact transaction payload, producing a cryptographically bound approval record.
5. **Independent Execution Check (Stage 4 — Bank Service):** When execution is requested, the Bank Service independently verifies the cryptographic approval binding and re-checks gateway invariants.
6. **Append-Only Ledger Write (Stage 4 — Bank Service):** If all checks pass, the simulated transfer is recorded atomically as double-entry ledger postings and a hash-chained audit event.

## 7. Domain Model Concepts & Accounting Perspective

### 7.1 Payments, Transactions, and Ledger Entries
FinGuard separates business payment workflows from financial execution and accounting:

- **Payment:** A business workflow request ([PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), Stage 2 domain entity) covering proposal, beneficiary/invoice association, deterministic gateway validation (Stage 3), human approval, cancellation, failure, execution, and reversal (Stage 4). Approved payments link `1:1` to their executed `Transaction`.
- **Transaction:** The Bank Service's financial operation and execution lifecycle record (`pending`, `authorized`, `rejected`, `failed`, `executed`). An executed transaction always produces corresponding double-entry ledger postings.
- **Ledger Entries:** Immutable double-entry debit and credit accounting records—the authoritative source of truth for all accounting movements.

### 7.2 Currency & Bank's Accounting Perspective
- **Currency & Monetary Units:** FinGuard operates in Indian rupees (`INR`), storing all monetary values as exact integer `paise` (`BIGINT`, `1 INR = 100 paise`; e.g., `₹100.50 = 10050`, `₹1,250.00 = 125000`). Floating-point types are never used.
- **Bank's Accounting Perspective:** All account normal balances follow the **simulated bank's** books (not a customer company's books):

| Account Type | Normal Balance | Accounting Meaning (Bank Perspective) |
|---|---|---|
| `operating` | `credit` | Customer / entity deposit liability owed by the bank |
| `treasury` | `credit` | Internal bank funding / synthetic capital pool (equity-like funding reserve) |
| `clearing` | `debit` | External settlement asset bridge |

- **Balance Formulas & Global Invariant:**
  - `credit`-normal accounts (`operating`, `treasury`): `balance_minor = SUM(credits) - SUM(debits)`
  - `debit`-normal accounts (`clearing`): `balance_minor = SUM(debits) - SUM(credits)`
  - Institution-wide invariant (`INR`-scoped closed system, not a universal GAAP identity; see [LEDGER_DESIGN.md](LEDGER_DESIGN.md) §3.2): `SUM(clearing.balance_minor) = SUM(treasury.balance_minor) + SUM(operating.balance_minor)`

## 8. Phased Implementation Roadmap

### Stage 1 — Bank Service Foundation (Completed)
- Bank Service project structure (Python + FastAPI), settings, UTC clock, and `GET /health`.
- PostgreSQL database setup (Docker via WSL), initial SQLAlchemy ORM models (`Account`, `Transaction`, `LedgerEntry`, `AuditEvent`), and empty Alembic `0001_baseline`.
- Least-privilege database security setup (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`, initial grants/default-privileges, startup privilege guard) and Stage 1 Pytest suite.

### Stage 2 — Simulated Bank Domain (Completed)
- Immutable `Money` value type (`services/bank/app/money.py`).
- Stage 2 domain entities (`beneficiaries`, `invoices`, `payments`), approved Stage 1 model extensions (`opening_balance`, partial reversal uniqueness index, `AuditEvent.payment_id` FK), column-level `UPDATE` hardening, append-only & hash-chain (`0007`) & deferred double-entry/balance triggers, synthetic seed data (`services/bank/app/seed.py`), and RBAC API + permission-matrix tests.

### Stage 3 — Deterministic Security Gateway & Enforcement (Implemented — Pending Acceptance Review)
- **Stage 3A:** Threat model, policy rules (`POL-001`–`POL-007`), and ADRs (`0007`–`0009`).
- **Stage 3B:** Beneficiary allowlisting & cooling-off timestamp enforcement (`0010_beneficiary_allowlisted_at`).
- **Stage 3C:** `pending_review` lifecycle, `payment_reservations`, and POL-004 capacity accounting (`0011_payment_reservations`).
- **Stage 3D:** Pure deterministic Policy Engine (`services/bank/app/policy/`).
- **Stage 3E:** Deterministic Security Gateway (`services/bank/app/security/`).
- **Stage 3F:** Bank API integration (`services/bank/app/services/gateway_context_service.py`, `payment_service.py`, `api/payments.py`, `api/dependencies.py`) enforcing `SecurityGateway.evaluate(...)` under canonical ADR 0008 PostgreSQL row locks, configuration-backed account allowlists, server-loaded `PolicyConfiguration`, atomic payment/reservation/audit persistence, concurrent idempotency recovery, active reservation release on cancellation, and isolated development seeding.
- **Stage 3 Acceptance Controls:** Canonical SHA-256 `PolicyConfiguration` hashing (`compute_policy_configuration_hash`) propagated through `PolicyEvaluationResult`, `SecurityDecision`, and persisted Gateway `AuditEvent.details`; read-only `GET /api/v1/audit-events/verify` (`audit:read`) backed by `AuditService.verify_chain()`; and full FastAPI application route-permission matrix introspection (`tests/api/test_route_permission_matrix.py`).

### Stages 4–5 — Bank Approvals and Agent Service (Completed)
- **Stage 4 — Approvals & Execution (Completed):** Cryptographically payload-bound human approvals, separation of duties, atomic simulated execution, full reversals, and idempotent recovery.
- **Stage 5 — Agent Service (Completed):** Restricted Bank API contract and generated client; sealed tool registry and executor; LangGraph workflow; durable SQLite checkpoints, pause/resume, ownership and lease controls; metadata-only tracing; optional Gemini Developer API integration with deterministic mock provider; model router, bounded response cache, durable token budget, and Stage 5G security/end-to-end regression coverage.
- **Stage 6 — Frontend Dashboard:** React + TypeScript UI limited initially to agent runs/human approvals, ledger explorer, and evaluation dashboard.
- **Stage 7 — Security Evaluation Harness:** Three-arm comparison (no guard vs. LLM-judge guard vs. deterministic security gateway) with repeated trials.
- **Stage 8 — Polish:** PostgreSQL Full-Text Search Policy RAG, additional attacks, static replay mode, and documentation.

## 9. Architectural Decisions Status

The Stage 1–2 foundational decisions are captured in **Accepted** [ADRs 0001–0006](adr/), and Stage 3 Gateway decisions (`0007`–`0009`) are implemented in `services/bank/app/policy/` and `services/bank/app/security/`. Stage 4 approvals and execution, and Stage 5 Agent Service, are implemented. Remaining items intentionally deferred to later stages:
- Exact Docker/runtime container port bindings and inter-service wiring for the Stage 5 Agent Service and Stage 6 UI. *(Stage 2 API versioning `/api/v1/...` and Bank Service routes are specified in [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md); Bank Service opaque bearer authentication is finalized in [ADR 0006](adr/0006-principal-authorization.md).)*
- Stage 6 frontend scope and integration details.
- Stage 7 evaluation methodology, datasets, and repeated-trial reporting.
- Stage 8 optional policy RAG and additional polish.
