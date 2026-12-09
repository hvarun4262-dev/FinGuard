# FinGuard Architecture

> **Project Status:** Planning / Pre-Implementation (Stage 1 preparation).  
> As of this document, only repository scaffolding (`README.md`, `AGENTS.md`, `.gitignore`) and design documentation exist. No Python application code, database schemas, or Docker configurations have been implemented yet.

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

1. **Bank Service** *(Planned for Stage 1)*
2. **Agent Service** *(Planned for a later stage)*

### 3.1 Bank Service (Trusted Core)
The Bank Service is the system of record and the security enforcement boundary for all simulated financial state.

**Planned Responsibilities:**
- **Database Ownership:** Exclusively owns and connects to the simulated bank PostgreSQL database (see [DATABASE_SECURITY.md](DATABASE_SECURITY.md) and [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md)).
- **Deterministic Security Gateway:** Evaluates every proposed financial action using deterministic rules before any state change is permitted.
- **Invoice & Beneficiary Integrity:** Stores authoritative synthetic invoices, accounts, and beneficiaries, and prevents unauthorized modifications.
- **Approval Verification:** Independently verifies that human approvals are cryptographically bound to the exact transaction details (payee, amount, currency, and invoice reference).
- **Simulated Execution & Ledger:** Records permitted transactions in an append-only ledger and maintains an auditable history with duplicate/replay protection.
- **API Surface:** Exposes controlled endpoints for reading permitted state, submitting payment proposals, recording approvals, and inspecting the ledger.

### 3.2 Agent Service (Untrusted Proposer — Later Stage)
The Agent Service orchestrates AI-assisted workflows (planned with LangGraph and optional Gemini Developer API / deterministic mock LLM).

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

The following sequence describes the **planned** end-to-end flow once both services are implemented (in Stage 1, proposals and approvals can be exercised directly against the Bank Service API and test suite before the Agent Service is added):

1. **Invoice Ingestion (Untrusted Data):** A synthetic invoice exists in the system. Its text is treated as untrusted input.
2. **Proposal Generation (Later Stage — Agent Service):** The Agent Service reads the invoice and proposes a payment (payee, amount, currency, invoice reference) via the Bank Service API.
3. **Proposal Validation (Stage 1 — Bank Service Gateway):** The Deterministic Security Gateway checks the proposal against the stored invoice, beneficiary records, and replay/duplicate rules. Invalid proposals are rejected and logged.
4. **Human Approval (Stage 1 — Bank Service):** For valid proposals requiring authorization, a human reviewer approves the exact transaction payload, producing a cryptographically bound approval record.
5. **Independent Execution Check (Stage 1 — Bank Service):** When execution is requested, the Bank Service independently verifies the cryptographic approval binding and re-checks gateway invariants.
6. **Append-Only Ledger Write (Stage 1 — Bank Service):** If all checks pass, the simulated transfer is recorded as an append-only ledger entry and audit event.

## 7. Domain Model Concepts & Accounting Perspective

### 7.1 Payments, Transactions, and Ledger Entries
FinGuard separates business payment workflows from financial execution and accounting:

- **Payment:** A business workflow request (to be introduced in the later payment/API stage) that may involve beneficiary validation, invoice association, human approval, rejection, and retry. When implemented, each approved payment workflow will connect to its resulting `Transaction`.
- **Transaction:** The Bank Service's financial operation and execution lifecycle record (`pending`, `authorized`, `rejected`, `failed`, `executed`). An executed transaction always produces corresponding double-entry ledger postings.
- **Ledger Entries:** Immutable double-entry debit and credit accounting records—the authoritative source of truth for all accounting movements.

### 7.2 Currency & Bank's Accounting Perspective
- **Currency & Monetary Units:** FinGuard operates in Indian rupees (`INR`), storing all monetary values as exact integer `paise` (`BIGINT`, `1 INR = 100 paise`; e.g., `₹100.50 = 10050`, `₹1,250.00 = 125000`). Floating-point types are never used.
- **Bank's Accounting Perspective:** All account normal balances follow the **simulated bank's** books (not a customer company's books):

| Account Type | Normal Balance | Accounting Meaning (Bank Perspective) |
|---|---|---|
| `operating` | `credit` | Customer / entity deposit liability owed by the bank |
| `treasury` | `credit` | Internal bank funding / liability pool |
| `clearing` | `debit` | External settlement asset bridge |

- **Balance Formulas & Global Invariant:**
  - `credit`-normal accounts (`operating`, `treasury`): `balance_minor = SUM(credits) - SUM(debits)`
  - `debit`-normal accounts (`clearing`): `balance_minor = SUM(debits) - SUM(credits)`
  - Institution-wide invariant: `SUM(clearing.balance_minor) = SUM(treasury.balance_minor) + SUM(operating.balance_minor)`

## 8. Phased Implementation Roadmap

### Planned for Stage 1 (Bank Service Foundation)
- Bank Service project structure (Python + FastAPI).
- PostgreSQL database setup (Docker via WSL) with SQLAlchemy models and Alembic migrations.
- Least-privilege database security setup (runtime vs. migration separation).
- Core domain entities: synthetic accounts, beneficiaries, invoices, payment proposals, approvals, and append-only ledger.
- Deterministic Security Gateway validation logic and cryptographic approval binding.
- Pytest test suite covering deterministic security invariants.

### Planned for Later Stages
- **Agent Service:** LangGraph-based agent orchestration, optional Gemini Developer API integration, and deterministic mock LLM for CI.
- **Policy RAG:** Policy retrieval using PostgreSQL Full-Text Search (implemented after core security controls).
- **Frontend Dashboard:** React + TypeScript UI limited initially to agent runs/human approvals, ledger explorer, and evaluation dashboard.
- **Security Evaluation Harness:** Three-arm comparison (no guard vs. LLM-judge guard vs. deterministic security gateway) with repeated trials.
- **Static Replay Mode:** Offline/backend-free demonstration mode.

## 9. Open Architectural Decisions

The following implementation details are intentionally left open for Stage 1 design and approval:
- Exact service ports, API versioning, and endpoint paths.
- Service-to-service authentication mechanism between the future Agent Service and Bank Service.
- Exact cryptographic algorithm and key management approach for binding human approvals.
- Exact PostgreSQL role names and migration workflow commands (see [DATABASE_SECURITY.md](DATABASE_SECURITY.md)).
