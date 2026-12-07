# ADR 0001: Two-Service Trust Boundary

- **Status:** Accepted (Design) — Planned for Stage 1 (Bank Service) and Later Stage (Agent Service)
- **Date:** 2026-12-07

## Context

FinGuard is a simulated financial operations platform where an AI agent interprets invoices and requests, proposes payments, and assists with workflows, while strict deterministic rules must govern whether any financial action is actually permitted.

AI agents are inherently non-deterministic and susceptible to prompt injection (e.g., malicious instructions embedded inside vendor invoices or emails), reasoning errors, and tool misuse. If the AI orchestration layer and the banking/ledger layer share the same trust domain, a failure in the AI layer could directly compromise financial integrity.

At the same time, FinGuard must remain lightweight enough to run on a developer laptop with limited RAM and zero software budget, avoiding unnecessary microservices or heavy infrastructure.

## Decision

FinGuard will use a **two-service architecture** establishing an explicit trust boundary between:

1. **Bank Service** (Trusted): Owns the simulated bank database, enforces the deterministic security gateway, verifies cryptographically bound human approvals, and maintains the append-only ledger.
2. **Agent Service** (Untrusted Proposer, introduced in a later stage): Runs AI orchestration (LangGraph), interprets untrusted inputs, and submits structured proposals to the Bank Service over its API.

Security enforcement lives **exclusively** inside the Bank Service and must never depend on the AI model behaving correctly.

## Rationale (Why)

- **Clear Security Boundary:** Separating the proposer (Agent Service) from the authorizer (Bank Service) creates a concrete, verifiable boundary. Every action crossing into the Bank Service is treated as an untrusted request until validated deterministically.
- **Defense Against Prompt Injection:** Even if untrusted invoice content manipulates the Agent Service into proposing a fraudulent payee or inflated amount, the Bank Service's deterministic gateway rejects the mismatch against the authoritative invoice.
- **Independent Verification:** Having a separate Bank Service ensures approval verification, duplicate/replay protection, and ledger writes cannot be short-circuited by agent-side code.
- **Evaluation Clarity:** A clean boundary makes it straightforward to compare evaluation arms (no guard vs. LLM-judge guard vs. deterministic security gateway) and measure unsafe *attempts* separately from unsafe *executions*.

## Consequences & Trade-Offs

### Positive
- Strong structural separation between probabilistic AI logic and deterministic financial enforcement.
- Stage 1 can build, test, and verify the Bank Service and its security invariants independently before any AI agent is introduced.
- Simpler security auditing: reviewers can inspect the Bank Service boundary without reasoning about LLM behavior.

### Negative / Costs
- **API Boundary Overhead:** Communication between the Agent Service and Bank Service requires HTTP API contracts, serialization, and error handling rather than direct Python function calls.
- **Two Processes to Run:** Local development and Docker/WSL setups will eventually coordinate two backend services instead of one.

### Mitigations
- Keep the system strictly to two backend services (no additional microservices) to respect RAM and complexity constraints.
- Defer the Agent Service to a later stage so Stage 1 remains focused and testable.

## Alternatives Considered

1. **Single Monolithic Backend (In-Process Separation):**
   - *Rejected:* While simpler initially, keeping the agent and banking logic in the same process and sharing the same runtime environment/credentials makes accidental coupling and privilege leakage much easier, and weakens the security demonstration.
2. **Many Microservices (Separate Gateway, Ledger, Invoice, Auth, and Agent Services):**
   - *Rejected:* Violates project constraints on minimal infrastructure, limited laptop RAM, and avoiding unnecessary microservices.

## Open Decisions

- Exact service-to-service authentication mechanism between the future Agent Service and Bank Service.
- Exact network/port configuration in Docker through WSL.

## Related Documents

- [ARCHITECTURE.md](../ARCHITECTURE.md)
- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [ADR 0002: Agent Service Has No Bank Database Credentials](0002-agent-has-no-bank-db-credentials.md)
