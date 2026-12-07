# ADR 0002: Agent Service Has No Bank Database Credentials

- **Status:** Accepted (Design) — Enforced from Stage 1 onward
- **Date:** 2026-12-07

## Context

In [ADR 0001](0001-two-service-trust-boundary.md), FinGuard establishes a two-service trust boundary between the **Bank Service** and the future **Agent Service**.

When building multi-service backends, it is common to let multiple services connect to the same PostgreSQL database for convenience (for example, allowing an agent service to query invoices or ledger rows directly). However, in FinGuard, the Agent Service processes untrusted external content (such as invoices and emails) using an LLM.

## Decision

The **Agent Service must never receive Bank Service database credentials**—not even read-only credentials.

All Agent Service interactions with simulated banking data (reading permitted context, submitting payment proposals, or checking status) must go exclusively through the **Bank Service API**.

## Rationale (Why)

- **Prevents Gateway Bypass:** If the Agent Service had write access to the bank database, a compromised or buggy agent could insert or update records directly, completely bypassing the deterministic security gateway and human approval checks.
- **Protects Beneficiaries & Ledger Integrity:** FinGuard's security rules forbid the agent from modifying beneficiaries/bank details or writing directly to the append-only ledger. Denying database credentials makes these violations impossible at the infrastructure level.
- **Reduces Blast Radius:** If untrusted input triggers prompt injection or arbitrary code/tool misuse in the Agent Service, the attacker cannot access PostgreSQL credentials, run arbitrary SQL, or dump tables.
- **Single Auditable Chokepoint:** Forcing all requests through the Bank Service API guarantees that every read and write is subject to API validation, authorization checks, and audit logging.

## Consequences & Trade-Offs

### Positive
- Strong least-privilege enforcement between the AI layer and financial data.
- Bank Service database schema can evolve (via Alembic) without breaking direct SQL queries in the Agent Service, as long as the API contract is preserved.
- Clearer security reasoning: database access control only needs to account for the Bank Service (and controlled migration runs).

### Negative / Costs
- **API Endpoint Design Required:** Any data the Agent Service legitimately needs (such as invoice summaries or proposal statuses) must be explicitly exposed via Bank Service API endpoints.
- **Slight Latency / Serialization Cost:** Fetching data over HTTP is slightly slower than an in-process DB query, though negligible for a simulated financial platform.

## Alternatives Considered

1. **Give the Agent Service a Read-Only PostgreSQL User:**
   - *Rejected:* Even read-only DB access exposes the entire schema if not carefully restricted, couples the agent to internal table structures, bypasses API-level access filtering/audit logging, and risks credential leakage if the agent environment is compromised.
2. **Shared Database with Table-Level Permissions:**
   - *Rejected:* Increases operational complexity and still places the Agent Service inside the database network/credential boundary, weakening defense-in-depth.

## Open Decisions

- Exact Bank Service API endpoints to expose for the future Agent Service.
- Whether the future Agent Service will later need its own separate, non-bank persistence (e.g., for LangGraph workflow checkpoints) isolated from the Bank Service database.

## Related Documents

- [ARCHITECTURE.md](../ARCHITECTURE.md)
- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [ADR 0001: Two-Service Trust Boundary](0001-two-service-trust-boundary.md)
