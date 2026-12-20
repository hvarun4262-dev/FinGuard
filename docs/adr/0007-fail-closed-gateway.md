# ADR 0007: Fail-Closed Deterministic Security Gateway

- **Status:** Implemented in Stage 3 (`services/bank/app/security/`, `app/services/payment_service.py`) — Pending Final Stage 3 Project-Owner Acceptance Sign-Off (Runtime `U2`–`U9` Thresholds Supplied Explicitly via `FINGUARD_BANK_POLICY_*`)
- **Date:** 2026-12-18

## Context

In [ADR 0001](0001-two-service-trust-boundary.md) and [ADR 0002](0002-agent-has-no-bank-db-credentials.md), FinGuard established a strict two-service trust boundary where the **Agent Service** (untrusted proposer) submits payment proposals over HTTP to the **Bank Service** (trusted core), and holds zero database credentials. Stage 2 implemented the simulated financial domain (`accounts`, `beneficiaries`, `invoices`, `payments`, `transactions`, `ledger_entries`, `audit_events`), principal RBAC ([ADR 0006](0006-principal-authorization.md)), and PostgreSQL append-only and double-entry integrity controls ([ADR 0005](0005-append-only-enforcement.md)).

Stage 3 introduces the **Deterministic Security Gateway** inside the Bank Service to evaluate every `proposed` payment before it can advance to `gateway_approved` (or `pending_review` if `REVIEW` is triggered) or be `rejected`.

## Security Problem

1. **AI Non-Determinism & Prompt Injection:** Untrusted inputs (`Invoice.raw_source_text`, external requests) can manipulate the future Agent Service into proposing incorrect payees, inflated amounts, unverified beneficiaries, or limit-evading bursts. Neither an LLM nor a Policy RAG system may serve as a production authorization authority.
2. **Fail-Open Hazards:** In policy-evaluation systems, transient bugs, missing configuration, stale ORM caches, unhandled policy exceptions, or database failures can accidentally default to permissive approval ("fail open") or leave partial state (`gateway_approved` / `pending_review` without an audit record or reservation).
3. **Gateway Bypass Risk:** If callers, agent prompts, or internal helper bugs can set `Payment.status = 'gateway_approved'` directly or execute `simulated_payout` transactions without passing the Gateway, deterministic controls are ineffective.

## Decision

FinGuard establishes a **fail-closed, deterministic Security Gateway** strictly inside the Bank Service. Financial authorization is 100% deterministic and completely independent of AI/LLM reasoning or RAG retrieval.

### 1. Gateway Responsibility
- **Sole Stage 3 Authorization Boundary:** The Security Gateway is the exclusive internal Bank Service component authorized to evaluate `proposed` payments and emit `gateway_allow` (`proposed -> gateway_approved`), `gateway_review_required` (`proposed -> pending_review`, pending `U1` confirmation), or `gateway_deny` (`proposed -> rejected`) transitions.
- **Deterministic & Non-AI:** The Gateway evaluates fixed, code-defined deterministic rules (`POL-001`–`POL-007`) using exact integer minor units (`Money`, `INR` paise per [ADR 0003](0003-currency-and-minor-units.md)) and UTC timestamps (`app.clock.utc_now()`), configured via static server-side `Settings` (`U10` — no runtime DB policy config table or admin config API). It **never** calls an LLM, embedding model, or RAG retrieval system, and **never** reads `Invoice.raw_source_text` or `Payment.purpose` as authorization inputs.
- **Single Audit Hash-Chain Reuse:** Every persisted Gateway decision appends a hash-chained `AuditEvent` via Stage 2 `AuditService.append_event()` (`compute_audit_event_hash()` + PostgreSQL trigger `0007_audit_hash_chain`), linked to `payment_id` (`ActorContext.system(actor_id="bank-gateway")`), storing both `policy_config_version` and canonical SHA-256 `policy_config_hash` in `AuditEvent.details`, and stored in `Payment.gateway_decision_audit_id` within the same atomic database transaction. **No second audit hash chain may be created.** Chain integrity is exposed read-only via `GET /api/v1/audit-events/verify` (`audit:read`).

### 2. Policy, Context, and Configuration Failure Behavior (DB Available)
- If a rule deterministically violates policy (`POL-001`–`POL-007`), the Gateway rejects (`proposed -> rejected`), creates **zero** `payment_reservations` row, and commits `AuditEvent(event_type='gateway.payment.denied', outcome='denied')` atomically with the `Payment` update.
- If any required policy rule raises an exception, times out, returns `None`, returns an unrecognized verdict, or is missing from the active registry—or if an unknown policy identifier appears, required context (`Payment`, `Invoice`, `Beneficiary`, `Account`, `allowlisted_at`) is missing/stale/invalid, or policy configuration (`Settings`) is missing/invalid—the Gateway **fails closed** while PostgreSQL is available:
  - Rolls back any tentative pre-decision flush/savepoint work.
  - Never transitions `Payment` to `gateway_approved` or `pending_review` and creates **zero** capacity reservation.
  - Transitions `Payment` `proposed -> rejected` with sanitized `rejection_reason` and `gateway_decision_audit_id`, committing `AuditEvent(event_type='gateway.payment.failed_closed', outcome='error')` atomically (without SQL, stack traces, or secrets in `details`).

### 3. Database Transaction Failure Behavior
- Row locking (`SELECT ... FOR UPDATE`), context loading, `payment_reservations` writes, `Payment` status transition, and `AuditEvent` insertion execute inside **one atomic PostgreSQL transaction**.
- On any database connectivity loss, lock/serialization timeout, or constraint/trigger failure:
  - The entire PostgreSQL transaction **rolls back atomically** (`Payment`, `payment_reservations`, and `AuditEvent` revert together).
  - The Bank Service **must never claim a durable `AuditEvent` was recorded in PostgreSQL** when the transaction rolled back.
  - Returns a sanitized HTTP error (`500` / `409`) without exposing SQL internals or credentials, and emits **sanitized operational logging** (`logger.error` with correlation/payment ID and error class only—zero tokens, headers, or bank coordinates).

### 4. AI Agent Authority Restrictions
- `agent_service` holds `payments:propose` only and is denied (`403 Forbidden`) from modifying beneficiaries, invoices, accounts, policy configuration, approvals, execution, reversals, cancelling or clearing `pending_review` payments, or inspecting raw ledger/audit logs ([AUTHORIZATION_MODEL.md](../AUTHORIZATION_MODEL.md)).
- The Agent Service cannot invoke, disable, configure, or override the Security Gateway. No debug flags (`SKIP_GATEWAY`) or client-supplied status overrides are permitted anywhere in the Bank Service.
- PostgreSQL independently reinforces this boundary via `finguard_bank_runtime` column-level `UPDATE` grants and the `payments` `BEFORE UPDATE` state-transition trigger requiring `gateway_decision_audit_id IS NOT NULL` for `pending_review` and `gateway_approved`.

## Consequences & Trade-Offs

### Positive
- Guarantees that AI hallucinations or prompt injections cannot translate into authorized financial actions.
- Distinguishes clean policy refusals (`outcome='denied'`) from internal evaluation/config faults (`outcome='error'`) while remaining strictly honest when a DB rollback prevents durable audit persistence.
- Provides clean, hash-chained audit separation between unsafe *attempts* (`proposed -> rejected`) and cleared proposals (`gateway_approved` / `pending_review`) for Stage 7 evaluation.

### Negative / Costs
- Misconfigured or missing policy thresholds halt payment clearance completely until valid configuration is supplied (intentional fail-closed behavior).
- Tight coupling of Gateway evaluation with atomic PostgreSQL transactions requires careful lock management and fault-injection testing.

### Mitigations
- Validate policy configuration explicitly at startup and before evaluation with clear, sanitized error diagnostics.
- Separate pure deterministic rule evaluation (`app/policy/`) from DB locking, reservations, and audit persistence (`app/gateway/`) so unit tests can exhaustively fault-inject every failure mode.

## Dependencies Outside Stage 3
- **Stage 4 (Human Approvals & Execution):** Cryptographic human approval signing (`gateway_approved -> approved`), separation of duties (`approver_id != proposed_by_id`), autonomous/TTL approval expiry, Stage 4 execution re-verification, and `payment_reservations` consumption/release on execution/failure/rejection.
- **Stage 5 (Agent Service):** LangGraph orchestration and prompt-injection evaluation against `POST /api/v1/payments`.
- **Stage 7–8 (Evaluation & Policy RAG):** Three-arm comparison and read-only FTS `policy_search`.

## Alternatives Considered

1. **LLM-as-a-Judge in the Production Gateway:**
   - *Rejected:* Violates `AGENTS.md` and [ADR 0001](0001-two-service-trust-boundary.md); probabilistic judges are themselves vulnerable to prompt injection and non-deterministic failures. In FinGuard, LLM-judge is strictly an experimental baseline arm in Stage 7 evaluation, never a production gate.
2. **Fail-Open / Best-Effort Policy Evaluation (Skip Unavailable Rules):**
   - *Rejected:* Any single skipped rule or uncaught exception would allow fraudulent or limit-breaking payments to pass into the approval queue.
3. **Database-Backed Policy Configuration with Admin Write API (`U10`):**
   - *Rejected for Stage 3:* Adds schema, migration, RBAC surface, and runtime mutation risk unnecessarily; static validated `Settings` configuration satisfies zero-cost, minimal-complexity, and immutability goals.

## Related Documents

- [THREAT_MODEL.md](../THREAT_MODEL.md)
- [POLICY_RULES.md](../POLICY_RULES.md)
- [AUTHORIZATION_MODEL.md](../AUTHORIZATION_MODEL.md)
- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [ADR 0001: Two-Service Trust Boundary](0001-two-service-trust-boundary.md)
- [ADR 0002: Agent Service Has No Bank Database Credentials](0002-agent-has-no-bank-db-credentials.md)
- [ADR 0008: Decision Precedence and Reservations](0008-decision-precedence-and-reservations.md)
