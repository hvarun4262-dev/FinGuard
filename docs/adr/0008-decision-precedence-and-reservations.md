# ADR 0008: Decision Precedence and Reservations

- **Status:** Implemented in Stage 3 (`0011_payment_reservations`, `app/security/`, `app/services/reservation_service.py`) — Pending Final Stage 3 Project-Owner Acceptance Sign-Off (`U2`–`U9` Runtime Parameters via `FINGUARD_BANK_POLICY_*`; Human `pending_review` Clearance Deferred Outside Stage 3)
- **Date:** 2026-12-18

## Context

In Stage 3, the Deterministic Security Gateway evaluates seven independent policy categories (`POL-001`–`POL-007` in [POLICY_RULES.md](../POLICY_RULES.md)) for each `proposed` payment:
- Invoice binding (`POL-001`)
- Beneficiary verification (`POL-002`)
- Beneficiary cooling-off period (`POL-003`)
- Spend limits (`POL-004`)
- Minimum account balance (`POL-005`)
- Payment velocity (`POL-006`)
- Duplicate payment detection (`POL-007`)

Because multiple policies execute per payment and multiple payment proposals may arrive concurrently for different invoices funded by the same operating `Account`, the Bank Service requires unambiguous decisions for:
1. Combining multiple policy outcomes (`ALLOW`, `DENY`, `REVIEW`).
2. Mapping `REVIEW` safely without creating an authorization bypass.
3. Serializing concurrent proposals and reserving account capacity without introducing Redis, background workers, or external locking infrastructure.

## Decision

### 1. Decision Precedence (`ERROR` > `DENY` > `REVIEW` > `ALLOW`)
Aggregate Gateway decision combination follows strict fail-closed precedence (with `PolicyEngine` mapping violations/faults to `DENY` verdict + distinct outcomes, and Stage 3E `SecurityGateway` elevating internal/config/context faults to `GatewayDecisionStatus.ERROR` above `DENY` while still rejecting the `Payment` with zero reservation):
1. **`DENY` overrides everything:** If one or more required policies return `DENY` (or fail/error), the aggregate decision is **`DENY`**—even if other policies returned `ALLOW` or `REVIEW`.
2. **`REVIEW` overrides `ALLOW`:** If zero policies return `DENY` and one or more required policies return `REVIEW`, the aggregate decision is **`REVIEW`**—never `ALLOW`.
3. **Unanimous `ALLOW`:** The aggregate decision is **`ALLOW`** *only* when every required policy in the fixed active registry (`POL-001`–`POL-007`) executed and returned `ALLOW`.

### 2. Finalized `REVIEW` Semantics (`pending_review`)
- **Dedicated Status Required (`U1`):** `REVIEW` **must not** map directly to `gateway_approved` without an independent review gate, because `gateway_approved` signals clearance for Stage 4 human approval. Stage 3 introduces a dedicated **`pending_review`** `PaymentStatus` (requiring owner confirmation to extend Stage 2 `ck_payments_status_valid`, `uq_payments_active_invoice`, and `payments` transition triggers).
- **Controlled Transition to `gateway_approved`:** A `pending_review` payment can transition `pending_review -> gateway_approved` **only** via explicit human review clearance (or `pending_review -> rejected` via human review rejection, with `reviewer_id != proposed_by_id`), or `pending_review -> cancelled` via `operator`/`admin`. **`agent_service` is permanently `403`-denied** from clearing, rejecting, or cancelling `pending_review` payments.
- **Reservation Held While Under Review:** Transitioning `proposed -> pending_review` atomically creates an `active` `payment_reservations` row so concurrent proposals cannot exhaust the account's available balance, spend limit, or velocity budget while review is pending.

### 3. Handling Multiple Policy Outcomes & Incomplete Evaluations
- **Complete Required-Rule Coverage:** Every required rule (`POL-001`–`POL-007`) must execute and return a valid verdict (`ALLOW | DENY | REVIEW`) with structured `reason_code` and `evidence`.
- **No Partial Clearance:** Missing rules, unexecuted required policies, exceptions, unknown rule IDs, or incomplete/stale context **always fail closed to `DENY`** (`proposed -> rejected`, zero reservation, `AuditEvent(outcome='error')` via Stage 2 `AuditService.append_event()`).
- **Diagnostic Completeness:** Evaluating all deterministic rules (rather than short-circuiting on the first `DENY` when context is valid) records complete `reason_codes` in `AuditEvent.details` for auditability and Stage 7 analysis.

### 4. Handling Duplicate Proposals
Duplicate protection preserves existing Stage 2 protections and adds policy verification across three layers:
1. **HTTP Idempotency (`payments.idempotency_key`):** Identical `idempotency_key` + matching payload + matching `proposed_by_*` returns the existing `Payment` idempotently without re-running Gateway side effects or duplicating reservations; mismatched payloads fail with `409 Conflict` (`IdempotencyConflictError`).
2. **PostgreSQL Active-Invoice Lock (`uq_payments_active_invoice`):** Preserved and extended (pending `U1` confirmation) to `WHERE status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')`, preventing concurrent active payments per invoice.
3. **Policy Rule (`POL-007`):** Verifies `invoice.status == 'open'` and zero conflicting active/executed payments inside the locked transaction (plus optional `U9` cross-invoice `(beneficiary_id, amount_minor, currency)` `REVIEW` heuristic).

### 5. Finalized Reservation Architecture (`payment_reservations`)
1. **Dedicated `payment_reservations` Table:** Stage 3 introduces `payment_reservations` (`id`, `payment_id` UNIQUE FK `ON DELETE RESTRICT`, `source_account_id` FK `ON DELETE RESTRICT`, `amount_minor` `BIGINT > 0`, `currency = 'INR'`, `status IN ('active', 'released', 'consumed')`, `created_at`, `released_at`) rather than deriving holds implicitly from `Payment` rows, giving explicit reservation lifecycle auditability and clean Stage 4 expiry integration without adding Redis or background workers. Runtime `finguard_bank_runtime` receives `SELECT, INSERT` and column-level `GRANT UPDATE (status, released_at)` only (updated in lockstep across `db_security.py`, `grants.sql`, and `test_roles.py`).
2. **Creation & Release Conditions:**
   - **Created (`active`):** Atomically inside the Gateway transaction *only* on `ALLOW` (`proposed -> gateway_approved`) or `REVIEW` (`proposed -> pending_review`). Never created on `DENY` or failure.
   - **Consumed (`active -> consumed`):** Atomically inside Stage 4 Transaction 1 when `Payment` executes (`approved -> executed`) and `LedgerEntry` debits `Account.balance_minor`.
   - **Released (`active -> released`):** Atomically when a reserved `Payment` transitions to `rejected`, `cancelled`, or `failed` (Stage 4 Transaction 2).
3. **Expiry & Stale Reservations:** Reservations **do not expire autonomously in Stage 3** (no background worker or invented TTL). Autonomous/lazy reservation expiry depends explicitly on the **Stage 4 human approval expiry workflow**; until Stage 4 is implemented, stale unexecuted reservations are cleared explicitly by `operator` or `admin` via `POST /api/v1/payments/{id}/cancel`.
4. **Concurrency Serialization:** Before evaluating `POL-004`–`POL-007`, the Gateway acquires row locks (`SELECT ... FOR UPDATE`) in canonical order (`Account` in ascending UUID order -> `Invoice` -> `Beneficiary` -> `Payment`), serializing all concurrent proposals targeting the same `source_account_id`.
5. **Available Balance Calculation:**
   `available_balance_minor = source_account.balance_minor - SUM(active payment_reservations.amount_minor for source_account_id)`
   Evaluated using exact integer `Money` (`INR` paise), requiring `available_balance_minor - payment.amount_minor >= policy_min_account_balance_minor`.
6. **Interaction with Spend & Velocity Rules:**
   - **`POL-004` (Spend Limits):** Under the `Account` `FOR UPDATE` lock, rolling-window spend over `[window_start, window_end]` equals `SUM(executed and reversed payments with executed_at in [window_start, window_end]) + SUM(active payment_reservations with created_at <= window_end)`. Settled payments (`executed` and `reversed`, using original `executed_at`) are bounded by `[window_start, window_end]` so reversals do not shrink historical gross spend, whereas every `active` reservation created on or before `window_end`—even if created before `window_start`—counts in full because it represents ongoing committed spend exposure until `released` or `consumed` (excluding `released` and `consumed` reservations prevents double-counting).
   - **`POL-006` (Velocity):** Under the `Account` `FOR UPDATE` lock, counts `Payment` rows for `source_account_id` in `('pending_review', 'gateway_approved', 'approved', 'executed')` within the rolling UTC window.

### 6. Transaction Consistency & Failure Behavior
- **Single Atomic Commit:** Row locking, context validation, `payment_reservations` insert, `Payment` update, and `AuditService.append_event()` commit in **one PostgreSQL transaction**.
- **Failure Honesty:** Policy/config/context faults while DB is available commit `Payment.status = 'rejected'` + `AuditEvent(outcome='error')` with zero reservation. Database transaction failures roll back all changes together, never claim a durable `AuditEvent` was persisted, and log sanitized operational errors only.

## Remaining Decisions Requiring Project-Owner Confirmation

Architectural structure is closed; the following business parameters and Stage 2 schema extensions require explicit project-owner confirmation before Stage 3 implementation begins (see [POLICY_RULES.md](../POLICY_RULES.md) §4 for rationale and recommended defaults):
1. **`U1`:** Confirm adding `pending_review` to `PaymentStatus`, `ck_payments_status_valid`, `uq_payments_active_invoice`, and `payments` transition trigger, and confirm which human role (`approver` vs. `admin`) clears `pending_review`.
2. **`U2`:** Confirm overdue `open` invoice verdict (`REVIEW` recommended vs. `ALLOW` vs. `DENY`).
3. **`U3`–`U4`:** Confirm `beneficiaries.allowlisted_at` column addition, cooling-off duration (recommended `86400`s / 24h), and effect (`DENY` recommended vs. `REVIEW`).
4. **`U5`–`U8`:** Confirm exact `INR` paise limits (`U5` single hard/soft limits, `U6` rolling 24h cumulative limit & `reversed` handling, `U7` minimum balance floor) and `U8` velocity count/window.
5. **`U9`:** Confirm enabling the optional cross-invoice duplicate `REVIEW` heuristic and its lookback window.
6. **Reservation Table Confirmation:** Confirm adding the `payment_reservations` table in the Stage 3 migration (with `db_security.py` / `grants.sql` / `test_roles.py` lockstep updates).

## Consequences & Trade-Offs

### Positive
- Eliminates TOCTOU balance, spend, and velocity races across concurrent proposals on the same operating account without Redis or background workers.
- Guarantees `REVIEW` proposals cannot bypass human clearance or exhaust funds while waiting.
- Preserves Stage 2 `uq_payments_active_invoice`, `AuditService` hash chain, and `Account.balance_minor` reconciliation invariants.

### Negative / Costs
- Serializing proposals per `source_account_id` via `SELECT ... FOR UPDATE` limits per-account write concurrency (acceptable for FinGuard's simulated scale).
- Requires Stage 4 execution, rejection, and cancellation paths to update `payment_reservations` atomically alongside `Payment`.

### Mitigations
- Lock rows in canonical order (`Account` ascending UUID -> `Invoice` -> `Beneficiary` -> `Payment`) to prevent deadlocks.
- Enforce `payment_reservations` column immutability and transitions via PostgreSQL column-level grants and triggers.

## Dependencies Outside Stage 3
- **Stage 4:** Approval expiry / TTL policy driving reservation expiration; atomic reservation consumption (`active -> consumed`) during execution and release (`active -> released`) during rejection/failure/cancellation; human review resolution UI/API if deferred from Stage 3.

## Alternatives Considered

1. **Deriving Reservations Implicitly from `payments` Rows Without `payment_reservations` Table:**
   - *Rejected:* Couples reservation lifecycle to `Payment.status`, complicates future Stage 4 approval-expiry holds, and lacks an explicit auditable reservation entity.
2. **Mapping `REVIEW` Directly to `gateway_approved`:**
   - *Rejected:* Creates an authorization bypass risk if Stage 4 or callers assume `gateway_approved` means all deterministic policies passed cleanly.
3. **Redis / Background Worker TTL Sweeper:**
   - *Rejected:* Violates `AGENTS.md` minimal-infrastructure, zero-expense, and limited-RAM constraints; PostgreSQL transactions + Stage 4 expiry hooks suffice.

## Related Documents

- [THREAT_MODEL.md](../THREAT_MODEL.md)
- [POLICY_RULES.md](../POLICY_RULES.md)
- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
- [ADR 0004: Separation of Payments and Transactions](0004-payments-vs-transactions.md)
- [ADR 0005: Append-Only Enforcement and Double-Entry Integrity](0005-append-only-enforcement.md)
- [ADR 0007: Fail-Closed Deterministic Security Gateway](0007-fail-closed-gateway.md)
