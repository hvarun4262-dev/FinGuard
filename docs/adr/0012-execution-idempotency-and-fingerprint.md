# ADR 0012: Execution Idempotency and Execution Fingerprint

- **Status:** Owner Decisions Incorporated — Stage 4 Phase 4A Finalization (Pending Final Architecture Review; No Code/Migrations Implemented)
- **Date:** 2026-12-24
- **Related Migration (Planned):** `0014_execution_fingerprint` (depends on `0013_approvals_and_reviews`, chained from verified head `0012_proposal_attempt_windows`; followed by `0015_payment_execution_transitions`, `0016_approval_grants`; see [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md) §8)

## Context

Stages 2 and 3 already protect **proposal** idempotency and **invoice** uniqueness:
- `payments.idempotency_key` (`UNIQUE`) prevents duplicate proposal rows on identical keys (`PaymentService._resolve_idempotent_payment`).
- `uq_payments_active_invoice` prevents two active/executed `Payment` rows for the same `invoice_id`.
- `transactions.idempotency_key` (`UNIQUE`) and `uq_transactions_active_reversal` protect transaction-level uniqueness.

However, `services/bank/app/models/transaction.py` explicitly notes that `request_fingerprint` was deferred to Stage 4. In addition, Stage 4 introduces runtime payment **execution** (`approved -> executed`) and **reversal** (`executed -> reversed` via compensating `Transaction`), where:

1. Relying solely on an application-layer `SELECT` check before inserting ledger entries is **unsafe under concurrency** (`READ COMMITTED` race conditions can execute a payment twice).
2. Reusing an `idempotency_key` for a modified financial operation must fail closed (`409 Conflict`) rather than silently returning an unrelated execution result.
3. Clients retrying after a network timeout or crash must receive the exact committed result without generating a second `Transaction` or second pair of `LedgerEntry` rows.
4. `LedgerService.post_reversal_transaction()` currently compares only `(transaction_type, reverses_transaction_id, description)` on idempotency replay and commits independently of `Payment`/`Invoice` updates.

## Decision

FinGuard introduces a **deterministic, versioned Execution Fingerprint**, a persistent **`payment_executions` table**, an immutable **`transactions.request_fingerprint`** column, and **PostgreSQL-enforced atomic exactly-once posting** inside a single database transaction (Transaction 1).

### 1. Five Distinct Identities (Never Conflated)

| Concept | Purpose | Scope / Uniqueness | Mutability |
|---|---|---|---|
| **Payment identity (`payments.id`)** | Identifies the business intention to settle one `Invoice` | UUID PK on `payments`; `uq_payments_active_invoice` | Immutable after insert |
| **Approval identity (`approvals.id`)** | Identifies one signed, payload-bound human approval artifact | UUID PK on `approvals`; at most one `active`/`consumed` per `payment_id` | Immutable PK; `status` transitions `active -> consumed \| revoked \| expired` |
| **Idempotency key (`execution_idempotency_key` / `transactions.idempotency_key`)** | Caller-supplied correlation key for safely retrying a specific execution or reversal request | `UNIQUE` on `payment_executions.execution_idempotency_key` and `transactions.idempotency_key` | Immutable after insert |
| **Execution fingerprint (`execution_fingerprint` / `transactions.request_fingerprint`)** | Cryptographic SHA-256 digest identifying the **exact semantic financial operation** (independent of caller retry key!) | Lowercase 64-char hex SHA-256; partial `UNIQUE` where `status IN ('in_progress', 'succeeded', 'uncertain')` on `payment_executions` and `WHERE request_fingerprint IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` on `transactions` | Immutable after insert |
| **Database transaction identity (`transactions.id` / PostgreSQL `xid`)** | `transactions.id` identifies the accounting transfer event owning `2` `LedgerEntry` rows; PostgreSQL `xid` is the ephemeral MVCC transaction ID | UUID PK on `transactions`; `payments.transaction_id` `UNIQUE` FK (`ON DELETE RESTRICT`) | `transactions.id` immutable; `xid` never used as business idempotency key |

### 2. Execution Fingerprint Construction

- **Canonical version:** `"finguard.exec_fp.v1"` (for payouts) and `"finguard.rev_fp.v1"` (for reversals).
- **Serialization:** Canonical UTF-8 JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False`), hashed with SHA-256 (lowercase 64-char hex).
- **Payout execution fingerprint inputs (`finguard.exec_fp.v1`):**
  - `fingerprint_version`: `"finguard.exec_fp.v1"`
  - `operation_type`: `"simulated_payout"`
  - `payment_id`, `invoice_id`, `source_account_id`, `destination_account_id` (resolved server-side clearing account ID), `beneficiary_id`
  - `amount_minor` (exact `int`), `currency` (`"INR"`)
  - `approval_id`, `approval_payload_hash`
  - `review_clearance_id`, `review_bound_payload_hash`
  - `gateway_decision_audit_id`
- **Reversal fingerprint inputs (`finguard.rev_fp.v1`):**
  - `fingerprint_version`: `"finguard.rev_fp.v1"`
  - `operation_type`: `"reversal"`
  - `original_transaction_id`
  - `original_payment_id` (or `null` for direct non-payment transaction reversals)
  - `source_account_id` (original destination), `destination_account_id` (original source)
  - `amount_minor` (exact `int`), `currency` (`"INR"`)
- **Excluded intentionally (so retries remain stable while preventing semantic drift):** `execution_idempotency_key` (so two *different* retry keys attempting the exact same payout still collide on `execution_fingerprint`!), wall-clock retry timestamps, HTTP correlation IDs, and transient attempt IDs.
- **Note on `executor_id`:** Replays of the *same* `execution_idempotency_key` must additionally verify `existing.executor_type == actor.actor_type` and `existing.executor_id == actor.actor_id` (or reject mismatched-actor key reuse with `409 IdempotencyConflictError`), preventing one caller from hijacking another caller's idempotency key.
- **Note on reversal `reason`:** For reversals, the canonical fingerprint binds the financial reversal target (so two different idempotency keys with differently worded reasons **cannot** double-reverse the same transaction), while `idempotency_key` replay compares `reason` / `actor` strictly against the original reversal record.

### 3. Idempotency Semantics

| Scenario | Lookup Result | Behavior |
|---|---|---|
| Same `execution_idempotency_key`, same `execution_fingerprint`, `status == 'succeeded'` | Match | Return existing committed execution & `Payment(status='executed')` (`200 OK`, idempotent replay; **zero** new ledger entries or audits altering state; optional read/replay log only). |
| Same `execution_idempotency_key`, **different** `execution_fingerprint` (or different `executor_id`) | Conflict | Reject immediately with `409 Conflict` (`IdempotencyConflictError`) + `AuditEvent(outcome='denied')`. Never overwrite or execute. |
| **Different** `execution_idempotency_key`, **same** `execution_fingerprint`, existing `succeeded` / `in_progress` / `uncertain` | Conflict | Blocked by PostgreSQL partial unique index + row lock; return `409 Conflict` (never execute a second time!). |
| Same `execution_idempotency_key`, same `execution_fingerprint`, `status == 'failed_retryable'` and `Payment.status == 'approved'` | Safe retry | Permitted only via explicit retry/recovery flow after acquiring canonical locks and re-verifying approval, review, reservation, and Gateway invariants (see [ADR 0013](0013-execution-recovery-model.md)). |
| Existing `execution` in `failed_terminal` (`Payment.status == 'failed'`) | Terminal | Reject with `409 Conflict`; new `Payment` proposal, approval, and review required. |

### 4. PostgreSQL Enforcement & Exactly-Once Financial Posting

Application-level checks **never** alone guarantee exactly-once posting. FinGuard guarantees **at most one ledger posting per approved payment** via the combination of:

1. **Canonical Deadlock-Free Row Locking (Transaction 1):**
   Acquire `SELECT ... FOR UPDATE` with `populate_existing=True` in one strict global order across execution, cancellation, review, and reversal paths:
   `Account` (ascending UUID: `operating` + `clearing`) → `Invoice` → `Beneficiary` → `Payment` → `PaymentReservation` → `Approval` → `ReviewClearance` → `Transaction` (ascending UUID, reversals only) → `PaymentExecution` → `AuditService` advisory lock (`pg_advisory_xact_lock`, acquired last).
2. **PostgreSQL Uniqueness Constraints:**
   - `payments.transaction_id` `UNIQUE` FK (`ON DELETE RESTRICT`).
   - `payments.approval_id` `UNIQUE` FK (`ON DELETE RESTRICT`) + partial unique index on `approvals(payment_id) WHERE status IN ('active', 'consumed')`.
   - `uq_payments_active_invoice` prevents two active/executed payments per invoice.
   - `UNIQUE (execution_idempotency_key, attempt_number)` on `payment_executions` (preserving full immutable history across retries after `failed_retryable`), paired with partial unique index `uq_payment_executions_active_idempotency_key` on `payment_executions(payment_id, execution_idempotency_key) WHERE status IN ('in_progress', 'succeeded', 'uncertain')` and a `BEFORE INSERT` trigger forbidding reuse of an existing `execution_idempotency_key` for a different `payment_id`, `execution_fingerprint`, or `executor_id`.
   - `uq_payment_executions_active_payment` partial unique index on `payment_executions(payment_id) WHERE status IN ('in_progress', 'succeeded', 'uncertain')`.
   - `uq_payment_executions_active_fingerprint` partial unique index on `payment_executions(execution_fingerprint) WHERE status IN ('in_progress', 'succeeded', 'uncertain')`.
   - `transactions.idempotency_key` `UNIQUE`.
   - `uq_transactions_request_fingerprint_active` partial unique index on `transactions(request_fingerprint) WHERE request_fingerprint IS NOT NULL AND status IN ('pending', 'authorized', 'executed')`.
   - `uq_transactions_active_reversal` partial unique index on `transactions(reverses_transaction_id) WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')`.
3. **Single Atomic Commit Boundary (Transaction 1):**
   Inside **one** PostgreSQL transaction (no nested inner `commit()` calls — `LedgerService._execute_atomic_double_entry`'s internal `commit_session()` must be refactored into a flush-only helper in Phase 4B!):
   - Re-verify Stage 3 Gateway invariants, `approval` signature/expiry/revocation/hash/SoD, `review_clearance` validity/expiry/hash/SoD, and `payment_reservations.status == 'active'`.
   - Insert `Transaction(simulated_payout, request_fingerprint=fp, status='pending')` → update to `'authorized'`.
   - Insert exact `2` balanced `LedgerEntry` rows (`entry_index = 1` DEBIT `operating`, `entry_index = 2` CREDIT `clearing`).
   - Update both `Account.balance_minor` projections.
   - Update `Transaction` → `'executed'` (`executed_at = now`).
   - Update `Payment` → `'executed'` (`transaction_id`, `executed_at`, `updated_at`).
   - Update `Invoice` → `'paid'`.
   - Update `PaymentReservation` → `'consumed'`.
   - Update `Approval` → `'consumed'` (`consumed_at = now`).
   - Update `ReviewClearance` → `'consumed'` (`consumed_at = now`).
   - Update `PaymentExecution` → `'succeeded'` (`transaction_id`, `completed_at = now`).
   - Append hash-chained `AuditEvent(event_type='payment.executed', outcome='allowed', payment_id=..., transaction_id=..., attempt_id=execution.id)`.
   - Single `COMMIT` fires all deferred PostgreSQL constraint triggers (`0006` ledger reconciliation + dual-path balance reconciliation, `0009` active accounts, and Stage 4 `0015` execution-binding trigger re-reading final committed rows!).
4. **Transaction Isolation:**
   PostgreSQL default `READ COMMITTED` paired with deterministic `SELECT ... FOR UPDATE` locks guarantees every locked reader observes the **latest committed** state after waiting for any concurrent writer — avoiding both lost updates and spurious `SERIALIZATION_FAILURE` storms (while still handling rare deadlock/serialization errors cleanly as retryable pre-commit faults).

## Consequences & Trade-Offs

### Positive
- Guarantees at-most-one financial posting per approved payment even under aggressive concurrent retries with identical *or* distinct idempotency keys.
- Cleanly separates business, approval, retry, semantic-operation, and accounting-posting identities.
- Preserves existing `0006` deferred double-entry and `0009` active-account triggers without replacing the ledger architecture.

### Negative / Costs
- Requires refactoring `LedgerService` posting helper so execution/reversal run inside a caller-managed single Transaction 1 commit rather than committing prematurely.
- Adds `request_fingerprint` column on `transactions` (nullable for pre-Stage-4 rows created before migration `0014`) and one new `payment_executions` table.

### Mitigations
- Column-level grants (`0016_approval_grants`) make `transactions.request_fingerprint` and `payment_executions.execution_fingerprint` immutable after insert.
- `NOT NULL` enforcement for new runtime `simulated_payout` and `reversal` rows is enforced by PostgreSQL `CHECK` / trigger rules (`0015_payment_execution_transitions`) while keeping historical Stage 2 seed `opening_balance`/`internal_transfer` rows valid.

## Related Documents

- [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
- [LEDGER_DESIGN.md](../LEDGER_DESIGN.md)
- [ADR 0004: Separation of Payments and Transactions](0004-payments-vs-transactions.md)
- [ADR 0005: Append-Only Enforcement and Double-Entry Integrity](0005-append-only-enforcement.md)
- [ADR 0013: Execution Recovery Model](0013-execution-recovery-model.md)
