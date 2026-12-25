# ADR 0013: Execution Recovery Model

- **Status:** Owner Decisions Incorporated — Stage 4 Phase 4A Finalization (Pending Final Architecture Review; No Code/Migrations Implemented)
- **Date:** 2026-12-24
- **Related Documents:** [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md), [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md), [ADR 0012](0012-execution-idempotency-and-fingerprint.md)
- **Related Migrations (Planned):** `0013_approvals_and_reviews`, `0014_execution_fingerprint`, `0015_payment_execution_transitions`, `0016_approval_grants` (chained from verified head `0012_proposal_attempt_windows`; see [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md) §8)

## Context

Even when Transaction 1 executes atomically inside PostgreSQL ([ADR 0012](0012-execution-idempotency-and-fingerprint.md)), failures outside PostgreSQL's WAL boundary create ambiguous client-visible outcomes:

1. The Bank Service process crashes before execution begins.
2. The Bank Service crashes mid-flight after recording execution intent but before `COMMIT`.
3. PostgreSQL rolls back Transaction 1 (deadlock, lock timeout, constraint violation, account frozen mid-race, insufficient funds).
4. PostgreSQL **commits** Transaction 1 successfully, but the Bank Service crashes or the TCP connection drops before the HTTP response reaches the client.
5. The client times out and retries after receiving no response (or `500`/`502`/`503`).
6. Two operators/workers invoke recovery concurrently for the same interrupted execution.
7. An approval is checked during an interrupted execution and must not be left erroneously consumed when zero funds moved (nor left unconsumed when funds *did* move).
8. PostgreSQL is temporarily unreachable during reconciliation, leaving the outcome genuinely uncertain.

At the same time, [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md) and `0005_payment_state_transitions.py` define `PaymentStatus.FAILED` as **terminal** (requiring a new proposal and approval), and FinGuard explicitly prohibits inventing a second payment state machine.

## Considered Alternatives

1. **Adding `executing` and `execution_uncertain` States to `PaymentStatus`:**
   - *Rejected:* Alters the existing 9-state `PaymentStatus` enum, `ck_payments_status_valid`, `uq_payments_active_invoice`, and Stage 2/3 state-transition triggers unnecessarily, and conflates business workflow status with operational execution-attempt tracking.
2. **Naive Automatic Retry Without Persistent Execution Identity:**
   - *Rejected:* Risks double posting if an attempt succeeded after a timeout or if a transient failure masked a partial/stale approval change.
3. **External Workflow Engine / Message Queue / Background Worker (e.g., Temporal, Celery, Redis):**
   - *Rejected:* Violates `AGENTS.md` zero-budget, minimal-infrastructure, and limited-RAM constraints.
4. **Marking `Payment.status = 'failed'` Blindly on Any Exception or Timeout:**
   - *Rejected:* Catastrophically wrong if Transaction 1 actually committed right before the TCP disconnect — creates a split-brain where money moved while the payment appears `failed` (and risks a human re-proposing and double-paying the invoice!).
5. **Three-Phase Persistent Execution Protocol (`Tx0` Intent → `Tx1` Atomic Posting → `Tx2` Failure/Reconciliation) on Existing `PaymentStatus` (Selected):**
   - *Selected:* Preserves the exact 9-state `PaymentStatus` lifecycle, uses PostgreSQL alone (zero Redis/queues/workers), tracks execution-attempt states in `payment_executions`, guarantees rollback safety on `Tx1`, and resolves uncertain commits deterministically under row locks using `execution_idempotency_key` and `execution_fingerprint`.

## Decision

FinGuard adopts a **PostgreSQL-backed three-transaction execution and recovery model** integrating with — never replacing — the existing `Payment` state machine:

### 1. Persistent Execution Lifecycle (Separate from `PaymentStatus`)

Each execution attempt persists in `payment_executions` with status values:

| `payment_executions.status` | Meaning | `Payment.status` | Safe to Retry Same `Payment`? |
|---|---|---|---|
| *(no row)* | Definitely not executed (crash/rejection before `Tx0` commit) | `approved` | Yes (start fresh `Tx0`) |
| `in_progress` | `Tx0` committed execution intent; `Tx1` not yet resolved | `approved` (until `Tx1` commits) | **No** — must reconcile first! |
| `succeeded` | `Tx1` committed atomically; `Transaction` `executed` with `2` `LedgerEntry` rows | `executed` (or later `reversed`) | **No** — return committed result idempotently |
| `failed_retryable` | Confirmed `Tx1` did **not** commit; failure was transient (DB disconnect pre-commit, deadlock, lock timeout, crash before `Tx1` commit) | `approved` (approval & reservation remain `active`) | **Yes**, only after re-verifying approval, review, reservation, and Gateway invariants |
| `failed_terminal` | Confirmed `Tx1` rolled back due to permanent business/security/invariant error (e.g., approval expired/revoked, review invalidated, account frozen, Gateway recheck `DENY`, insufficient balance) | `failed` (terminal; reservation `released`, approval `revoked`) | **No** — new `Payment` proposal & approval required |
| `uncertain` | Outcome could not be confirmed (e.g., DB unreachable during `COMMIT` check, lock timeout during reconciliation, or contradictory persisted state) | *(do not mutate!)* | **No** — block retries & require reconciliation |

### 2. Three-Transaction Protocol

- **Transaction 0 (`Tx0` — Record Execution Intent):**
  - Run pre-flight checks (auth, RBAC, SoD, lookup existing `payment_executions` by `execution_idempotency_key` / `execution_fingerprint`).
  - Under canonical lock order (or unique index guard), insert `payment_executions(status='in_progress', attempt_number=N, execution_idempotency_key=..., execution_fingerprint=..., executor_type=..., executor_id=...)` and append `AuditEvent(event_type='payment.execution.started', outcome='info', payment_id=..., attempt_id=execution.id)`. Commit `Tx0`.
  - *Invariant:* `Tx0` creates **zero** `Transaction` or `LedgerEntry` rows, does **not** consume `approval`, `review_clearance`, or `payment_reservations`, and does **not** change `Payment.status`.
- **Transaction 1 (`Tx1` — Single Atomic Financial Posting, [ADR 0012](0012-execution-idempotency-and-fingerprint.md)):**
  - Acquire canonical `SELECT ... FOR UPDATE` locks (`Account` ascending UUID → `Invoice` → `Beneficiary` → `Payment` → `PaymentReservation` → `Approval` → `ReviewClearance` → `PaymentExecution`).
  - Re-verify ALL preconditions live (Gateway invariants, approval signature/`key_id`/expiry/revocation/`payload_hash`/SoD, **mandatory** Gate B review clearance/expiry/`bound_payload_hash`/SoD, reservation `active`, account balances & active status, `execution.status == 'in_progress'`).
  - Atomically create `Transaction(pending -> authorized -> executed)`, insert `2` balanced `LedgerEntry` rows, update both `Account.balance_minor` projections, update `Payment -> executed`, `Invoice -> paid`, `PaymentReservation -> consumed`, `Approval -> consumed`, `ReviewClearance -> consumed`, `PaymentExecution -> succeeded`, and append `AuditEvent(event_type='payment.executed', outcome='allowed')`. Commit `Tx1`.
  - *Because `approval` consumption, `Payment` update, and ledger posting share `Tx1`, an interrupted or rolled-back `Tx1` can **never** leave an approval consumed without ledger entries or ledger entries written without an approval consumed.*
- **Transaction 2 (`Tx2` — Post-Rollback Failure Recording / Uncertain Reconciliation):**
  - Runs strictly in a **new** DB transaction *after* `Tx1` rolls back or encounters an ambiguous commit outcome.
  - **Step 1 (Authoritative Re-Query Under Locks):** On *any* ambiguous error (connection drop, timeout, operational error during `COMMIT`), `Tx2` acquires `SELECT ... FOR UPDATE` on `Account` → `Invoice` → `Payment` → `PaymentExecution` (`populate_existing=True`). Waiting on PostgreSQL row locks guarantees any still-running `Tx1` finishes (commits or rolls back) before `Tx2` reads state.
  - **Step 2 (Deterministic Classification):**
    - If `Payment.status IN ('executed', 'reversed')` AND linked `Transaction.status == 'executed'` AND `Transaction.request_fingerprint == execution.execution_fingerprint` AND `LedgerEntry COUNT(*) == 2` AND `Approval.status == 'consumed'`:
      → **`Tx1` already committed!** Return committed result idempotently (`succeeded`). Zero second posting.
    - If `Payment.status == 'approved'` AND no `executed` `Transaction` exists matching `payment_id` or `execution_fingerprint` AND `Approval.status != 'consumed'`:
      → **`Tx1` definitely did NOT commit.**
      - If failure was **transient** and approval/review remain valid & unexpired → mark `payment_executions.status = 'failed_retryable'` (keep `Payment.status = 'approved'`, `approval = active`, `review = cleared`, `reservation = active`), emit `AuditEvent(event_type='payment.execution.interrupted', outcome='error')`.
      - If failure was **permanent / security / invariant** (or approval/review expired/revoked) → mark `payment_executions.status = 'failed_terminal'`, transition `Payment.status = 'failed'` (with sanitized `failure_reason`), mark `payment_reservations = 'released'`, mark `approvals = 'revoked'` (if still `active`), mark `review_clearances = 'invalidated'` (if still `cleared`), optionally insert diagnostic `Transaction(status='failed', executed_at=NULL, 0 LedgerEntry rows)`, and emit `AuditEvent(event_type='payment.execution_failed', outcome='error')`.
    - If DB is unreachable, lock wait times out, or cross-table state is **contradictory** (e.g., `Payment.status == 'executed'` without matching `LedgerEntry` rows, or `Approval.status == 'consumed'` with `Payment.status == 'approved'`):
      → **Fail closed as `uncertain`** (mark `payment_executions.status = 'uncertain'` if DB writable, else return HTTP `503` without claiming failure or success; emit sanitized operational alert/audit). **Never** retry posting or mark `failed` automatically.

### 3. Recovery & Concurrency Rules

- **No blind retry from `in_progress` or `uncertain`:** A retry hitting an `in_progress` or `uncertain` execution MUST run reconciliation first (under canonical locks). If the original `Tx1` is still holding locks, the reconciler blocks cleanly or returns `409`/`503` (`EXECUTION_IN_PROGRESS` / `EXECUTION_OUTCOME_UNCERTAIN`).
- **Concurrent recovery attempts:** Serialized by the same canonical `SELECT ... FOR UPDATE` lock order (`Account` → `Invoice` → `Payment` → `PaymentExecution`). The first reconciler transitions `in_progress -> succeeded | failed_retryable | failed_terminal`; the second reads the already-resolved state and returns it idempotently (no double failure audit or double posting).
- **Retrying a `failed_retryable` execution:** Creates a **new** `payment_executions` row (incrementing `attempt_number`, linked to the same `payment_id` and `execution_fingerprint`; allowed by partial unique index because `failed_retryable` is excluded from `('in_progress', 'succeeded', 'uncertain')`) — OR updates the caller-facing retry metadata carefully while keeping historical failed attempts immutable! *Design choice:* inserting a **new** row per attempt (`attempt_number = 1, 2, ...`, with `execution_idempotency_key` unique per attempt, or composite `(execution_idempotency_key, attempt_number)`) preserves complete audit history of every attempt! (Specifically: **same caller `idempotency_key` + `attempt_number`**, where `UNIQUE(execution_idempotency_key, attempt_number)` and `UNIQUE(payment_id, execution_idempotency_key) WHERE status IN ('in_progress', 'succeeded', 'uncertain')` allow explicit retry after `failed_retryable` while preserving every prior attempt row intact!)
- **Reconciliation actor & authorization:** Explicit `POST /api/v1/payments/{id}/reconcile` (planned Stage 4 route; `operator` or `admin` with `payments:execute`, never `agent_service`) plus automatic read-before-write reconciliation on client retries. Manual resolution of genuinely *contradictory* `uncertain` states requires `admin` investigation and database verification — never automatic bypass.
- **Reversal crash recovery:** Follows the exact same rule (re-query `transactions` by `reverses_transaction_id` + `request_fingerprint` + `idempotency_key` under lock before declaring a reversal failed or retrying; `uq_transactions_active_reversal` blocks duplicate active/executed reversals).

## Consequences & Trade-Offs

### Positive
- Eliminates split-brain double-payment risks across crashes, TCP drops, and uncertain commits.
- Preserves FinGuard's existing 9-state `PaymentStatus` machine and zero-extra-infrastructure PostgreSQL design.
- Keeps approval consumption strictly atomic with ledger posting — zero orphaned consumed approvals or unapproved ledger entries.
- Full immutable history of every interrupted/retried execution attempt via `payment_executions` + `AuditEvent.attempt_id`.

### Negative / Costs
- Adds one lightweight `Tx0` commit per payout execution attempt (acceptable for FinGuard's simulated scale).
- Requires careful handling of stale `in_progress` rows if a server crashes mid-request (handled on retry or explicit `/reconcile` call — no background sweeper daemon needed!).

### Mitigations
- Canonical lock ordering prevents deadlocks across concurrent execution, cancellation, review, and recovery.
- Explicit failure classification separates retryable infrastructure faults from terminal business/security failures.

## Related Documents

- [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [ADR 0005: Append-Only Enforcement and Double-Entry Integrity](0005-append-only-enforcement.md)
- [ADR 0012: Execution Idempotency and Execution Fingerprint](0012-execution-idempotency-and-fingerprint.md)
