# FinGuard Stage 4 Execution, Idempotency, Recovery & Reversal Architecture

> **Document Status:** Stage 4B Schema/Fingerprint Foundation (`0013`–`0016`), Stage 4E Deterministic Payout Execution & Idempotency, Stage 4F Phase 2 Crash Recovery & Reconciliation (`POST /api/v1/payments/{payment_id}/reconcile`), and Stage 4F Phase 3 Reversal Service, Routes (`POST /api/v1/payments/{payment_id}/reverse`, `POST /api/v1/transactions/{transaction_id}/reverse`), Ledger Service Fixes (`post_reversal_flush_only`, canonical lock order, full replay comparison), and Security Tests are Implemented (awaiting manual Phase 3 test verification); high-value reversal dual-control threshold and approval workflow remain **unconfigured and fail-closed (`503 ReversalPolicyUnavailableError`)**.  
> **Scope:** Payment execution lifecycle, execution fingerprint, database-backed idempotency, atomic double-entry posting boundaries, crash recovery and uncertain-commit reconciliation, compensating reversal architecture (with unconfigured high-value dual-control policy boundary), and single canonical Stage 4 Alembic migration plan (`0013`–`0016`).  
> **Authoritative References:** [ADR 0003](adr/0003-currency-and-minor-units.md), [ADR 0004](adr/0004-payments-vs-transactions.md), [ADR 0005](adr/0005-append-only-enforcement.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md), [ADR 0010](adr/0010-signed-payload-bound-approvals.md), [ADR 0011](adr/0011-separation-of-duties.md), [ADR 0012](adr/0012-execution-idempotency-and-fingerprint.md), [ADR 0013](adr/0013-execution-recovery-model.md), [APPROVAL_MODEL.md](APPROVAL_MODEL.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [DATABASE_SECURITY.md](DATABASE_SECURITY.md).

---

## 1. Execution Eligibility & Preconditions

A `Payment` is eligible for execution (`POST /api/v1/payments/{payment_id}/execute`) **if and only if** every condition below passes live inside the Bank Service (never trusting cached client state or agent assertions):

1. **Authentication & RBAC:** Authenticated `Principal` via `get_current_principal` holding `Permission.PAYMENTS_EXECUTE` (`operator` or `admin` ONLY; `agent_service`, `approver`, and `evaluator_readonly` receive `403 Forbidden`).
2. **Account Scope:** `payment.source_account_id in principal.authorized_account_ids` (configuration-backed scope per Stage 3F, preserving non-enumerating error handling).
3. **Separation of Duties ([ADR 0011](adr/0011-separation-of-duties.md)):** Using server-verified `principal_id` values: **`E != P`**, **`E != A`**, **`E != R`**, and **`E != GA`** (when payment entered `pending_review`) — all mandatory with zero exceptions.
4. **Payment State:** `Payment.status == 'approved'`, `gateway_decision_audit_id IS NOT NULL`, `approval_id IS NOT NULL`, `transaction_id IS NULL`, `executed_at IS NULL`.
5. **Approval Verification ([APPROVAL_MODEL.md](APPROVAL_MODEL.md) §3.2):** Locked `approvals` row is `status == 'active'`, `revoked_at IS NULL`, `consumed_at IS NULL`, `evaluated_at < expires_at` (`FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` default), known `canonical_version` & `signing_algorithm` (`HMAC-SHA256`), trusted `key_id` (`active_signing | verify_only`), live-recomputed `payload_hash` matches, and constant-time `hmac.compare_digest` signature verifies.
6. **Mandatory Gate B Review Clearance Verification:** **Every** `approved` payment (zero exceptions by amount, Gateway decision, risk score, beneficiary category, or operator identity) must hold a locked `review_clearances` row with `review_phase == 'pre_execution_review'`, matching `payment_id` and `approval_id`, `status == 'cleared'`, `evaluated_at < expires_at` (`FINGUARD_BANK_REVIEW_TTL_SECONDS = 900` default, bounded by `approval.expires_at`), `bound_payload_hash == recomputed_payload_hash`, `reviewer_type == 'approver'`, and strict distinctness (`P != R`, `A != R`; plus `P != GA`, `GA != A`, and `GA != R` when a Gate A `gateway_exception_review` row exists — three distinct `approver` `principal_id`s). A Gate A clearance (`gateway_exception_review`) **never** satisfies this check.
7. **Trusted Banking Context & Stage 3 Gateway Recheck (Stage 4 H1 Hardened):** Execution requires `policy_config_status == 'configured'`, a non-`None` `PolicyConfiguration`, and `policy_config.is_complete is True`; `missing`, `invalid`, or incomplete policy configuration fails closed with HTTP `503 Service Unavailable` (`PolicyConfigurationUnavailableError`) without consuming or revoking valid approvals/reservations. Execution compares `execution_policy_hash` (covering `beneficiary_cooling_off_seconds`, `cooling_off_violation_verdict`, `currency`, `min_account_balance_minor`, `period_spend_limit_minor`, `single_payment_limit_minor`, and `spend_window_seconds`) against the linked Gateway audit event (falling back to `policy_config_hash` for pre-H1 rows lacking `execution_policy_hash`) so material policy changes fail closed while unrelated metadata/proposal-only changes (`config_version`, `overdue_invoice_verdict`, `single_payment_review_*`, `velocity_*`, `cross_invoice_duplicate_*`) do not invalidate valid approvals. Re-evaluated live under row locks:
   - `Invoice.status == 'open'`, exact match on `beneficiary_id`, `amount_minor`, `currency` (`POL-001`).
   - `Beneficiary.status == 'active'`, `is_allowlisted is True`, matching `currency`, cooling-off satisfied (`POL-002`, `POL-003`).
   - Source `Account` is `operating`, `active`, matching `currency`, and `balance_minor >= amount_minor` (note: do **not** double-subtract the payment's own `active` reservation! Available capacity net of *other* active holds must satisfy `>= min_account_balance_minor`, and `balance_minor` must cover `amount_minor` with `>= 0` non-negative check per `ck_accounts_balance_non_negative`).
   - Settlement clearing account (`CL-SETTLE-001`, resolved strictly server-side from config — never client input!) is `clearing`, `active`, matching `currency`, and `balance_minor >= amount_minor` (because crediting a `debit`-normal `clearing` account *decreases* its balance!).
   - Live `single_payment_limit_minor` (`payment.amount_minor <= policy_config.single_payment_limit_minor`), period spend limit (`POL-004`, excluding this payment's own active reservation before replacing it with the executed payout), and duplicate invoice checks (`POL-007`, excluding self) remain consistent.
   - *(Note on `POL-006` velocity & `POL-001` overdue:* `Payment` was already counted in velocity since `pending_review`/`gateway_approved` and already cleared Gate A if overdue; execution must not double-count itself or falsely block an already-reserved payment.)*
   - *(Note on `transactions.idempotency_key` collisions — Stage 4 H1:* Before `Tx0` creates a `PaymentExecution` intent, execution checks for collisions against existing immutable `transactions.idempotency_key` values and fails with `409 IdempotencyConflictError` without mutating the payment, approval, Gate B review, or reservation.)*
8. **Reservation Validation:** Locked `payment_reservations` row exists for `payment_id`, `status == 'active'`, `source_account_id == payment.source_account_id`, `amount_minor == payment.amount_minor`, `currency == payment.currency`.

---

## 2. Five Distinct Identities (Never Conflated)

| Identity | Column(s) | Purpose | Lifetime / Uniqueness |
|---|---|---|---|
| **Payment identity** | `payments.id` | Business intention to pay one vendor `Invoice` | Immutable UUID PK; `uq_payments_active_invoice` |
| **Approval identity** | `approvals.id` | Single signed, payload-bound human approval artifact | Immutable UUID PK; partial unique `WHERE status IN ('active', 'consumed')` per `payment_id` |
| **Idempotency key** | `payment_executions.execution_idempotency_key`; `transactions.idempotency_key` | Caller-provided correlation key for safely retrying a specific execution/reversal call | Immutable; `UNIQUE (execution_idempotency_key, attempt_number)` on `payment_executions` (+ trigger preventing key reuse across different payments/fingerprints/executors) and `UNIQUE` on `transactions.idempotency_key` |
| **Execution fingerprint** | `payment_executions.execution_fingerprint`; `transactions.request_fingerprint` | Deterministic SHA-256 digest of the **exact semantic financial operation** (independent of caller retry key) | Immutable `CHAR(64)` lowercase hex; partial unique `WHERE status IN ('in_progress', 'succeeded', 'uncertain')` on `payment_executions` and `WHERE request_fingerprint IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` on `transactions` |
| **Database transaction identity** | `transactions.id` (accounting entity) vs. PostgreSQL `xid` (ephemeral MVCC tx ID) | `transactions.id` owns `2` immutable `LedgerEntry` rows; `xid` is internal DB concurrency metadata only | `transactions.id` UUID PK (`payments.transaction_id` `UNIQUE` FK); `xid` never used for business idempotency |

---

## 3. Execution Fingerprint Specification

Canonical UTF-8 JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False`), SHA-256 lowercase 64-char hex digest.

### 3.1 Payout Fingerprint (`finguard.exec_fp.v1`)

Bound fields:
- `fingerprint_version`: `"finguard.exec_fp.v1"`
- `operation_type`: `"simulated_payout"`
- `payment_id`, `invoice_id`, `source_account_id`, `destination_account_id` (server-resolved clearing account), `beneficiary_id`
- `amount_minor` (exact `int`), `currency` (`"INR"`)
- `approval_id`, `approval_payload_hash`
- `review_clearance_id`, `review_bound_payload_hash`
- `gateway_decision_audit_id`

### 3.2 Reversal Fingerprint (`finguard.rev_fp.v1`)

Bound fields:
- `fingerprint_version`: `"finguard.rev_fp.v1"`
- `operation_type`: `"reversal"`
- `original_transaction_id`
- `original_payment_id` (`null` for direct non-payment internal transaction reversals)
- `source_account_id` (`original.destination_account_id`)
- `destination_account_id` (`original.source_account_id`)
- `amount_minor` (exact `int`), `currency` (`"INR"`)

### 3.3 What It Prevents

- **Duplicate execution with same key:** Blocked by `UNIQUE (execution_idempotency_key, attempt_number)` + replay lookup.
- **Duplicate execution with different key:** Blocked by partial unique indexes on `execution_fingerprint` / `request_fingerprint`, `payments.transaction_id`, `approvals`, and `payment_executions(payment_id)`.
- **Re-execution of an already completed payment:** Blocked by `Payment.status == 'executed'`, `approvals.status == 'consumed'`, and partial unique indexes covering `'succeeded'` / `'executed'`.
- **Execution using modified payment details:** Fingerprint incorporates live DB fields + `approval_payload_hash` + `review_bound_payload_hash`; any drift yields a different fingerprint and fails signature/hash verification.
- **Reuse of an idempotency key for a different operation:** Trigger & service compare `(payment_id, execution_fingerprint, executor_type, executor_id)` and fail closed with `409 IdempotencyConflictError`.

---

## 4. Exactly-Once Financial Posting & Transaction Boundaries

> **Why application checks alone are insufficient:** Two concurrent workers running `SELECT ... WHERE status = 'approved'` under `READ COMMITTED` can both observe `approved` before either commits, causing double payouts if PostgreSQL lacks row locks, unique constraints, and atomic single-commit transitions.

### 4.1 Global Canonical Lock Order (Deadlock Prevention)

Every Stage 4 mutating path (execution, cancellation, approval, review, revocation, expiry, recovery, reversal) acquires `SELECT ... FOR UPDATE` with `populate_existing=True` in this **strict global ascending order**:

1. `accounts` rows — **ascending `id` UUID order** (`operating` + `clearing`, matching `LedgerService._lock_accounts_ordered` and `0009` trigger `fn_transactions_require_active_accounts`)
2. `invoices` row
3. `beneficiaries` row
4. `payments` row
5. `payment_reservations` row
6. `approvals` row
7. `review_clearances` row(s) — ascending `id` UUID order
8. `transactions` row(s) — ascending `id` UUID order (reversals locking `original_tx`)
9. `payment_executions` row
10. `AuditService.append_event()` advisory lock (`pg_advisory_xact_lock('finguard.audit_events.hash_chain')`) — **always acquired last** so no row lock is ever awaited while holding the global audit chain lock!

### 4.2 Three-Transaction Execution Protocol (`Tx0` → `Tx1` → `Tx2`)

```text
Client: POST /api/v1/payments/{id}/execute { execution_idempotency_key }
  │
  ├─► AuthN / RBAC / Account Scope / Pre-flight Idempotency Lookup
  │     • If succeeded match (same key, same fingerprint, same executor) -> 200 OK replay
  │     • If key conflict (diff payment/fingerprint/executor) -> 409 IdempotencyConflictError
  │     • If existing in_progress / uncertain -> run Reconciliation (§5.2) first!
  │
  ├─► [Tx0: Persist Execution Intent]  (NO ledger/balance/approval/payment mutations)
  │     • Lock Payment -> Approval -> ReviewClearance (brief read check) or insert guarded by partial unique indexes
  │     • Insert payment_executions (status='in_progress', attempt_number=N, execution_fingerprint=fp)
  │     • Append AuditEvent('payment.execution.started', outcome='info', attempt_id=exec.id)
  │     • COMMIT Tx0
  │
  ├─► [Tx1: Single Atomic Financial Posting]  (READ COMMITTED + Canonical FOR UPDATE Locks)
  │     • Lock (1..9) in canonical order with populate_existing=True
  │     • Re-verify ALL preconditions (§1): SoD, approval sig/key/expiry/revocation/hash,
  │       Gate B review clearance/expiry/hash, Gateway invariants, balances, reservation active
  │     • Insert Transaction(simulated_payout, request_fingerprint=fp, current_attempt_id=exec.id,
  │                          status='pending') -> flush -> status='authorized' -> flush
  │     • Insert LedgerEntry #1 (DEBIT operating) & LedgerEntry #2 (CREDIT clearing)
  │     • Update source_account.balance_minor & clearing_account.balance_minor
  │     • Update Transaction -> 'executed' (executed_at=now)
  │     • Update Payment -> 'executed' (transaction_id=tx.id, executed_at=now)
  │     • Update Invoice -> 'paid'
  │     • Update PaymentReservation -> 'consumed'
  │     • Update Approval -> 'consumed' (consumed_at=now)
  │     • Update ReviewClearance (Gate B) -> 'consumed' (consumed_at=now)
  │     • Update PaymentExecution -> 'succeeded' (transaction_id=tx.id, completed_at=now)
  │     • Append AuditEvent('payment.executed', outcome='allowed', payment_id, tx_id, attempt_id)
  │     • COMMIT Tx1  ──► fires deferred triggers (0006, 0009, 0015) re-reading final rows!
  │
  └─► On Tx1 failure or ambiguous COMMIT:
        ROLLBACK (if active) -> open separate [Tx2: Post-Rollback Classification / Reconciliation]
```

> **Important Refactoring Note for Phase 4B:** `LedgerService._execute_atomic_double_entry()` (`services/bank/app/services/ledger_service.py` line 301) currently calls `commit_session()` directly and omits `payment_id` on `AuditEventCreate`. Stage 4 payment execution and payment reversal **must** extract/use a flush-only ledger posting helper so `Transaction`, `LedgerEntry`, `Account`, `Payment`, `Invoice`, `PaymentReservation`, `Approval`, `ReviewClearance`, `PaymentExecution`, and `AuditEvent(payment_id=...)` commit in **one single `COMMIT`**!

### 4.3 PostgreSQL Constraints Protecting Exactly-Once Posting

1. `payments.transaction_id` `UNIQUE` FK (`ON DELETE RESTRICT`).
2. `payments.approval_id` `UNIQUE` FK (`ON DELETE RESTRICT`) + `uq_approvals_active_or_consumed_payment`.
3. `uq_payments_active_invoice` partial unique index.
4. `payment_executions`: `UNIQUE (execution_idempotency_key, attempt_number)` + `uq_payment_executions_active_idempotency_key` + `uq_payment_executions_active_payment` + `uq_payment_executions_active_fingerprint`.
5. `transactions`: `UNIQUE (idempotency_key)` + `uq_transactions_request_fingerprint_active` + `uq_transactions_active_reversal`.
6. Deferred triggers (`0006` exact `COUNT(*) = 2` balanced entries + dual-path balance reconciliation; `0009` active accounts; planned `0015` `Payment`/`Approval`/`ReviewClearance`/`PaymentReservation`/`Transaction`/`PaymentExecution` final-row cross-table consistency).
7. `ck_accounts_balance_non_negative` (`balance_minor >= 0`).

Because all checks execute inside one atomic `COMMIT` using PostgreSQL MVCC, **no intermediate state (`pending`, `authorized`, partial ledger entry, unconsumed-tx-with-consumed-approval) is ever visible outside `Tx1`**.

---

## 5. Recovery & Uncertain Execution Architecture

### 5.1 Execution Outcome Classification (`payment_executions.status`)

Keeping the existing 9-state `PaymentStatus` machine intact, `payment_executions` distinguishes all five required operational outcomes:

| Required Classification | Persisted Representation | `Payment.status` | Recovery / Retry Action |
|---|---|---|---|
| **Definitely not executed** | No `payment_executions` row (failed pre-`Tx0` or `Tx0` rolled back) | `approved` | Safe to submit fresh execution request |
| **Currently executing** | `payment_executions.status == 'in_progress'` (lock held by live `Tx1`, or crashed after `Tx0`) | `approved` | Block blind retry; run Reconciliation (§5.2) |
| **Successfully executed** | `payment_executions.status == 'succeeded'` + `Transaction.status == 'executed'` + 2 `LedgerEntry` rows | `executed` (or `reversed`) | Return committed result idempotently (`200 OK`) |
| **Failed and safely retryable** | `payment_executions.status == 'failed_retryable'` (`Tx1` confirmed rolled back; transient fault; approval/review still valid & unexpired) | `approved` (approval, review, reservation remain `active`/`cleared`) | Safe retry creating `attempt_number + 1` after re-verifying all preconditions |
| **Failed terminally (non-retryable)** | `payment_executions.status == 'failed_terminal'` (`Tx1` confirmed rolled back; permanent/business/security fault) | `failed` (terminal; approval `revoked`/`expired`, review `invalidated`, reservation `released`, optional diagnostic `Transaction(status='failed', 0 entries)`) | **No retry** on same `Payment`; new proposal & approval required |
| **Outcome uncertain — reconciliation required** | `payment_executions.status == 'uncertain'` (DB unreachable, lock timeout, or contradictory cross-table state) | Unchanged (do **not** overwrite!) | Block all retries; return `503`/`409`; require reconciliation / `admin` investigation |

### 5.2 Complete Crash & Fault Recovery Matrix (8 Scenarios)

| # | Failure Scenario | Durable DB State Immediately After | How `Tx2` / Reconciliation Resolves It | Second Posting Possible? |
|---|---|---|---|---|
| 1 | **App crash before execution begins** (before `Tx0` commits) | `Payment = approved`, `Approval = active`, `Review = cleared`, `Reservation = active`, no `payment_executions` row | Client retries cleanly; starts `Tx0` (`attempt_number = 1`) | **No** |
| 2 | **Crash during execution** (after `Tx0` commits, before `Tx1` commits) | PostgreSQL auto-rolls back `Tx1`. `payment_executions = in_progress`, `Payment = approved`, `Approval = active`, `Reservation = active`, `0` `Transaction`/`LedgerEntry` | Reconciler acquires canonical locks (`populate_existing=True`), confirms no committed `Transaction` & `Payment = approved` & `Approval != consumed` -> marks `failed_retryable` (if approval/review unexpired & invariants pass) or `failed_terminal` (`Payment = failed` + releases reservation + voids approval) | **No** |
| 3 | **Database transaction rollback** (deadlock, serialization failure, account frozen, insufficient funds, deferred trigger failure) | `Tx1` rolled back completely; zero `LedgerEntry` rows, balances unchanged, `Approval` still `active` | Transient (`40P01`/`40001`/`55P03` lock timeout) -> `failed_retryable` (`Payment` stays `approved`); permanent/business/integrity failure -> `failed_terminal` (`Payment = failed`, reservation `released`, approval `revoked`/`expired`, optional `Transaction(failed, 0 entries)`) | **No** |
| 4 | **Crash after `Tx1` `COMMIT` succeeds, before HTTP response** | All `Tx1` rows committed: `Payment = executed`, `Transaction = executed`, `2` `LedgerEntry` rows, `Approval = consumed`, `Review = consumed`, `Reservation = consumed`, `PaymentExecution = succeeded` | Reconciler / retry reads committed `PaymentExecution = succeeded` + `Payment = executed` + `Transaction = executed` (matching `execution_fingerprint`) -> returns committed `executed` result idempotently | **No** |
| 5 | **Client retry after uncertain timeout / TCP drop** | Either `Tx1` is still running, already committed, or rolled back | Reconciler acquires canonical locks (waiting for any in-flight `Tx1` to finish!), then classifies strictly into `succeeded`, `failed_retryable`, `failed_terminal`, or `uncertain` (if lock timeout / DB down) | **No** |
| 6 | **Concurrent recovery attempts** (`POST /reconcile` or simultaneous retries) | One reconciler acquires canonical `Account -> ... -> PaymentExecution` lock first; second waits | First resolves `in_progress -> succeeded \| failed_retryable \| failed_terminal`; second sees resolved state (`populate_existing=True`) and returns it idempotently (no duplicate failure audits or postings) | **No** |
| 7 | **Approval consumption during interrupted execution** | Because `Approval.status = 'consumed'` happens **solely inside `Tx1`**, PostgreSQL atomicity guarantees either `(Approval = consumed AND Tx = executed + 2 entries)` OR `(Approval = active AND 0 entries)` | If contradictory state is ever detected (e.g., manual DB corruption), reconciler halts in `uncertain` and alerts `admin` — never auto-retries | **No** |
| 8 | **Execution with truly uncertain outcome** (DB down during check, lock wait timeout, contradictory rows) | Unverified | Returns HTTP `503` (`EXECUTION_OUTCOME_UNCERTAIN`), persists `uncertain` if DB accepts write; **never** claims `failed` or `executed` and blocks all further execution attempts until resolved | **No** |

### 5.3 Reconciliation Endpoint

Planned Stage 4 route: `POST /api/v1/payments/{payment_id}/reconcile` (`Permission.PAYMENTS_EXECUTE`: `operator` or `admin`; `403` for `agent_service`, `approver`, `evaluator_readonly`). Reads/locks authoritative DB state using `payment_id` + `execution_fingerprint` + `execution_idempotency_key`; emits `payment.execution.reconciled` (`AuditEvent`). Manual resolution of *contradictory* `uncertain` anomalies requires `admin` investigation and explicit forensic verification (never an automated override API).

---

## 6. Reversal Architecture (Compensating Financial Operation)

Reversal is a **separate, compensating financial operation** — never an ordinary payment edit and never a mutation/deletion of original `Transaction` or `LedgerEntry` rows ([ADR 0004](adr/0004-payments-vs-transactions.md), [LEDGER_DESIGN.md](LEDGER_DESIGN.md) §8).

### 6.1 Core Reversal Rules

1. **Zero mutation/deletion of history:** Original `Transaction(status='executed')` and its two `LedgerEntry` rows remain permanently untouched (`finguard_bank_runtime` lacks `UPDATE/DELETE/TRUNCATE` grants + append-only triggers).
2. **Full reversal only:** Partial reversals are out of scope. Reversal mirrors exact `amount_minor` and `currency` (`'INR'`), swaps `source_account_id` and `destination_account_id` (`DEBIT clearing`, `CREDIT operating` for a `simulated_payout`), and references `reverses_transaction_id = original_tx.id`.
3. **Linked business state (single atomic `Tx1`):**
   - Inserts new `Transaction(transaction_type='reversal', reverses_transaction_id=original.id, request_fingerprint=rev_fp, status='pending' -> 'authorized' -> 'executed')`.
   - Inserts `2` inverse balanced `LedgerEntry` rows.
   - Restores both `Account.balance_minor` projections (`clearing` increases, `operating` increases; or for internal/credit reversals, checks `balance_minor >= amount_minor` so `ck_accounts_balance_non_negative` never fails).
   - Transitions `Payment.status` `executed -> reversed` (`reversed_at = now`). *(This transition records the business consequence of the separate executed reversal `Transaction`; the original `Transaction` stays `executed`.)*
   - Transitions `Invoice.status` `paid -> open` (if currently `paid`; overdue remains computed dynamically from `due_date`; `admin` may separately transition `open -> disputed`).
   - Appends hash-chained `AuditEvent(event_type='payment.reversed', outcome='allowed', payment_id=payment.id, transaction_id=reversal_tx.id, details={original_transaction_id, reversal_transaction_id, reversal_fingerprint, reversal_reason, ...})`.
   - *Note:* `PaymentReservation` stays `consumed` (it was consumed at payout execution) and `Approval` stays `consumed` (historical fact!). Reversed payments **continue to count** in Stage 3 `POL-004` rolling-window gross spend (`ReservationService.get_account_usage_summary`), preventing reversal-churn limit bypasses!
4. **Duplicate reversal prevention:**
   - `transactions.idempotency_key` (`UNIQUE`).
   - `uq_transactions_active_reversal` partial unique index on `transactions(reverses_transaction_id) WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')`.
   - `uq_transactions_request_fingerprint_active` partial unique index covering `rev_fp`.
   - Row lock on `original_tx` (`FOR UPDATE`) and `Payment` (`FOR UPDATE`).
   - Retries after a `failed`/`rejected` reversal attempt (zero ledger entries) release the partial unique slot cleanly and require a fresh `idempotency_key`.
5. **Reversal authorization & SoD:**
   - Route: `POST /api/v1/payments/{payment_id}/reverse` (and `POST /api/v1/transactions/{transaction_id}/reverse` for non-payment transactions) requiring `Permission.PAYMENTS_REVERSE` (`admin` ONLY; `403` for `agent_service`, `operator`, `approver`, `evaluator_readonly`).
   - Required payload: `idempotency_key`, non-empty `reversal_reason` (`max_length=255`).
   - **SoD ([ADR 0011](adr/0011-separation-of-duties.md)):** `Rev != E` (mandatory), `Rev != A`, `Rev != R` (Gate B), `Rev != GA` (Gate A), and `Rev != P`.
6. **Ineligible / already-reversed behavior:**
   - Already `reversed` (`Payment.status == 'reversed'` or existing `executed` reversal tx): same `idempotency_key` + matching `reversal_fingerprint` + matching `actor_id` + `reason` returns existing reversal idempotently; different `idempotency_key` or mismatched payload returns `409 Conflict` (+ `AuditEvent(event_type='payment.reversal.denied', outcome='denied')`).
   - Non-`executed` `Payment` (`proposed`, `pending_review`, `gateway_approved`, `approved`, `rejected`, `cancelled`, `failed`): `409 Conflict` (use `/cancel` for unexecuted payments!).
   - `original.transaction_type IN ('reversal', 'opening_balance')`: rejected (`409` / `LedgerIntegrityError`; enforced by `LedgerService` and `0006` trigger).
   - Frozen/closed account or insufficient balance on prior recipient: rejected atomically (`409`, `Tx1` rolled back; `Payment` stays `executed`, `Invoice` stays `paid`).
7. **Reversal failure & uncertain commit:** Mirrors §5 — `Tx1` rollback leaves original postings, `Payment = executed`, and `Invoice = paid` completely intact; `Tx2` verifies committed state under lock before recording `payment.reversal_failed` (and optional diagnostic `Transaction(transaction_type='reversal', status='failed', executed_at=NULL, 0 LedgerEntry rows)`).

### 6.2 High-Value Reversal Dual Control (Owner Policy Boundary — Implemented Fail-Closed Gate)

- **Owner Decision:** Ordinary reversals require an authorized `admin` holding `payments:reverse` (satisfying §6.1 SoD). **High-value reversals require independent second-person approval** (a distinct authorized identity from `Rev`, `P`, `GA`, `A`, `R`, and `E`).
- **No invented or hardcoded threshold:** This design and implementation **intentionally do not set or hardcode a monetary threshold** or arbitrary environment variable (no invented rupee/paise cutoff, permission, role, or workflow).
- **Fail-closed unconfigured behavior (Stage 4F Phase 3):** Both `POST /api/v1/payments/{payment_id}/reverse` and `POST /api/v1/transactions/{transaction_id}/reverse` run full RBAC, account-scope, strict schema, anti-bypass, idempotency, state, original ledger evidence, and SoD checks, and then **fail closed with HTTP `503 Service Unavailable` (`ReversalPolicyUnavailableError`, `REVERSAL_DUAL_CONTROL_POLICY_UNCONFIGURED`)** while the threshold and second-person workflow remain unconfigured — emitting a hash-chained `payment.reversal.denied` / `transaction.reversal.denied` audit event (`outcome='error'`) with **zero** reversal transactions, ledger entries, or state mutations.
- **LedgerService fixes:** `LedgerService.post_reversal_transaction()` now enforces canonical lock order (`Account` ascending UUID -> `Payment` -> `Transaction` ascending UUID), blocks any payment-linked transaction (anti-bypass), and binds idempotent replays to `(transaction_type, reverses_transaction_id, description, initiated_by, request_fingerprint)`. `LedgerService.post_reversal_flush_only()` supports single-commit caller-owned `Tx1` reversals (`Payment: executed -> reversed`, `Invoice: paid -> open`).

---

## 7. Relationship to Existing Stage 3 Components

- **`SecurityGateway` (`app/security/`):** Preserved unchanged as the pure deterministic proposal gate (`authorizes_execution = False`). Stage 4 execution adds a separate execution-time invariant recheck reusing `PolicyConfiguration`, `DeterministicPolicyEngine`, and `GatewayContextService` (with a dedicated execution-time context mode excluding the payment's own active reservation so it does not self-block!).
- **`AuditService` (`app/services/audit_service.py`):** Sole hash-chain service reused for all Stage 4 events (`payment.approved`, `payment.approval.*`, `payment.review.*`, `payment.execution.*`, `payment.executed`, `payment.execution_failed`, `payment.reversed`, `payment.sod.denied`). No second hash chain is created.
- **`ReservationService` (`app/services/reservation_service.py`):** Reuses existing `consume_reservation()` (`active -> consumed` in `Tx1`) and `release_reservation()` (`active -> released` in `Tx2` / rejection / cancellation / expiry).
- **`LedgerService` (`app/services/ledger_service.py`):** Existing `post_internal_transaction` continues refusing `SIMULATED_PAYOUT`. A flush-only helper is planned for Phase 4B so `Tx1` wraps ledger posting + `Payment`/`Invoice`/`Reservation`/`Approval`/`ReviewClearance`/`PaymentExecution` + `AuditEvent(payment_id=...)` in one commit.

---

## 8. Verified Alembic Migration Head & Canonical Stage 4 Migration Plan

> **Single Source of Truth:** All Stage 4 ADRs (`0010`–`0013`) and docs (`APPROVAL_MODEL.md`, `PAYMENT_STATE_MACHINE.md`, `AUTHORIZATION_MODEL.md`, `THREAT_MODEL.md`) reference the **exact** proposed identifiers `0013`–`0016` below. Earlier provisional names (`0012_approvals.py`–`0015_approval_grants.py`) are superseded because `0012_proposal_attempt_windows` already exists on disk.

### 8.1 Verified Current Revision Chain (Single Head)

Inspection of the repository confirmed the actual Alembic migration head is **`0012_proposal_attempt_windows`**, **NOT** `0011_payment_reservations`, and that the revision graph is a single linear chain (single head; verified via `0012_proposal_attempt_windows.py`, `test_db_postgres.py` line 117 asserting `version_num == "0012_proposal_attempt_windows"` after `upgrade("head")`, and `conftest.py`'s `get_current_head()`):
*(Caveat: terminal/Python commands were prohibited in Phase 4A, so `alembic heads` was not run directly; run `alembic heads` and `alembic current` manually prior to Phase 4B.)*

- `0001_baseline` (`down_revision = None`) — read directly
- `0002_stage2_domain_schema` (`down_revision = 0001_baseline`) — read directly
- `0003_tx_reversal_lookup_index` (`down_revision = 0002_stage2_domain_schema`) — read directly
- `0004_append_only_triggers` (`down_revision = 0003_tx_reversal_lookup_index`) — read directly
- `0005_payment_state_transitions` (`down_revision = 0004_append_only_triggers`) — read directly
- `0006_ledger_reconciliation` (`down_revision = 0005_payment_state_transitions`) — read directly
- `0007_audit_hash_chain` (`down_revision = 0006_ledger_reconciliation`) — read directly
- `0008_column_level_update_grants` (`down_revision = 0007_audit_hash_chain`) — read directly
- `0009_stage2_security_hardening` (`down_revision = 0008_column_level_update_grants`) — read directly
- `0010_beneficiary_allowlisted_at` (`down_revision = 0009_stage2_security_hardening`) — read directly
- `0011_payment_reservations` *(revision ID verified via `0012`'s `down_revision`, `DATABASE_SECURITY.md`, `grants.sql`, `db_security.py`, and `test_db_postgres.py`; exact `.py` filename was not read due to no-command restriction — Phase 4B must open it before editing triggers!)*
- **`0012_proposal_attempt_windows`** (`down_revision = 0011_payment_reservations`) — **actual current head** (read directly; asserted in `services/bank/tests/integration/test_db_postgres.py` line 117)

Therefore, the provisional Stage 4 migration numbers `0012`–`0015` **conflict with `0012_proposal_attempt_windows`** and MUST shift up by `+1` to **`0013`–`0016`**.

### 8.2 Proposed Stage 4 Migration Sequence (`0013`–`0016`)

*(No migration files are created or executed in Phase 4A.)*

| Order | Planned Migration File (Revision ID) | Replaces Provisional | `down_revision` | Primary Purpose |
|---|---|---|---|---|
| 1 | `0013_approvals_and_reviews.py` (`0013_approvals_and_reviews`) | `0012_approvals.py` | `0012_proposal_attempt_windows` | Create `approvals` & `review_clearances` tables; add FK + unique constraint on `payments.approval_id` |
| 2 | `0014_execution_fingerprint.py` (`0014_execution_fingerprint`) | `0013_execution_fingerprint.py` | `0013_approvals_and_reviews` | Add `transactions.request_fingerprint`; create `payment_executions` table & idempotency/fingerprint partial unique indexes |
| 3 | `0015_payment_execution_transitions.py` (`0015_payment_execution_transitions`) | `0014_payment_execution_transitions.py` | `0014_execution_fingerprint` | Extend `payments` trigger (incl. `approved -> rejected` delta); add immutability, transition, SoD, and deferred commit-time cross-table triggers |
| 4 | `0016_approval_grants.py` (`0016_approval_grants`) | `0015_approval_grants.py` | `0015_payment_execution_transitions` | Apply deny-by-default `REVOKE` and explicit column-level `GRANT UPDATE (...)` on `approvals`, `review_clearances`, `payment_executions` |

#### Migration `0013_approvals_and_reviews`
- **Tables/columns:**
  - `approvals`: `id` (UUID PK), `payment_id` (UUID FK -> `payments.id`, NOT NULL), `gateway_decision_audit_id` (UUID FK -> `audit_events.id`, NOT NULL), `canonical_version` (`VARCHAR(32)` NOT NULL), `canonical_payload_json` (`JSON`/`JSONB` NOT NULL), `payload_hash` (`CHAR(64)` NOT NULL), `signing_algorithm` (`VARCHAR(32)` NOT NULL), `key_id` (`VARCHAR(64)` NOT NULL), `signature` (`VARCHAR(128)` NOT NULL), `approver_type` (`VARCHAR(32)` NOT NULL), `approver_id` (`VARCHAR(128)` NOT NULL), `status` (`VARCHAR(24)` NOT NULL: `active | consumed | revoked | expired`), `issued_at` (`TIMESTAMPTZ` NOT NULL), `expires_at` (`TIMESTAMPTZ` NOT NULL), `consumed_at` (`TIMESTAMPTZ` nullable), `revoked_at` (`TIMESTAMPTZ` nullable), `revocation_reason` (`VARCHAR(255)` nullable), `audit_event_id` (UUID FK -> `audit_events.id`, NOT NULL), `updated_at` (`TIMESTAMPTZ` NOT NULL).
  - `review_clearances`: `id` (UUID PK), `payment_id` (UUID FK -> `payments.id`, NOT NULL), `review_phase` (`VARCHAR(32)` NOT NULL: `gateway_exception_review | pre_execution_review`), `approval_id` (UUID nullable FK -> `approvals.id`), `gateway_decision_audit_id` (UUID FK -> `audit_events.id`, NOT NULL), `bound_payload_hash` (`CHAR(64)` NOT NULL), `reviewer_type` (`VARCHAR(32)` NOT NULL), `reviewer_id` (`VARCHAR(128)` NOT NULL), `status` (`VARCHAR(24)` NOT NULL: `cleared | rejected | invalidated | expired | consumed`), `decision_reason` (`VARCHAR(255)` NOT NULL), `reviewed_at` (`TIMESTAMPTZ` NOT NULL), `expires_at` (`TIMESTAMPTZ` NOT NULL), `invalidated_at` (`TIMESTAMPTZ` nullable), `invalidation_reason` (`VARCHAR(255)` nullable), `consumed_at` (`TIMESTAMPTZ` nullable), `audit_event_id` (UUID FK -> `audit_events.id`, NOT NULL), `updated_at` (`TIMESTAMPTZ` NOT NULL).
  - `payments.approval_id`: add `fk_payments_approval_id_approvals` (`ON DELETE RESTRICT`) + `uq_payments_approval_id` (partial unique `WHERE approval_id IS NOT NULL` or `UNIQUE` — PostgreSQL allows multiple `NULL`s).
- **Constraints & unique indexes:**
  - All FKs `ON DELETE RESTRICT` (matching `test_db_postgres.py` assertion `confdeltype = 'r'`).
  - `CHECK`s: `payload_hash` / `bound_payload_hash` 64-char lowercase hex, `expires_at > issued_at` / `expires_at > reviewed_at`, `approver_type = 'approver'`, **`reviewer_type = 'approver'`** *(Owner Decision: `payments:review` belongs solely to `approver`; no `admin` or new principal type)*, timestamp-status consistency (`consumed_at` iff `status = 'consumed'`, `revoked_at` iff `status = 'revoked'`, `invalidated_at` iff `status = 'invalidated'`, non-empty `revocation_reason`/`decision_reason`/`invalidation_reason`), `review_phase = 'pre_execution_review' -> approval_id IS NOT NULL` and `gateway_exception_review -> approval_id IS NULL`.
  - Partial unique indexes: `uq_approvals_active_or_consumed_payment` on `approvals(payment_id) WHERE status IN ('active', 'consumed')`; `uq_review_clearances_active_phase` on `review_clearances(payment_id, review_phase) WHERE status IN ('cleared', 'consumed')`.
  - *TTL configuration note:* `FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` and `FINGUARD_BANK_REVIEW_TTL_SECONDS = 900` live strictly in env-backed `Settings` (no schema table or migration required).
- **PostgreSQL-specific:** `JSONB(none_as_null=True)` (with SQLite `JSON` fallback, matching `audit_events`), regex hex check on PostgreSQL (length/character portable check for SQLite).
- **Upgrade/downgrade:** Additive tables + FK on `payments.approval_id` (existing Stage 2/3 rows have `approval_id = NULL`, so safe backfill-free upgrade). Downgrade drops FK/unique on `payments.approval_id`, then `review_clearances`, then `approvals` (clean on empty/test DB; caution on populated history).

#### Migration `0014_execution_fingerprint`
- **Tables/columns:**
  - `transactions`: add nullable `request_fingerprint` (`CHAR(64)`). Nullable preserves historical Stage 2/3 seed rows (`opening_balance`, `internal_transfer`, `simulated_credit`) without rewriting immutable rows!
  - `payment_executions`: `id` (UUID PK), `payment_id` (UUID FK -> `payments.id`, NOT NULL), `approval_id` (UUID FK -> `approvals.id`, NOT NULL), `review_clearance_id` (UUID FK -> `review_clearances.id`, NOT NULL), `execution_idempotency_key` (`VARCHAR(128)` NOT NULL), `attempt_number` (`INTEGER` NOT NULL `>= 1`), `execution_fingerprint` (`CHAR(64)` NOT NULL), `transaction_id` (UUID nullable UNIQUE FK -> `transactions.id`), `executor_type` (`VARCHAR(32)` NOT NULL), `executor_id` (`VARCHAR(128)` NOT NULL), `status` (`VARCHAR(24)` NOT NULL: `in_progress | succeeded | failed_retryable | failed_terminal | uncertain`), `failure_code` (`VARCHAR(64)` nullable), `failure_reason` (`VARCHAR(255)` nullable), `started_at` (`TIMESTAMPTZ` NOT NULL), `updated_at` (`TIMESTAMPTZ` NOT NULL), `completed_at` (`TIMESTAMPTZ` nullable), `reconciled_at` (`TIMESTAMPTZ` nullable), `reconciled_by` (`VARCHAR(128)` nullable), `audit_event_id` (UUID nullable FK -> `audit_events.id`).
- **Constraints & unique indexes:**
  - All FKs `ON DELETE RESTRICT`.
  - `CHECK`s: `attempt_number >= 1`, `execution_fingerprint` / `request_fingerprint` 64-char lowercase hex (when non-null), `executor_type IN ('operator', 'admin')`, `completed_at` consistency (`succeeded | failed_terminal | failed_retryable`).
  - `UNIQUE (execution_idempotency_key, attempt_number)`.
  - Partial unique indexes:
    - `uq_transactions_request_fingerprint_active` on `transactions(request_fingerprint) WHERE request_fingerprint IS NOT NULL AND status IN ('pending', 'authorized', 'executed')`
    - `uq_payment_executions_active_payment` on `payment_executions(payment_id) WHERE status IN ('in_progress', 'succeeded', 'uncertain')`
    - `uq_payment_executions_active_fingerprint` on `payment_executions(execution_fingerprint) WHERE status IN ('in_progress', 'succeeded', 'uncertain')`
    - `uq_payment_executions_active_idempotency_key` on `payment_executions(payment_id, execution_idempotency_key) WHERE status IN ('in_progress', 'succeeded', 'uncertain')`
- **Upgrade/downgrade:** Additive nullable column + new table. Downgrade drops `payment_executions`, then partial unique index and `transactions.request_fingerprint`.

#### Migration `0015_payment_execution_transitions`
- **Dependency:** **MUST inspect `0011_payment_reservations` `.py` file body directly in Phase 4B** before replacing `fn_payments_enforce_state_transition()` so all existing `pending_review` checks are preserved!
- **PostgreSQL triggers & functions (`op.get_bind().dialect.name == "postgresql"` guard, `SET search_path = pg_catalog, public`):**
  1. `fn_payments_enforce_state_transition()` update: preserve all 9 states and `pending_review` transitions; **add `approved -> rejected` (Owner Decision — Gate B rejection, NOT `approved -> failed`)**, retaining `approval_id` and `gateway_decision_audit_id` strictly when `OLD.status = 'approved'` while keeping `approval_id IS NULL` for rejections from `proposed`, `pending_review`, or `gateway_approved`, and requiring non-empty `rejection_reason` with `transaction_id`, `executed_at`, `reversed_at`, `failure_reason`, and `cancellation_reason` all `NULL`.
  2. `BEFORE INSERT` SoD & structural triggers on `approvals` (`approver_type = 'approver'`, `approver_id <> payment.proposed_by_id`, `approver_id <> Gate A review.reviewer_id` when Gate A exists, `payment.status = 'gateway_approved'`, `gateway_decision_audit_id` matches), `review_clearances` (`reviewer_type = 'approver'`, `reviewer_id <> payment.proposed_by_id`, and if `pre_execution_review`: `reviewer_id <> approval.approver_id`, `reviewer_id <> Gate A review.reviewer_id` when Gate A exists, `approval_id = payment.approval_id`, `bound_payload_hash = approval.payload_hash`), and `payment_executions` (prevent idempotency-key reuse for different `payment_id`/`execution_fingerprint`/`executor_id`; enforce **`executor_id <> payment.proposed_by_id`**, `<> approval.approver_id`, `<> Gate B review.reviewer_id`, and `<> Gate A review.reviewer_id` when Gate A exists; enforce `transactions.request_fingerprint IS NOT NULL` on new runtime `simulated_payout`/`reversal` inserts).
  3. Immediate `BEFORE UPDATE OR DELETE FOR EACH ROW` and `BEFORE TRUNCATE FOR EACH STATEMENT` triggers on `approvals`, `review_clearances`, and `payment_executions` (block `DELETE`/`TRUNCATE`, freeze immutable columns, enforce legal state transitions & terminal immutability).
  4. Deferred `CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED` (re-reading final persisted rows by PK at `COMMIT`, per [ADR 0005](adr/0005-append-only-enforcement.md)!) verifying:
     - `Payment.status = 'executed'` ⇒ linked `approvals.status = 'consumed'`, Gate B `review_clearances.status = 'consumed'`, `payment_reservations.status = 'consumed'`, `transactions.status = 'executed'` (`simulated_payout`, matching `request_fingerprint` = `payment_executions.execution_fingerprint`), `payment_executions.status = 'succeeded'`, and `invoices.status = 'paid'`.
     - `Payment.status = 'reversed'` ⇒ a separate `transactions(transaction_type='reversal', reverses_transaction_id=payment.transaction_id, status='executed')` exists and original `transactions` remains `'executed'`.
     - `Payment.status IN ('cancelled', 'rejected', 'failed')` (when `OLD.status` had approval/review/reservation) ⇒ no `active` `payment_reservations`, no `active` `approvals`, no `cleared` Gate B `review_clearances` left dangling.
- **Upgrade/downgrade:** Trigger/function replacement only. Downgrade restores exact pre-`0015` trigger definitions (verified from `0011` during Phase 4B!).

#### Migration `0016_approval_grants`
- **Explicit PostgreSQL grants (matching [ADR 0005](adr/0005-append-only-enforcement.md) and `infra/db/grants.sql`):**
  - `REVOKE UPDATE, DELETE, TRUNCATE` on `approvals`, `review_clearances`, `payment_executions` from `finguard_bank_runtime`.
  - `GRANT SELECT, INSERT` on `approvals`, `review_clearances`, `payment_executions` to `finguard_bank_runtime`.
  - Column-level `GRANT UPDATE (...)`:
    - `approvals`: `(status, consumed_at, revoked_at, revocation_reason, updated_at)`
    - `review_clearances`: `(status, invalidated_at, invalidation_reason, consumed_at, updated_at)`
    - `payment_executions`: `(status, transaction_id, failure_code, failure_reason, updated_at, completed_at, reconciled_at, reconciled_by, audit_event_id)`
  - `transactions` stays `(status, current_attempt_id, executed_at)` (`request_fingerprint` is **immutable**!).
  - `ledger_entries` & `audit_events` remain strictly `SELECT, INSERT` only; `alembic_version` remains zero privileges.
- **Mandatory Phase 4B lockstep updates (due to fail-closed startup guard `verify_runtime_database_privileges()`!):**
  - `infra/db/grants.sql`
  - `services/bank/app/db_security.py` (`APPROVED_DOMAIN_INSERT_TABLES` + `APPROVED_MUTABLE_UPDATE_COLUMNS`)
  - `services/bank/tests/db_security/test_roles.py`
  - `services/bank/tests/conftest.py` (`PostgresDbTestHarness.ensure_clean_head()`)
  - `services/bank/tests/integration/test_db_postgres.py` (update expected head revision to `0016_approval_grants` and `expected_tables`)
  - `services/bank/tests/api/test_route_permission_matrix.py` (register every new Stage 4 route!)
  *(Also note: `DATABASE_SECURITY.md` line 54 and `ARCHITECTURE.md` line 4 still mention `0011_payment_reservations` and should be refreshed in a later doc-sync step.)*
- **Upgrade/downgrade:** Downgrade revokes grants on the three Stage 4 tables (note: `0014`/`0013` downgrade drops the tables anyway).

### 8.3 Migration Dependencies

```text
0012_proposal_attempt_windows (actual current head)
   └─► 0013_approvals_and_reviews
          └─► 0014_execution_fingerprint
                 └─► 0015_payment_execution_transitions
                        └─► 0016_approval_grants
```

> **Note:** Also verify during Phase 4B that `test_roles.py` line 298 (`justified_update_tables = {"accounts", "transactions"}` in the pre-head catalog test) remains accurate and consistent with head tests (`table_updates == []`).
