# FinGuard Payment State Machine

> **Document Status:** Stages 2, 3 (`3B`–`3F`), 4B (Foundation), 4C (Approvals & Gate A), 4D (Mandatory Gate B Pre-Execution Review), 4E (Payment Execution & Idempotency), and 4F Phase 2 (`/reconcile`) Implemented and verified; Stage 4F Phase 3 reversal routes (`/payments/{id}/reverse`, `/transactions/{id}/reverse`) and atomic compensating posting primitives (`LedgerService.post_reversal_flush_only`, `ReversalService`) are implemented (awaiting manual verification) and fail closed (`503`) while high-value dual control remains unconfigured.  
> **Scope:** Single authoritative `Payment` lifecycle (9 states — no second payment state machine), legal/forbidden transitions, preconditions, principal triggers, field immutability, integration with separate Approval/Review/Execution/Reversal lifecycles, and explicit separation from the `Transaction` state machine.  
> **Related Documents:** [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md), [POLICY_RULES.md](POLICY_RULES.md), [APPROVAL_MODEL.md](APPROVAL_MODEL.md), [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md), [ADR 0004](adr/0004-payments-vs-transactions.md), [ADR 0006](adr/0006-principal-authorization.md) (Amendment), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md), [ADR 0010](adr/0010-signed-payload-bound-approvals.md)–[ADR 0013](adr/0013-execution-recovery-model.md).

---

## 1. Purpose & Separation from `Transaction`

FinGuard intentionally separates the business-level **`Payment`** workflow from the accounting-level **`Transaction`** lifecycle ([ADR 0004](adr/0004-payments-vs-transactions.md)):

- **`Payment`** represents a business intention to settle an authoritative vendor `Invoice` to an allowlisted `Beneficiary` from an `operating` `Account`. It owns proposal metadata, gateway validation status, human approval linkage, cancellation, failure, and reversal business status.
- **`Transaction`** represents an account-to-account financial posting event that owns `current_attempt_id` and produces immutable double-entry `LedgerEntry` rows when `executed`.

A `Payment` that is `rejected` or `cancelled` before execution **never creates a `Transaction` or `LedgerEntry`**.

---

## 2. Payment States

| State | Meaning | Terminal? | Has `Transaction` / `LedgerEntry`? | Stage Introduced |
|---|---|---|---|---|
| **`proposed`** | Initial state created when a proposer (`agent_service` or `operator`) submits a payment intention. Awaiting deterministic Security Gateway validation. | No | No / No | **Stage 2** |
| **`pending_review`** *(Implemented in Stage 3C/3F)* | Security Gateway found zero hard `DENY` violations, but at least one policy rule emitted `REVIEW`. Holds an `active` `payment_reservations` lock; awaits future human review clearance (`pending_review -> gateway_approved | rejected`) or authorized cancellation (`POST /api/v1/payments/{id}/cancel`, implemented in Stage 3F). Never skips directly to `approved` or `executed`. | No | No / No | **Stage 3** |
| **`gateway_approved`** | Passed all Stage 3 deterministic Security Gateway checks (or cleared from `pending_review` by human review). Holds an `active` `payment_reservations` lock; awaiting human cryptographic approval. | No | No / No | **Stage 3** |
| **`approved`** | Received a verified, unexpired, `HMAC-SHA256` payload-bound human approval (`finguard.approval.v1`, `FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` default) from an independent `approver` (`payments:approve`, `P != A`; `GA != A` when Gate A ran). **Requires mandatory Stage 4 Gate B independent pre-execution review clearance on EVERY `approved` payment** (`approver` holding `payments:review`, `P != R`, `A != R`; `GA != R` when Gate A ran — 3 distinct `approver` `principal_id`s for Gate A payments; `FINGUARD_BANK_REVIEW_TTL_SECONDS = 900` default) prior to execution; execution-attempt tracking lives in `payment_executions` (no extra `executing`/`uncertain` state on `PaymentStatus`). | No | No / No | **Stage 4** |
| **`executed`** | Financial execution committed atomically (`Tx1`): linked `Transaction` is `executed` (`request_fingerprint` set), two balanced `LedgerEntry` rows exist, balances updated, `Invoice` marked `paid`, `PaymentReservation` `consumed`, `Approval` `consumed`, Gate B `ReviewClearance` `consumed`, and `PaymentExecution` `succeeded`. | No (may transition only to `reversed` via separate compensating `reversal` `Transaction`) | Yes (`simulated_payout` tx + 2 entries) | **Stage 4** |
| **`rejected`** | Denied prior to execution—by Stage 3 Security Gateway (`proposed -> rejected`), Gate A human exception review (`pending_review -> rejected`), human `approver` (`gateway_approved -> rejected`), **or Stage 4 Gate B independent pre-execution review (`approved -> rejected`, Owner Decision — NOT `approved -> failed`; `0015_payment_execution_transitions` preserves `approval_id` for audit)**. | **Yes** | No / No | **Stage 3 / 4** |
| **`cancelled`** | Voluntarily withdrawn by an authorized human `operator` or `admin` prior to execution (`Stage 2`: `proposed -> cancelled`; `Stage 3`: `pending_review | gateway_approved -> cancelled`; `Stage 4`: `approved -> cancelled`, atomically revoking any unused `active` approval and invalidating Gate B review clearance). | **Yes** | No / No | **Stage 2 / 3 / 4** |
| **`failed`** | Execution was attempted from `approved` and failed **permanently** before posting (e.g., frozen account, insufficient funds at commit, approval expired/revoked, Gateway recheck `DENY`, or DB invariant check). Zero funds moved. *(Transient pre-commit faults such as deadlocks or crashes before `Tx1` commit leave `Payment.status = 'approved'` and record `payment_executions.status = 'failed_retryable'` instead!)* | **Yes** (new proposal required) | Optional `failed` tx record / **No `LedgerEntry`** | **Stage 4** |
| **`reversed`** | Business reflection that a previously `executed` payment has been fully offset by a **separate** executed compensating `reversal` `Transaction` with swapped debit/credit ledger postings. Original `Transaction` and `LedgerEntry` rows remain untouched. | **Yes** | Yes (original `executed` tx + new `executed` `reversal` tx) | **Stage 4** |

---

## 3. State Diagram

```mermaid
stateDiagram-v2
    [*] --> proposed : "Propose Payment (Stage 2)"
    proposed --> gateway_approved : "Gateway ALLOW (Stage 3)"
    proposed --> pending_review : "Gateway REVIEW (Stage 3)"
    proposed --> rejected : "Gateway DENY / Fail-Closed (Stage 3)"
    proposed --> cancelled : "Human Cancel (Stage 2)"

    pending_review --> gateway_approved : "Gate A Review Cleared (approver, payments:review)"
    pending_review --> rejected : "Gate A Review Rejected (approver, payments:review)"
    pending_review --> cancelled : "Human Cancel (Stage 3)"

    gateway_approved --> approved : "Approver Signs HMAC-SHA256 (payments:approve, 900s)"
    gateway_approved --> rejected : "Approver Rejects (payments:approve)"
    gateway_approved --> cancelled : "Human Cancel (Stage 3)"

    approved --> executed : "Tx1 Exec w/ Mandatory Gate B Cleared (900s, E!=P/A/R/GA)"
    approved --> rejected : "Gate B Review Rejects (payments:review; 0015)"
    approved --> failed : "Tx2 Permanent Exec Failure / Approval Expired (Stage 4)"
    approved --> cancelled : "Human Cancel / Approval Revoked (Stage 4)"

    executed --> reversed : "Admin Compensating Reversal Tx Executes (Stage 4)"

    rejected --> [*]
    cancelled --> [*]
    failed --> [*]
    reversed --> [*]
```

---

## 4. Complete State-Transition Table

| From State | Event / Trigger | To State | Preconditions | Authorized Principal / Component | Transaction / Ledger / Invoice Effects | Audit Event | Reversible? | Stage |
|---|---|---|---|---|---|---|---|---|
| *(none)* | `create_proposal` (`POST /api/v1/payments`) | `proposed` | Authenticated caller; `amount_minor > 0`; `currency == 'INR'`; unique `idempotency_key`; valid referenced `invoice_id`, `beneficiary_id`, `source_account_id` (`operating`); no active/executed payment exists for `invoice_id`. | `agent_service`, `operator` | Creates `Payment` (`status = 'proposed'`). No `Transaction` or `LedgerEntry`. `Invoice` remains `open`. | `payment.proposed` (`info`) | No (cancel via `cancelled`) | **Stage 2** |
| `proposed` | `gateway_allow` | `gateway_approved` | All Stage 3 deterministic checks (`POL-001`–`POL-007`) execute and return `ALLOW` under `Account` `FOR UPDATE` lock (`invoice.status == 'open'`, `payment.beneficiary_id == invoice.beneficiary_id`, `beneficiary.status == 'active' AND is_allowlisted`, cooling-off satisfied, `payment.amount_minor == invoice.amount_minor`, `currency == invoice.currency`, `source_account.status == 'active'`, available balance & spend/velocity/duplicate limits pass). | **Internal Stage 3 Security Gateway only** (never HTTP client override) | Updates `Payment.status = 'gateway_approved'`, sets `gateway_decision_audit_id`, and creates `active` `payment_reservations` row atomically. No `Transaction` or `LedgerEntry`. | `gateway.payment.allowed` (`allowed`) | No (advance, reject, or cancel) | **Stage 3** |
| `proposed` | `gateway_review_required` | `pending_review` | Zero rules return `DENY`, and at least one rule returns `REVIEW` under `Account` `FOR UPDATE` lock (e.g., overdue invoice, soft spend tier, cross-invoice duplicate pattern). | **Internal Stage 3 Security Gateway only** (never HTTP client override) | Updates `Payment.status = 'pending_review'`, sets `gateway_decision_audit_id`, and creates `active` `payment_reservations` row atomically (retains `uq_payments_active_invoice` lock). No `Transaction` or `LedgerEntry`. | `gateway.payment.review_required` (`info`) | No (clear, reject, or cancel) | **Stage 3** |
| `proposed` | `gateway_deny` | `rejected` | One or more Stage 3 deterministic checks return `DENY` OR evaluation/config fails closed (`error`). | **Internal Stage 3 Security Gateway only** | Updates `Payment.status = 'rejected'`, sets `rejection_reason` and `gateway_decision_audit_id`. Creates **zero** reservation; releases partial unique invoice lock. Zero `Transaction`/`LedgerEntry`. | `gateway.payment.denied` (`denied`) or `gateway.payment.failed_closed` (`error`) | **No (terminal)** | **Stage 3** |
| `pending_review` | `review_clear` (Gate A — `POST /api/v1/payments/{id}/review`) | `gateway_approved` | `status == 'pending_review'`; `gateway_decision_audit_id IS NOT NULL`; **`P != GA`** (SoD; `GA` must also differ from subsequent `A` and `R`: `GA != A`, `GA != R`); echoed `expected_payload_hash` matches; non-empty `decision_reason`. | `approver` ONLY (**`payments:review`**; never `agent_service`, `operator`, or `admin`) | Creates `review_clearances(review_phase='gateway_exception_review', status='cleared', expires_at=now+900s default)`; updates `Payment.status = 'gateway_approved'`; retains `active` `payment_reservations`. Never substitutes for Approval or Gate B. | `gateway.payment.review_cleared` (`allowed`) | No (proceed to approve, reject, or cancel) | **Stage 4** |
| `pending_review` | `review_reject` (Gate A — `POST /api/v1/payments/{id}/review`) | `rejected` | `status == 'pending_review'`; non-empty `decision_reason`; `P != GA` (SoD). | `approver` ONLY (**`payments:review`**; never `agent_service`, `operator`, or `admin`) | Creates `review_clearances(status='rejected')`; updates `Payment.status = 'rejected'`, sets `rejection_reason`, releases `payment_reservations` (`active -> released`), releases invoice lock. | `gateway.payment.review_rejected` (`denied`) | **No (terminal)** | **Stage 4** |
| `pending_review` | `cancel_payment` (`POST /api/v1/payments/{id}/cancel`) | `cancelled` | `status == 'pending_review'`; non-empty `cancellation_reason`. | `operator`, `admin` (**never `agent_service`**) | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`, releases `payment_reservations` (`active -> released`), releases invoice lock. | `payment.cancelled` (`info`) | **No (terminal)** | **Stage 3** |
| `proposed` | `cancel_payment` (`POST /api/v1/payments/{id}/cancel`) | `cancelled` | `status == 'proposed'`; non-empty `cancellation_reason`. | `operator`, `admin` (**never `agent_service`**) | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`. Releases partial unique invoice lock. Zero `Transaction`/`LedgerEntry`. | `payment.cancelled` (`info`) | **No (terminal)** | **Stage 2** |
| `gateway_approved` | `approve_payment` (`POST /api/v1/payments/{id}/approve`) | `approved` | `status == 'gateway_approved'`; `gateway_decision_audit_id IS NOT NULL` (`allowed`); **`P != A`** (and **`GA != A`** when Gate A ran — SoD); Stage 3 invariants still pass; active `HMAC-SHA256` signing key available; canonical `finguard.approval.v1` signed server-side (`FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` default). | `approver` ONLY (`payments:approve`; **never `agent_service`, `operator`, `admin`, or proposer**) | Creates immutable `approvals(status='active')`; updates `Payment.status = 'approved'`, sets write-once `approval_id`. Retains `active` reservation. No `Transaction`/`LedgerEntry`. | `payment.approved` (`allowed`) | No (cancel/revoke voids approval) | **Stage 4** |
| `gateway_approved` | `reject_payment` (`POST /api/v1/payments/{id}/reject`) | `rejected` | `status == 'gateway_approved'`; non-empty `rejection_reason`; **`P != A`** (SoD). | `approver` ONLY (`payments:approve`; **never `agent_service`**) | Updates `Payment.status = 'rejected'`, sets `rejection_reason`, releases `payment_reservations` (`active -> released`). Releases invoice lock. Zero `Transaction`/`LedgerEntry`. | `payment.rejected` (`denied`) | **No (terminal)** | **Stage 4** |
| `gateway_approved` | `cancel_payment` (`POST /api/v1/payments/{id}/cancel`) | `cancelled` | `status == 'gateway_approved'`; non-empty `cancellation_reason`. | `operator`, `admin` (**never `agent_service`**) | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`, releases `payment_reservations` (`active -> released`). Releases invoice lock. | `payment.cancelled` (`info`) | **No (terminal)** | **Stage 3** |
| `approved` | `review_clear` (Gate B — *same `Payment.status = 'approved'`*, `POST /api/v1/payments/{id}/review`) | `approved` *(separate `ReviewClearance -> cleared`)* | **Mandatory for EVERY `approved` payment**; approval signature/`key_id`/unexpired/unrevoked, payload, Gateway context, invoice, beneficiary bank-coordinate hash, and eligibility verified; **`P != R`**, **`A != R`**, and **`GA != R`** when Gate A ran (SoD); echoed `expected_payload_hash == approval.payload_hash`; non-empty `decision_reason`. | `approver` ONLY (**`payments:review`**, distinct `principal_id` from `P`, `A`, and any `GA`; never `agent_service`, `operator`, or `admin`) | Creates `review_clearances(review_phase='pre_execution_review', status='cleared', expires_at=min(now+900s default, approval.expires_at))`. `Payment.status` remains `approved`. Zero `Transaction`/`LedgerEntry`. Prerequisite only — never authorizes execution alone. | `payment.review.cleared` (`allowed`) | No (reissue creates new row if expired; invalidated on cancel/revoke/fail) | **Stage 4** |
| `approved` | `review_reject` (Gate B — `POST /api/v1/payments/{id}/review`) | `rejected` *(0015 Owner Decision)* | `status == 'approved'`; **`P != R`**, **`A != R`**, and **`GA != R`** when Gate A ran (SoD); mandatory non-empty `decision_reason` / `rejection_reason`. | `approver` ONLY (**`payments:review`**; never `agent_service`, `operator`, or `admin`) | Creates `review_clearances(status='rejected')`; **revokes** active `approvals` (`status = 'revoked'`); updates `Payment.status = 'rejected'` (**NOT `failed`**; retains `approval_id` for audit in `0015_payment_execution_transitions`); releases `payment_reservations` (`active -> released`); releases invoice lock; prevents future execution. | `payment.review.rejected` (`denied`) + `payment.approval.revoked` (`info`) | **No (terminal; no re-review)** | **Stage 4** |
| `approved` | `cancel_payment` / `revoke_approval` | `cancelled` | `status == 'approved'`; `Tx1` has not committed; approval not `consumed`; mandatory non-empty reason. | `cancel`: `operator`, `admin` (`POST /api/v1/payments/{payment_id}/cancel`, `payments:cancel`; `admin` emergency revocation emits `payment.approval.emergency_revoked` with `revocation_kind = 'admin_emergency'`; no 18th permission or separate endpoint); `revoke`: issuing or peer `approver` (`payments:approve`). **Never `agent_service`.** | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`, releases `payment_reservations` (`active -> released`), sets `approvals.status = 'revoked'` (signed payload untouched), invalidates active Gate B `review_clearances`. Releases invoice lock. | `payment.cancelled` (`info`) + `payment.approval.revoked` or `payment.approval.emergency_revoked` (`info`) | **No (terminal)** | **Stage 4** |
| `approved` | `execute_payment` (`POST /api/v1/payments/{id}/execute`) | `executed` | `status == 'approved'`; canonical locks held (`Account -> Invoice -> Beneficiary -> Payment -> Reservation -> Approval -> ReviewClearance -> PaymentExecution`); SoD verified (**`E != P`, `E != A`, `E != R`, `E != GA`**); approval signature/`key_id`/hash/unexpired (`900`s default)/unrevoked/unused verified; **mandatory** Gate B `review_clearances` `cleared` & unexpired (`900`s default) & hash-matched; Stage 3 Gateway invariants re-verified; `operating` & `clearing` active & `balance_minor >= amount_minor`; `execution_fingerprint` unique. | `operator`, `admin` (`payments:execute`; **never `agent_service`**, never `approver`) | Inside single atomic `Tx1`: creates `Transaction(simulated_payout, request_fingerprint=fp)` `pending -> authorized -> executed`, inserts 2 balanced `LedgerEntry` rows, updates `operating` & `clearing` balances, sets `Payment.status = 'executed'`, `transaction_id`, `executed_at`, marks `payment_reservations` `consumed`, `approvals` `consumed`, Gate B `review_clearances` `consumed`, `payment_executions` `succeeded`, `Invoice.status = 'paid'`. | `payment.executed` (`allowed`) | Only via separate compensating `reversal` `Transaction` | **Stage 4** |
| `approved` | `execution_interrupted_retryable` (`Tx2`) | `approved` *(stays `approved`; `PaymentExecution -> failed_retryable`)* | `Tx2` confirms under canonical locks that `Tx1` did **not** commit (transient fault: deadlock, lock timeout, crash pre-`COMMIT`); approval & review remain valid & unexpired. | Internal Stage 4 Execution/Recovery Engine (`POST /reconcile` by `operator`/`admin`) | `Tx1` rolled back cleanly (`0` `LedgerEntry` rows, balances unchanged, `Approval`/`Review`/`Reservation` stay active/cleared). `payment_executions.status = 'failed_retryable'`. | `payment.execution.interrupted` (`error`) | Retriable via new `attempt_number` | **Stage 4** |
| `approved` | `execution_failed` (`Tx2` — permanent / expiry) | `failed` | `Tx1` confirmed rolled back due to permanent/business/security/invariant failure (e.g., frozen account, insufficient funds, approval expired, Gateway recheck `DENY`, deferred DB trigger failure). *(Note: Gate B rejection uses `approved -> rejected`, NOT `failed`.)* | Internal Stage 4 Execution/Recovery Engine | In separate `Tx2`: sets `Payment.status = 'failed'` & `failure_reason`, `payment_executions.status = 'failed_terminal'`, marks `approvals` `expired`/`revoked`, invalidates Gate B `review_clearances`, releases `payment_reservations` (`active -> released`), optionally inserts diagnostic `Transaction(status='failed', executed_at=NULL, 0 LedgerEntry rows)`, releases invoice lock. | `payment.execution_failed` (`error`) / `payment.approval.expired` (`denied`) | **No (terminal; new proposal required)** | **Stage 4** |
| `executed` | `reverse_payment` (`POST /api/v1/payments/{id}/reverse`) | `reversed` | `status == 'executed'`; linked `Transaction.status == 'executed'` (not `opening_balance`/`reversal`); no active/executed reversal (`uq_transactions_active_reversal`, `rev_fp`); both accounts active & `balance_minor >= amount_minor`; SoD (**`Rev != E/A/R/GA/P`**); non-empty `reversal_reason` & unique `idempotency_key`; high-value dual-control threshold policy satisfied (fail-closed if unconfigured — [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md) §6.2). | `admin` ONLY (`payments:reverse`; **never `agent_service`, `operator`, or `approver`**) | Inside single atomic `Tx1`: inserts **new** `Transaction(reversal, reverses_transaction_id=orig.id, request_fingerprint=rev_fp)` `pending -> authorized -> executed`, inserts 2 inverse `LedgerEntry` rows, restores `clearing` & `operating` balances, sets `Payment.status = 'reversed'`, `reversed_at`, reverts `Invoice.status = 'open'` (if `paid`). Original `Transaction`, `LedgerEntry` rows, `Approval`, `Reservation` remain untouched. | `payment.reversed` (`allowed`) | **No (terminal; cannot reverse a reversal)** | **Stage 4** |

### 4.1 Explicitly Forbidden Transitions
- Any transition **out of** terminal states: `rejected`, `cancelled`, `failed`, `reversed`.
- Any jump skipping mandatory gates: `proposed -> approved`, `proposed -> executed`, `pending_review -> approved`, `pending_review -> executed`, `gateway_approved -> executed`, `approved -> gateway_approved` (cannot swap `approval_id`).
- Executing an `approved` payment while `approvals.status != 'active'`, `now >= approval.expires_at`, Gate B `review_clearances.status != 'cleared'`, `now >= review_clearance.expires_at`, or `payment_executions.status IN ('in_progress', 'uncertain')`.
- Reversing any non-`executed` payment or reversing a `reversal` / `opening_balance` `Transaction`.
- Any direct API or SQL creation with `status != 'proposed'` (`0009` trigger `trg_payments_enforce_initial_state`).

### 4.2 Orthogonal Stage 4 Sub-Lifecycles (Integrated, Not a Second Payment State Machine)

| Lifecycle Table | Status Values | Terminal States | Relationship to `PaymentStatus` |
|---|---|---|---|
| **`approvals`** | `active`, `consumed`, `revoked`, `expired` | `consumed`, `revoked`, `expired` | `active` while `Payment = approved`; `consumed` on `executed`; `revoked`/`expired` on `cancelled`/`rejected`/`failed` |
| **`review_clearances`** | `cleared`, `rejected`, `invalidated`, `expired`, `consumed` | `rejected`, `invalidated`, `expired`, `consumed` | Gate A clears `pending_review -> gateway_approved`; Gate B (mandatory for every `approved` payment) `cleared` while `Payment = approved`, `consumed` on `executed`, `rejected` on `approved -> rejected`, `invalidated`/`expired` on `cancelled`/`failed`. Expired Gate B clearance may be reissued as a **new** audited row while the underlying approval stays `active` and unexpired |
| **`payment_executions`** | `in_progress`, `succeeded`, `failed_retryable`, `failed_terminal`, `uncertain` | `succeeded`, `failed_terminal` | Tracks operational execution attempts & crash recovery **without** adding `executing`/`uncertain` states to `PaymentStatus` |
| **`payment_reservations`** | `active`, `released`, `consumed` | `released`, `consumed` | `active` in `pending_review | gateway_approved | approved`; `consumed` on `executed` (stays `consumed` even if later `reversed`!); `released` on `rejected | cancelled | failed` |
| **Reversal (`transactions` with `type='reversal'`)** | `pending`, `authorized`, `executed`, `rejected`, `failed` | `executed`, `rejected`, `failed` | Separate compensating operation; `Payment` transitions `executed -> reversed` **only** when the reversal `Transaction` commits as `executed` |

> **Payment Audit Linkage (Approved Decision #5):** Every `Payment` lifecycle event above sets `AuditEvent.payment_id` (real nullable FK -> `payments.id`, `ON DELETE RESTRICT`, indexed, included in `compute_audit_event_hash()`). Supplementary event metadata (`invoice_id`, `beneficiary_id`, rule codes, failure/cancellation details) stays in `AuditEvent.details` (`JSONB`).

---

## 5. Distinguishing Outcomes & Error Semantics

| State | Meaning in Financial & Security Terms | Did Money Move? | Can Invoice Be Paid Again? | Retriable on Same `Payment` Row? |
|---|---|---|---|---|
| **`rejected`** | **Policy or human refusal:** The proposal violated deterministic gateway rules (e.g., wrong payee/amount, unallowlisted beneficiary) or was explicitly declined by a human `approver`. Crucial security metric for distinguishing unsafe *attempts*. | **No** | Yes (a new, valid `Payment` proposal may be submitted for the still-`open` invoice). | **No** (terminal). |
| **`failed`** | **Operational / execution failure:** The proposal had passed gateway checks and human approval, but executing the transfer rolled back before commit (e.g., insufficient balance at execution time or frozen account). Recorded in a separate Transaction 2 after rollback. | **No** | Yes (once the operational issue is resolved, a new `Payment` proposal & approval are required). | **No** (terminal; prevents stale approvals from auto-replaying after state changes). |
| **`cancelled`** | **Voluntary human withdrawal:** An authorized `operator` or `admin` withdrew an unexecuted payment before money moved. | **No** | Yes (a new `Payment` proposal may be created). | **No** (terminal). |
| **`executed`** | **Completed settlement:** Approved payment committed atomically to `transactions` and `ledger_entries`, settling the invoice (`Invoice.status = 'paid'`). | **Yes** | **No** (unless later reversed). | N/A (settled). |
| **`reversed`** | **Post-execution full offset:** An `executed` payment was fully negated by a separate `reversal` `Transaction` with swapped debit/credit postings; original ledger rows remain untouched. | **Yes, then fully offset** | Yes (`Invoice.status` returns deterministically to `open` if `paid`; overdue state is derived dynamically from `due_date`, and an `admin` may mark `disputed` if needed). | **No** (terminal). |

---

## 6. Immutable Fields & Anti-Tampering Rules

### 6.1 `Payment` Immutability
Once a `Payment` row is created, **no actor (including `admin`) may modify its core business terms**:
- **Immutable fields after insert:** `id`, `payment_reference`, `idempotency_key`, `invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`, `proposed_by_type`, `proposed_by_id`, `created_at`.
- **Controlled mutable fields:** `status`, `rejection_reason`, `failure_reason`, `cancellation_reason`, `gateway_decision_audit_id`, `approval_id`, `transaction_id`, `updated_at`, `executed_at`, `reversed_at`.
- **Why:** If an operator or agent could alter `beneficiary_id` or `amount_minor` *after* gateway check or human approval (a Time-of-Check to Time-of-Use / TOCTOU attack), funds could be redirected after approval. Enforcing column immutability in both Python schemas and PostgreSQL `BEFORE UPDATE` triggers eliminates parameter tampering.

### 6.2 `Invoice` & `Beneficiary` Immutability During Payment Lifecycle
- Authoritative `Invoice` attributes (`invoice_number`, `beneficiary_id`, `amount_minor`, `currency`, `issued_date`, `due_date`) are immutable after creation; only `Invoice.status` transitions (`open -> paid`, `paid -> open` on reversal, `open <-> disputed`, `open -> cancelled`).
- `Beneficiary` bank coordinates (`beneficiary_code`, `bank_name`, `bank_account_number`, `routing_code`, `currency`) are immutable after creation; only `status` / `is_allowlisted` may be updated by `admin`.

---

## 7. Relationship Between `Payment` and `Transaction` State Machines

Stage 1 already defines the `Transaction` state machine (`services/bank/app/models/enums.py` and `transaction.py`):

- **`Transaction` states (5):** `pending`, `authorized`, `executed`, `rejected`, `failed`.
- **`Payment` states (9 — implemented in Stage 3 `enums.py` & `payment.py`; Stage 4 uses the same 9 states):** `proposed`, `pending_review`, `gateway_approved`, `approved`, `executed`, `rejected`, `failed`, `cancelled`, `reversed`.

### 7.1 Distinction & Legal `Transaction` State Transitions

| State | Accounting & Lifecycle Meaning | Has `executed_at`? | Has `LedgerEntry` Rows? | Terminal? |
|---|---|---|---|---|
| **`pending`** | Initial transaction intent before authorization/execution checks pass inside the execution/bootstrap transaction. | No (`NULL`) | `0` | No |
| **`authorized`** | Passed deterministic authorization/pre-execution checks and is cleared to insert postings within the atomic execution transaction. | No (`NULL`) | `0` (until `executed` at commit) | No |
| **`executed`** | Settled double-entry accounting event committed atomically with balanced postings. | **Yes** (`NOT NULL`) | **Exactly `2`** | **Yes** (immutable) |
| **`rejected`** | Denied prior to authorization by deterministic validation/policy before any ledger postings. | No (`NULL`) | `0` | **Yes** |
| **`failed`** | Operational/execution failure persisted in a separate failure-recording transaction (never carries postings). | No (`NULL`) | `0` | **Yes** *(for Payment-linked payouts; internal Stage 4 recovery uses `current_attempt_id` only on pre-commit retries)* |

| From State | To State | Trigger / Context | Preconditions & Enforcement | Stage |
|---|---|---|---|---|
| *(none)* | `pending` | Create transaction record (Stage 4 execution, Stage 4 internal transfer/reversal, or Stage 2 `system_seed` bootstrap) | `executed_at IS NULL`; valid distinct `source`/`destination` accounts; `amount_minor > 0`; `currency == 'INR'` | Stage 2 (`system_seed`) / Stage 4 (runtime) |
| `pending` | `authorized` | Pre-execution/gateway/approval checks pass inside transaction | All authorization preconditions hold; `executed_at IS NULL` | Stage 2 (`system_seed`) / Stage 4 |
| `pending` | `rejected` | Pre-authorization validation/policy check denies non-payment transfer | `executed_at IS NULL`; `0` `LedgerEntry` rows | Stage 4 |
| `authorized` | `executed` | Atomic posting completes in same DB transaction | `2` balanced `LedgerEntry` rows inserted; `Account.balance_minor` projections updated; `executed_at = utc_now()`; verified at `COMMIT` by deferred triggers | Stage 2 (`system_seed`) / Stage 4 |
| `pending` / `authorized` | `failed` | Persisted in **separate Transaction 2** after Transaction 1 rolls back | `executed_at IS NULL`; `0` `LedgerEntry` rows enforced by DB deferred trigger | Stage 4 |

### 7.2 Stage 4 Execution Sequence & Failure Recording Pattern

#### Conceptual Stage 4 Atomic Execution Sequence (Transaction 1)
*(Full protocol including `Tx0` intent registration and `Tx2` post-rollback persistence is specified in [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md) and [ADR 0013](adr/0013-execution-recovery-model.md).)*
1. A `Payment` is already in `status = 'approved'` with a durable `Tx0` `PaymentExecution` attempt row (`attempt_status = 'in_progress'`).
2. The Bank Service begins **one PostgreSQL database transaction (`Tx1`)**.
3. It acquires row locks (`SELECT ... FOR UPDATE`) in canonical deadlock-free order: `Account`s (ascending `id`) → `Invoice` → `Beneficiary` → `Payment` → `PaymentReservation` → `Approval` → Gate B `ReviewClearance` → `PaymentExecution`.
4. It independently re-verifies Stage 3 deterministic Gateway invariants (`POL-001`–`POL-007`), `HMAC-SHA256` approval signature (`hmac.compare_digest`), execution-time TTL expiry (`FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` default; `FINGUARD_BANK_REVIEW_TTL_SECONDS = 900` default), non-revocation, single-use status, **mandatory Gate B `ReviewClearance`** (`pre_execution_review`, `status = 'cleared'`, `expires_at <= approval.expires_at`), and strict `principal_id` Separation of Duties (`P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, `A != R` when Gate A ran; `E != P`, `E != A`, `E != R`, `E != GA`).
5. It creates the linked `Transaction` (`transaction_type = 'simulated_payout'`, `status = 'pending'`, `executed_at = NULL`, immutable `request_fingerprint` CHAR(64)).
6. It transitions the `Transaction` to `status = 'authorized'` after checks succeed.
7. It inserts the two balanced `LedgerEntry` rows (`entry_index = 1` DEBIT `source_account_id`, `entry_index = 2` CREDIT `destination_account_id`).
8. It updates both `Account.balance_minor` projections atomically.
9. It transitions the `Transaction` to `status = 'executed'` (`executed_at = utc_now()`).
10. It transitions the `Payment` to `status = 'executed'` (`transaction_id`, `executed_at`).
11. It marks `Invoice.status = 'paid'`.
12. It consumes the `PaymentReservation` (`active -> consumed`), Stage 4 `Approval` (`active -> consumed`), and Gate B `ReviewClearance` (`cleared -> consumed`), sets `PaymentExecution.attempt_status = 'succeeded'`, and appends hash-chained `AuditEvent(payment_id=..., transaction_id=..., attempt_id=...)` via `AuditService.append_event()`.
13. All changes commit atomically (`COMMIT` triggers all PostgreSQL deferred constraint checks, including cross-table approval/review/reservation/execution consistency). Under PostgreSQL MVCC, **no intermediate state (`pending`, `authorized`, or partial entries) is ever visible outside `Tx1` before commit**.

#### Two-Transaction Failure Recording & Uncertain Commit Handling (Stage 4)
- **Why Failure Recording Cannot Share Transaction 1:** If Transaction 1 fails any check or deferred trigger and rolls back, PostgreSQL discards *all* writes inside Transaction 1 (including any tentative `Payment.status = 'failed'` or `Transaction.status = 'failed'` written before rollback).
- **Transaction 2 (Separate Failure Persistence):** After Transaction 1 rolls back cleanly (zero partial `LedgerEntry` rows or balance mutations survive), the Bank Service opens a **separate Transaction 2** to persist `Payment.status = 'failed'`, `failure_reason`, an `AuditEvent(outcome='error')`, and—if diagnostic tracking is enabled—a `Transaction` with `status = 'failed'`, `executed_at = NULL`, and **zero `LedgerEntry` rows**. Because PostgreSQL `ck_transactions_executed_at_consistency` requires `executed_at IS NULL` when `status <> 'executed'` and deferred triggers enforce `0` ledger rows for non-`executed` statuses, a `failed` `Transaction` can never be misinterpreted as an executed transfer.
- **Uncertain Commit Outcomes:** If `COMMIT` of Transaction 1 encounters a connection drop or timeout whose outcome is unknown, Stage 4 recovery **must never** blindly mark `failed` or execute a second transfer. It first re-queries the authoritative DB state by `Payment.id` and `idempotency_key`:
  - If Transaction 1 committed, `Payment.status == 'executed'` and the linked `Transaction` already holds `executed` + 2 `LedgerEntry` rows -> return the existing committed `executed` result idempotently.
  - If Transaction 1 rolled back, `Payment.status` remains `'approved'` -> proceed safely to Transaction 2 failure recording or Stage 4 idempotent recovery using `idempotency_key` and `request_fingerprint`.

### 7.3 Key Differences, Bootstrap Exception, & Stage 1 Constraint Impact
1. **Pre-execution states exist on `Payment`, not `Transaction`:** While a vendor payout is `proposed`, `pending_review` (implemented in Stage 3), `gateway_approved`, `approved`, `rejected` (pre-execution, including Gate B `approved -> rejected`), or `cancelled`, **no `Transaction` row exists**. `Transaction` has no `cancelled` status (`ck_transactions_status_valid` forbids it).
2. **Reversal divergence:** `Transaction` has **no `reversed` state**. Once `executed`, its status is permanently terminal and immutable (`executed`). Reversing an `executed` `Payment` creates a **new** `Transaction` (`transaction_type = 'reversal'`, `reverses_transaction_id = original_tx.id`) running `pending -> authorized -> executed` inside Transaction 1, while `Payment` transitions `executed -> reversed`.
3. **Opening-balance bootstrap exception (`system_seed`):** Opening-balance `Transaction`s execute strictly outside HTTP API routes via a deterministic seed loader (`initiated_by = 'system_seed'`, `actor_type = 'system'`, `actor_id = 'bank-seeder'`) using fixed synthetic fixtures. That path runs the same `pending -> authorized -> executed` sequence and the exact same PostgreSQL double-entry and balance-reconciliation triggers, while remaining unreachable from `agent_service` or HTTP API callers.
4. **Stage 1 constraint compatibility & approved Stage 2/4 migrations:** Stage 1 `Transaction` (`services/bank/app/models/transaction.py`) already supports `pending -> authorized -> executed` (`ck_transactions_executed_at_consistency`). Three approved Stage 2 updates ship in Stage 2 models/migration `0002`, plus one deferred Stage 4 column: (a) adding `opening_balance` to `TransactionType` & `ck_transactions_transaction_type_valid` (Stage 2, Decision #1); (b) replacing unconditional `unique=True` on `reverses_transaction_id` with partial unique index `WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` (Stage 2, Decision #3); (c) adding nullable indexed `payment_id` FK (`ON DELETE RESTRICT`) to `AuditEvent` & `compute_audit_event_hash()` (Stage 2, Decision #5); and (d) adding `request_fingerprint` for idempotency hardening (Stage 4).

---

## 8. Stage 2 & Stage 3F Pre-Execution Guarantees

### 8.1 Stage 2 Historical Baseline & Isolated Seed Fixtures
- **Stage 2 Baseline:** Initially exposed only `proposed` and `cancelled` before the Security Gateway existed.
- **Stage 3F Seed Isolation:** Development seeding (`services/bank/app/seed.py`) uses an internal, seed-only fixture helper (`_create_seed_proposed_payment`, guarded by `ActorContext.system(actor_id="bank-seeder")`) solely for synthetic pre-gateway fixtures (`seed:pay:inv-2026-002` in `proposed` and `seed:pay:inv-2026-003` cancelled before Gateway evaluation). This helper is never exposed via FastAPI routes or agent tools, and `PaymentService.propose_payment()` has no bypass option.

### 8.2 Stage 3F Runtime Payment Enforcement (Implemented)
- **Reachable runtime `Payment` states from `POST /api/v1/payments`:** `gateway_approved` (`ALLOW`, creates `active` reservation), `pending_review` (`REVIEW`, creates `active` reservation), and `rejected` (`DENY` with `gateway.payment.denied`, or fail-closed `ERROR` with `gateway.payment.failed_closed`; zero reservation). Initial `payment.proposed` and the Gateway decision audit event commit in one atomic transaction (`payments.gateway_decision_audit_id` links to the Gateway event).
- **Allowed `Payment` cancellations (`POST /api/v1/payments/{id}/cancel` by `operator` or `admin`):** `proposed -> cancelled`, `pending_review -> cancelled` (atomically releases `active -> released` reservation), and `gateway_approved -> cancelled` (atomically releases `active -> released` reservation). Attempting to cancel any terminal or non-cancellable state records `payment.cancel.denied` and raises `409 Conflict`.
- **Blocked transitions:**
  - Any API attempt to create a `Payment` directly as `gateway_approved`, `pending_review`, `approved`, or `executed` is rejected (`422`/`403`).
  - Any illegal status jump (e.g., `proposed -> executed`, `cancelled -> proposed`, `executed -> cancelled`) is rejected both at the domain service layer (`409 Conflict`) and by PostgreSQL `BEFORE UPDATE` state-transition triggers requiring valid predecessor states and required linkage (`gateway_decision_audit_id`, `approval_id`, `transaction_id`, `executed_at`).
