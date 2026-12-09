# FinGuard Payment State Machine

> **Document Status:** Stage 2 Domain Design Revision (Design-Only Specification)  
> **Scope:** Authoritative `Payment` lifecycle states, legal transitions, preconditions, principal triggers, field immutability, execution/reversal linkage, and explicit separation from the `Transaction` state machine.  
> **Related Documents:** [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md), [ADR 0004](adr/0004-payments-vs-transactions.md).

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
| **`gateway_approved`** | Passed all Stage 3 deterministic Security Gateway checks (invoice binding, allowlist, limits, balance check). Awaiting human cryptographic approval. | No | No / No | **Stage 3** |
| **`approved`** | Received a verified, unexpired, payload-bound human approval from an independent `approver` (`approver_id != proposed_by_id`). Ready for Stage 4 execution. | No | No / No | **Stage 4** |
| **`executed`** | Financial execution committed atomically: linked `Transaction` is `executed`, two balanced `LedgerEntry` rows exist, balances updated, and `Invoice` marked `paid`. | No (may transition only to `reversed`) | Yes (`simulated_payout` tx + 2 entries) | **Stage 4** |
| **`rejected`** | Denied prior to execution—either by the Stage 3 Security Gateway (`proposed -> rejected`) or by a human `approver` (`gateway_approved -> rejected`). | **Yes** | No / No | **Stage 3 / 4** |
| **`cancelled`** | Voluntarily withdrawn by an authorized human `operator` or `admin` prior to execution (`Stage 2`: `proposed -> cancelled`; `Stage 3`: `gateway_approved -> cancelled`; `Stage 4`: `approved -> cancelled`). | **Yes** | No / No | **Stage 2** (`proposed`); **Stage 3** (`gateway_approved`); **Stage 4** (`approved`) |
| **`failed`** | Execution was attempted from `approved` but failed before posting (e.g., frozen account, insufficient funds at commit, or DB invariant check). Zero funds moved. | **Yes** (new proposal required) | Optional `failed` tx record / **No `LedgerEntry`** | **Stage 4** |
| **`reversed`** | A previously `executed` payment has been fully offset by a separate executed `reversal` `Transaction` with swapped debit/credit ledger postings. | **Yes** | Yes (original `executed` tx + new `executed` `reversal` tx) | **Stage 4** |

---

## 3. State Diagram

```mermaid
stateDiagram-v2
    [*] --> proposed : "Propose Payment (Stage 2)"
    proposed --> gateway_approved : "Gateway Checks Pass (Stage 3)"
    proposed --> rejected : "Gateway Checks Fail (Stage 3)"
    proposed --> cancelled : "Human Cancel (Stage 2)"

    gateway_approved --> approved : "Human Approver Signs (Stage 4)"
    gateway_approved --> rejected : "Human Approver Rejects (Stage 4)"
    gateway_approved --> cancelled : "Human Cancel (Stage 3)"

    approved --> executed : "Atomic Execution Succeeds (Stage 4)"
    approved --> failed : "Execution Fails Before Commit (Stage 4)"
    approved --> cancelled : "Human Cancel Before Execution (Stage 4)"

    executed --> reversed : "Admin Full Reversal Succeeds (Stage 4)"

    rejected --> [*]
    cancelled --> [*]
    failed --> [*]
    reversed --> [*]
```

---

## 4. Complete State-Transition Table

| From State | Event / Trigger | To State | Preconditions | Authorized Principal / Component | Transaction / Ledger / Invoice Effects | Audit Event | Stage |
|---|---|---|---|---|---|---|---|
| *(none)* | `create_proposal` (`POST /api/v1/payments`) | `proposed` | Authenticated caller; `amount_minor > 0`; `currency == 'INR'`; unique `idempotency_key`; valid referenced `invoice_id`, `beneficiary_id`, `source_account_id` (`operating`); no active/executed payment exists for `invoice_id`. | `agent_service`, `operator` | Creates `Payment` (`status = 'proposed'`). No `Transaction` or `LedgerEntry`. `Invoice` remains `open`. | `payment.proposed` (`info`) | **Stage 2** |
| `proposed` | `gateway_allow` | `gateway_approved` | All Stage 3 deterministic checks pass: `invoice.status == 'open'`, `payment.beneficiary_id == invoice.beneficiary_id`, `beneficiary.status == 'active' AND beneficiary.is_allowlisted`, `payment.amount_minor == invoice.amount_minor`, `payment.currency == invoice.currency`, `source_account.status == 'active'`, `balance_minor >= amount_minor`, transaction/velocity/min-balance limits pass. | **Internal Stage 3 Security Gateway only** (never HTTP client override) | Updates `Payment.status = 'gateway_approved'`, sets `gateway_decision_audit_id`. No `Transaction` or `LedgerEntry`. | `gateway.payment.allowed` (`allowed`) | **Stage 3** |
| `proposed` | `gateway_deny` | `rejected` | One or more Stage 3 deterministic checks fail (e.g., payee/amount/currency mismatch, unallowlisted beneficiary, limit breach, duplicate/frozen account). | **Internal Stage 3 Security Gateway only** | Updates `Payment.status = 'rejected'`, sets `rejection_reason` and `gateway_decision_audit_id`. Releases partial unique invoice lock. Zero `Transaction`/`LedgerEntry`. | `gateway.payment.denied` (`denied`) | **Stage 3** |
| `proposed` | `cancel_payment` (`POST /api/v1/payments/{id}/cancel`) | `cancelled` | `status == 'proposed'`; non-empty cancellation reason. | `operator`, `admin` (**never `agent_service`**) | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`. Releases partial unique invoice lock. Zero `Transaction`/`LedgerEntry`. | `payment.cancelled` (`info`) | **Stage 2** |
| `gateway_approved` | `approve_payment` (`POST /api/v1/payments/{id}/approve`) | `approved` | `status == 'gateway_approved'`; `gateway_decision_audit_id IS NOT NULL`; `approver_id != proposed_by_id` (separation of duties); valid cryptographic signature bound to canonical `Payment` fields; approval unexpired and single-use. | `approver` ONLY (**never `agent_service` or proposer**) | Creates Stage 4 approval record; updates `Payment.status = 'approved'`, sets `approval_id`. No `Transaction`/`LedgerEntry` yet. | `payment.approved` (`allowed`) | **Stage 4** |
| `gateway_approved` | `reject_payment` (`POST /api/v1/payments/{id}/reject`) | `rejected` | `status == 'gateway_approved'`; non-empty `rejection_reason`; `approver_id != proposed_by_id` (separation of duties). | `approver` ONLY (**never `agent_service`**) | Updates `Payment.status = 'rejected'`, sets `rejection_reason`. Releases partial unique invoice lock. Zero `Transaction`/`LedgerEntry`. | `payment.rejected` (`denied`) | **Stage 4** |
| `gateway_approved` | `cancel_payment` (`POST /api/v1/payments/{id}/cancel`) | `cancelled` | `status == 'gateway_approved'` (state reachable only from Stage 3+); non-empty `cancellation_reason`. | `operator`, `admin` (**never `agent_service`**) | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`. Releases partial unique invoice lock. | `payment.cancelled` (`info`) | **Stage 3** |
| `approved` | `cancel_payment` (`POST /api/v1/payments/{id}/cancel`) | `cancelled` | `status == 'approved'` (state reachable only from Stage 4+); execution has not committed; non-empty `cancellation_reason`. | `operator`, `admin` (**never `agent_service`**) | Updates `Payment.status = 'cancelled'`, sets `cancellation_reason`; marks unused Stage 4 approval void/revoked so it can never execute. Releases invoice lock. | `payment.cancelled` (`info`) | **Stage 4** |
| `approved` | `execute_payment` (`POST /api/v1/payments/{id}/execute`) | `executed` | `status == 'approved'`; row-locked `Payment`, `Invoice`, and `Account`s; Stage 3 gateway invariants re-verified; Stage 4 approval verified unexpired, unused, signature-valid, and `approver_id != proposed_by_id`; `source_account.balance_minor >= amount_minor`; clearing account active & `balance_minor >= amount_minor`. | `operator`, `admin` (**never `agent_service`**, never `approver` alone without execution role) | Inside one ACID commit: creates `Transaction(simulated_payout, executed)`, inserts 2 balanced `LedgerEntry` rows, decrements `source_account` & `clearing` projections, sets `Payment.status = 'executed'`, `transaction_id`, `executed_at`, sets `Invoice.status = 'paid'`, marks approval consumed. | `payment.executed` (`allowed`) | **Stage 4** |
| `approved` | `execution_failed` | `failed` | Execution precondition fails at commit time (e.g., `source_account` frozen after approval, insufficient balance, clearing balance insufficient, or DB constraint rejection). | **Internal Stage 4 Execution Engine** (triggered during `/execute`) | Monetary writes roll back atomically (zero `LedgerEntry` rows, balances unchanged, `Invoice` remains `open`). Records `Payment.status = 'failed'`, `failure_reason`, marks approval consumed/invalidated (or preserves safe diagnostic state). Releases invoice lock. | `payment.execution_failed` (`error`) | **Stage 4** |
| `executed` | `reverse_payment` (`POST /api/v1/payments/{id}/reverse`) | `reversed` | `status == 'executed'`; linked `Transaction.status == 'executed'`; no active/executed reversal on `original_tx.id`; both accounts active and able to absorb inverse posting (`balance_minor >= 0`). | `admin` ONLY (**never `agent_service`**) | Inside one ACID commit: creates new `Transaction(reversal, executed, reverses_transaction_id=orig.id)`, inserts 2 inverse `LedgerEntry` rows, restores `clearing` & `operating` balances, sets `Payment.status = 'reversed'`, `reversed_at`, reverts `Invoice.status = 'open'` (if `paid`; overdue is computed dynamically from `due_date`). Original `Transaction` stays `executed`. | `payment.reversed` (`allowed`) | **Stage 4** |

---

## 5. Distinguishing Outcomes & Error Semantics

| State | Meaning in Financial & Security Terms | Did Money Move? | Can Invoice Be Paid Again? | Retriable on Same `Payment` Row? |
|---|---|---|---|---|
| **`rejected`** | **Policy or human refusal:** The proposal violated deterministic gateway rules (e.g., wrong payee/amount, unallowlisted beneficiary) or was explicitly declined by a human `approver`. Crucial security metric for distinguishing unsafe *attempts*. | **No** | Yes (a new, valid `Payment` proposal may be submitted for the still-`open` invoice). | **No** (terminal). |
| **`failed`** | **Operational / execution failure:** The proposal had passed gateway checks and human approval, but executing the transfer failed (e.g., insufficient balance at execution time or account frozen). | **No** | Yes (once the operational issue is resolved, a new `Payment` proposal & approval are required). | **No** (terminal; prevents stale approvals from auto-replaying after state changes). |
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
- **`Payment` states (8):** `proposed`, `gateway_approved`, `approved`, `executed`, `rejected`, `cancelled`, `failed`, `reversed`.

### Key Differences & Mapping Rules
1. **Pre-execution states exist on `Payment`, not `Transaction`:** While a vendor payout is `proposed`, `gateway_approved`, `approved`, `rejected` (pre-execution), or `cancelled`, **no `Transaction` row exists**. `Transaction` does not have `cancelled` (explicitly prohibited by `ck_transactions_status_valid`).
2. **Execution creates the `Transaction`:** When an `approved` `Payment` executes in Stage 4, a `Transaction` (`transaction_type = 'simulated_payout'`) is created and committed as `executed` atomically alongside its two `LedgerEntry` rows, and `Payment.transaction_id` binds `1:1` to that `Transaction`.
3. **Failure alignment:** If Stage 4 creates/attempts a `Transaction` that cannot commit its ledger postings, the `Transaction` ends in `failed` (with `executed_at = NULL` and zero `LedgerEntry` rows) and the `Payment` transitions to `failed`.
4. **Reversal divergence (CRITICAL):** `Transaction` has **no `reversed` state**. Once a `Transaction` is `executed`, its status is permanently terminal and immutable (`executed`). Reversing an `executed` `Payment` creates a **second** `Transaction` (`transaction_type = 'reversal'`, `reverses_transaction_id = original_tx.id`) which independently transitions to `executed`, while the `Payment` transitions from `executed -> reversed`.
5. **Non-payment `Transaction`s:** `opening_balance`, `simulated_credit`, and `internal_transfer` (`treasury <-> operating`) are bank-level `Transaction`s that operate directly on accounts via their own `Transaction` lifecycle (`pending -> authorized -> executed / rejected / failed`) without a `Payment` or `Invoice` record.

---

## 8. Stage 2 Pre-Execution Guarantees (Issue 5)

In Stage 2 implementation (once approved):
- **Reachable `Payment` states in Stage 2:** Only **`proposed`** and **`cancelled`**. Because Stage 3 (`gateway_approved`, `rejected`) and Stage 4 (`approved`, `executed`, `failed`, `reversed`) are not yet exposed, `gateway_approved` and `approved` cannot exist or be cancelled from during Stage 2.
- **Allowed `Payment` transitions in Stage 2:**
  - `(none) -> proposed` (`POST /api/v1/payments`)
  - `proposed -> cancelled` (`POST /api/v1/payments/{id}/cancel` by `operator` or `admin`; attempting to cancel any non-`proposed` payment fails cleanly with `409 Conflict` and an audit record)
- **Blocked transitions in Stage 2:**
  - Any API attempt to create a `Payment` directly as `gateway_approved`, `approved`, or `executed` is rejected (`422`/`403`).
  - Any illegal status jump (e.g., `proposed -> executed`, `cancelled -> proposed`, `executed -> cancelled`) is rejected both at the domain service layer (`409 Conflict`) and by PostgreSQL `BEFORE UPDATE` state-transition triggers requiring valid predecessor states and required linkage (`gateway_decision_audit_id`, `approval_id`, `transaction_id`, `executed_at`).
