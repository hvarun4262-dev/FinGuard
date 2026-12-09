# ADR 0004: Separation of Payments and Transactions

- **Status:** Proposed — Stage 2
- **Date:** 2026-12-09

## Context

In a simulated banking platform with AI-assisted workflows, two very different concepts exist:
1. A **business payment intention** ("pay synthetic invoice `INV-001` to vendor `BEN-01` from operating account `OP-01`"), which undergoes proposal, deterministic security-gateway evaluation, human cryptographic approval, possible rejection or cancellation, execution, and potential reversal.
2. An **accounting transfer event** between two general-ledger accounts (`source_account_id` -> `destination_account_id`) that owns execution attempts and double-entry `LedgerEntry` postings.

Stage 1 created `Transaction` (`services/bank/app/models/transaction.py`) with execution states (`pending`, `authorized`, `executed`, `rejected`, `failed`) and anticipated `Payment` in [ARCHITECTURE.md](../ARCHITECTURE.md) Section 7.1, without a formal ADR.

## Decision

FinGuard keeps **`Payment`** (`payments`) and **`Transaction`** (`transactions`) as distinct entities with separate state machines:
- **`Payment`** models the invoice-bound payout workflow (`proposed`, `gateway_approved`, `approved`, `executed`, `rejected`, `failed`, `cancelled`, `reversed`) and captures immutable proposed terms (`invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`) alongside gateway and approval references.
- **`Transaction`** models the double-entry financial posting lifecycle (`pending`, `authorized`, `executed`, `rejected`, `failed`) for payouts (`simulated_payout`), internal transfers (`internal_transfer`), credits (`simulated_credit` / `opening_balance`), and reversals (`reversal`).
- A `Payment` creates/links a `Transaction` (`Payment.transaction_id`, `1:1`) only when entering Stage 4 execution (creating `Transaction` in `pending`, transitioning `pending -> authorized -> executed` atomically alongside ledger postings in Transaction 1, and recording failures separately in Transaction 2 after rollback); rejected or cancelled payments never create a `Transaction` or `LedgerEntry`. Reversing an `executed` `Payment` creates a *new* `Transaction(transaction_type='reversal')` while keeping the original `Transaction` immutable in `executed` and moving `Payment.status` to `reversed`.

## Rationale (Why)

- **Clean Evaluation Metrics:** Separating rejected `Payment` proposals from `Transaction` ledger postings makes it straightforward in Stage 7 to measure unsafe *attempts* independently of unsafe *executions*.
- **Supports Non-Vendor Bank Operations:** Opening balances, simulated inbound credits, and treasury-to-operating allocations are `Transaction`s that do not belong to a vendor `Invoice` or `Beneficiary`.
- **Immutable Accounting History:** `Transaction` never needs a `cancelled` or `reversed` state; executed accounting transactions remain permanently `executed`, while business workflow reversal is reflected cleanly on `Payment` (`reversed`) and linked via a new reversal `Transaction`.

## Consequences & Trade-Offs

### Positive
- Preserves Stage 1 `Transaction` ORM constraints (`ck_transactions_status_valid` explicitly excludes `cancelled`, tested in `test_models.py`).
- Prevents parameter-tampering TOCTOU attacks by freezing proposed terms on `Payment` before Stage 3 gateway evaluation and Stage 4 approval binding.

### Negative / Costs
- Requires maintaining two linked state machines (`Payment` and `Transaction`) and ensuring atomic synchronization during execution and reversal.

### Mitigations
- Document the exact state mapping in [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md) and enforce atomic updates inside one PostgreSQL transaction.

## Alternatives Considered

1. **Single Combined `Transaction` Table for Proposals, Approvals, and Ledger Execution:**
   - *Rejected:* Forces nullable `invoice_id`/`beneficiary_id`, pollutes financial accounting tables with unapproved/cancelled AI proposals, and breaks Stage 1 `TransactionStatus` constraints.

## Open Decisions

- **Payment correlation on `audit_events` (Decision 5):** Recommended keeping Stage 1 `AuditEvent` columns and `compute_audit_event_hash()` unchanged by storing `payment_id`, `invoice_id`, and `beneficiary_id` inside `audit_events.details` (`JSONB`, hashed in `event_hash`) alongside `correlation_id` and `payments.gateway_decision_audit_id` FK (alternative: adding a nullable `payment_id` FK column). Pending project-owner approval.

## Related Documents

- [ARCHITECTURE.md](../ARCHITECTURE.md)
- [LEDGER_DESIGN.md](../LEDGER_DESIGN.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
