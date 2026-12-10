# ADR 0005: Append-Only Enforcement and Double-Entry Integrity

- **Status:** Accepted — Stage 2
- **Date:** 2026-12-09

## Context

FinGuard's core financial invariants require that:
1. `ledger_entries` and `audit_events` are strictly append-only (no runtime `UPDATE`, `DELETE`, or `TRUNCATE`).
2. Executed transactions always balance (`>= 2` entries, debit and credit legs, `SUM(debits) == SUM(credits) == tx.amount_minor`, matching currency and accounts) and never commit without ledger entries.
3. Account `balance_minor` projections never diverge from `ledger_entries` (no unexplained balances).
4. Immutable payload and bank-coordinate columns cannot be modified after creation.

In Stage 1, [DATABASE_SECURITY.md](../DATABASE_SECURITY.md) implemented role-level `REVOKE UPDATE, DELETE, TRUNCATE` for `finguard_bank_runtime` on `ledger_entries` and `audit_events`, leaving PostgreSQL trigger enforcement as an open Stage 2 decision.

## Decision

FinGuard will enforce ledger, audit, and double-entry integrity via **defense-in-depth inside PostgreSQL** (implemented in Stage 2 Alembic migrations, tested against live PostgreSQL):

1. **Least-Privilege Grants & Explicit Migration Column-Level `UPDATE` Sequence (Layer 1 — Approved Decision #2):** `finguard_bank_runtime` holds table-level `SELECT, INSERT` by default and never receives `UPDATE`, `DELETE`, or `TRUNCATE` on `ledger_entries`, `audit_events`, or `alembic_version`. Because PostgreSQL `ALTER DEFAULT PRIVILEGES` (`infra/db/default_privileges.sql`) **cannot express column-level grants**, and Stage 1 `infra/db/grants.sql` granted table-wide `UPDATE` on `accounts` and `transactions` (which adding column grants alone does not clear), Stage 2 Alembic migrations (`0002`+) must **explicitly `REVOKE UPDATE` at the table level** on `accounts` and `transactions` and apply **explicit column-level `GRANT UPDATE (col1, ...)`** in migrations solely to approved mutable columns on `accounts` (`balance_minor`, `status`, `updated_at`), `transactions` (`status`, `current_attempt_id`, `executed_at`), `beneficiaries` (`status`, `is_allowlisted`, `updated_at`), `invoices` (`status`, `updated_at`), and `payments` (`status`, `rejection_reason`, `failure_reason`, `cancellation_reason`, `gateway_decision_audit_id`, `approval_id`, `transaction_id`, `updated_at`, `executed_at`, `reversed_at`). `infra/db/grants.sql`, migrations, and PostgreSQL security tests (`test_roles.py`, including catalog checks detecting any unexpected `UPDATE` privileges) must stay aligned.
2. **Immediate Append-Only, Immutability & Transition Triggers (Layer 2 — Stage 2):**
   - **Row-level triggers (`BEFORE UPDATE OR DELETE FOR EACH ROW`)** on `ledger_entries` and `audit_events` unconditionally reject row modifications or deletions, paired with **statement-level triggers (`BEFORE TRUNCATE FOR EACH STATEMENT`)** because PostgreSQL `TRUNCATE` does not fire row-level triggers.
   - Row-level `BEFORE UPDATE OR DELETE FOR EACH ROW` and statement-level `BEFORE TRUNCATE FOR EACH STATEMENT` triggers on `accounts`, `beneficiaries`, `invoices`, `payments`, and `transactions` reject `DELETE`/`TRUNCATE`, reinforce column-level grants against higher-privileged sessions, and enforce legal status transitions. In particular, **the `payments` state-transition trigger remains mandatory** because column-level `UPDATE` grants cannot restrict which state values or transitions occur.
3. **Deferred Constraint Triggers for Atomic Double-Entry & Dual-Path Balance Reconciliation (Layer 3 — Stage 2):**
   - `CONSTRAINT TRIGGER ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED` attached to `transactions`, `ledger_entries`, and `accounts` **always re-reads the current persisted row by primary/foreign key at `COMMIT`** (never validating stale `NEW` snapshots captured during intermediate `pending -> authorized -> executed` or zero-to-funded updates inside the same transaction) and verifies:
     - Every `executed` `Transaction` has **exact `COUNT(*) = 2`** balanced `ledger_entries` (closing the gap where `entry_index IN (1, 2)` + `UNIQUE` enforce only an upper bound of 2 and would not prevent `0`-entry or `1`-entry commits), with 1 debit, 1 credit, equal amounts matching `tx.amount_minor`, matching `currency`, and account/direction pairing matching `tx.transaction_type`.
     - No non-`executed` `Transaction` holds any `ledger_entries`.
     - **Dual-path `accounts.balance_minor` reconciliation:** Both the deferred `accounts` constraint trigger (Path 1) and the deferred `ledger_entries` constraint trigger (Path 2) re-read the final persisted `Account` row at `COMMIT` and assert `accounts.balance_minor == ledger-derived balance` (`>= 0`).
4. **Partial Unique Reversal Constraint (Approved Decision #3):** Replace Stage 1's unconditional `UNIQUE (reverses_transaction_id)` on `transactions` with a partial unique index `WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` so at most one active or executed reversal exists per original transaction without permanently blocking retries after `rejected` or `failed` attempts.

## Rationale (Why)

- **Handles Zero-Entry Failures:** Attaching deferred validation to `transactions` (not only `ledger_entries`) catches the critical bug where a transaction is inserted or updated to `executed` with zero ledger rows.
- **Supports Multi-Statement Atomic Execution:** Deferring checks to `COMMIT` allows SQLAlchemy to update `transactions`, insert two `ledger_entries`, and update `accounts.balance_minor` in one transaction without failing mid-flight, while rolling back atomically if any invariant fails.
- **Cannot Be Bypassed by Runtime Role:** Because `finguard_bank_runtime` lacks `TRIGGER` privilege and table ownership, it cannot disable triggers or skip deferred constraints.

## Consequences & Trade-Offs

### Positive
- Financial invariants hold at the database boundary regardless of application-layer bugs.
- Auditability and non-repudiation are preserved even against runtime SQL bugs.

### Negative / Costs
- Deferred PostgreSQL triggers cannot run inside in-memory SQLite unit tests (`test_models.py`), requiring explicit `@pytest.mark.postgres` verification against live PostgreSQL.
- Revoking Stage 1 table-level `UPDATE` on `accounts`/`transactions`, replacing unconditional `unique=True` on `reverses_transaction_id` with a partial unique index, and applying column-level grants in migrations require updating `infra/db/grants.sql`, `services/bank/app/models/transaction.py`, `test_models.py`, and `tests/db_security/test_roles.py` (catalog checks detecting unexpected `UPDATE` privileges + live SQL probes).

### Mitigations
- Keep portable `CHECK`/`UNIQUE`/`FK` constraints in SQLAlchemy ORM models (tested via SQLite) and isolate PostgreSQL triggers in Alembic migrations (tested via live PostgreSQL `db_security` and integration tests).

## Alternatives Considered

1. **Application-Layer Validation Only (Python Services):**
   - *Rejected:* Any future endpoint bug, raw SQL execution, or concurrent write could leave an `executed` transaction unbalanced or alter `balance_minor` without ledger rows.
2. **Immediate `AFTER` Statement/Row Triggers Instead of Deferred Constraint Triggers:**
   - *Rejected:* Rejects multi-statement inserts of `ledger_entries` (entry 1 then entry 2) and cannot validate `transactions` created/updated prior to inserting `ledger_entries`.
3. **PostgreSQL Privileges Only (No Triggers):**
   - *Rejected:* Cannot enforce cross-row double-entry balance, zero-entry prevention, or column-level immutability on tables that legitimately require status `UPDATE` (`transactions`, `accounts`, `payments`).

## Open Decisions

- None remaining; Decisions 2 and 3 are approved.

## Related Documents

- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [LEDGER_DESIGN.md](../LEDGER_DESIGN.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
