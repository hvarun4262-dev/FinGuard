# ADR 0005: Append-Only Enforcement and Double-Entry Integrity

- **Status:** Proposed — Stage 2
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

1. **Least-Privilege Grants & Column-Level `UPDATE` (Layer 1 — Stage 1 Foundation + Stage 2 Hardening):** `finguard_bank_runtime` holds `SELECT, INSERT` by default and never receives `UPDATE`, `DELETE`, or `TRUNCATE` on `ledger_entries`, `audit_events`, or `alembic_version`. Rather than granting broad table-level `UPDATE`, runtime `UPDATE` privileges should use **column-level `GRANT UPDATE (col1, ...)`** scoped strictly to lifecycle-mutable columns on `beneficiaries` (`status`, `is_allowlisted`, `updated_at`), `invoices` (`status`, `updated_at`), and `payments` (`status`, `rejection_reason`, `failure_reason`, `cancellation_reason`, `gateway_decision_audit_id`, `approval_id`, `transaction_id`, `updated_at`, `executed_at`, `reversed_at`), with the same column-level narrowing recommended for `accounts` and `transactions` (pending Stage 2 owner approval).
2. **Immediate Append-Only & Immutability Triggers (Layer 2 — Stage 2):**
   - **Row-level triggers (`BEFORE UPDATE OR DELETE FOR EACH ROW`)** on `ledger_entries` and `audit_events` unconditionally reject row modifications or deletions, paired with **statement-level triggers (`BEFORE TRUNCATE FOR EACH STATEMENT`)** because PostgreSQL `TRUNCATE` does not fire row-level triggers.
   - Row-level `BEFORE UPDATE OR DELETE FOR EACH ROW` and statement-level `BEFORE TRUNCATE FOR EACH STATEMENT` triggers on `accounts`, `beneficiaries`, `invoices`, `payments`, and `transactions` reject `DELETE`/`TRUNCATE`, reinforce column-level grants against higher-privileged sessions, and validate legal status transitions.
3. **Deferred Constraint Triggers for Atomic Double-Entry & Balance Reconciliation (Layer 3 — Stage 2):**
   - `CONSTRAINT TRIGGER ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED` attached to `transactions`, `ledger_entries`, and `accounts` validates at `COMMIT` that:
     - Every `executed` `Transaction` has **exact `COUNT(*) = 2`** balanced `ledger_entries` (closing the gap where `entry_index IN (1, 2)` + `UNIQUE` enforce only an upper bound of 2 and would not prevent `0`-entry or `1`-entry commits), with 1 debit, 1 credit, equal amounts matching `tx.amount_minor`, matching `currency`, and account/direction pairing matching `tx.transaction_type`.
     - No non-`executed` `Transaction` holds any `ledger_entries`.
     - Every affected `Account.balance_minor` equals its exact ledger-computed balance (`>= 0`).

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
- Narrowing Stage 1 `accounts`/`transactions` table-level grants and adding column-level grants for `payments`, `invoices`, and `beneficiaries` requires updating `infra/db/grants.sql` and `tests/db_security/test_roles.py` (`column_privileges` assertions).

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

- **Decision 2:** Project-owner approval for column-level `GRANT UPDATE (...)` on `beneficiaries`, `invoices`, `payments` (and narrowing Stage 1 `accounts` and `transactions` in `infra/db/grants.sql` and `tests/db_security/test_roles.py`).
- **Decision 3:** Replacing unconditional `UNIQUE (reverses_transaction_id)` with partial unique index `WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` so failed/rejected attempts do not block valid reversal retries.

## Related Documents

- [DATABASE_SECURITY.md](../DATABASE_SECURITY.md)
- [LEDGER_DESIGN.md](../LEDGER_DESIGN.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
