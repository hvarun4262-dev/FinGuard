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

1. **Least-Privilege Grants & Column-Level `UPDATE` Sequence (Layer 1 — Stage 1 Foundation + Stage 2 Hardening):** `finguard_bank_runtime` holds `SELECT, INSERT` by default and never receives `UPDATE`, `DELETE`, or `TRUNCATE` on `ledger_entries`, `audit_events`, or `alembic_version`. Because Stage 1 `infra/db/grants.sql` granted table-wide `UPDATE` on `accounts` and `transactions`—and adding column-level grants alone does not revoke table-wide privileges—Stage 2 will (1) **explicitly `REVOKE` table-level `UPDATE`** on `accounts` and `transactions`, and (2) apply **column-level `GRANT UPDATE (col1, ...)`** solely to approved mutable columns on `accounts` (`balance_minor`, `status`, `updated_at`), `transactions` (`status`, `current_attempt_id`, `executed_at`), `beneficiaries` (`status`, `is_allowlisted`, `updated_at`), `invoices` (`status`, `updated_at`), and `payments` (`status`, `rejection_reason`, `failure_reason`, `cancellation_reason`, `gateway_decision_audit_id`, `approval_id`, `transaction_id`, `updated_at`, `executed_at`, `reversed_at`), keeping `grants.sql` and migrations synchronized (pending Stage 2 owner approval).
2. **Immediate Append-Only & Immutability Triggers (Layer 2 — Stage 2):**
   - **Row-level triggers (`BEFORE UPDATE OR DELETE FOR EACH ROW`)** on `ledger_entries` and `audit_events` unconditionally reject row modifications or deletions, paired with **statement-level triggers (`BEFORE TRUNCATE FOR EACH STATEMENT`)** because PostgreSQL `TRUNCATE` does not fire row-level triggers.
   - Row-level `BEFORE UPDATE OR DELETE FOR EACH ROW` and statement-level `BEFORE TRUNCATE FOR EACH STATEMENT` triggers on `accounts`, `beneficiaries`, `invoices`, `payments`, and `transactions` reject `DELETE`/`TRUNCATE`, reinforce column-level grants against higher-privileged sessions, and validate legal status transitions.
3. **Deferred Constraint Triggers for Atomic Double-Entry & Dual-Path Balance Reconciliation (Layer 3 — Stage 2):**
   - `CONSTRAINT TRIGGER ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED` attached to `transactions`, `ledger_entries`, and `accounts` **always re-reads the current persisted row by primary/foreign key at `COMMIT`** (never validating stale `NEW` snapshots captured during intermediate `pending -> authorized -> executed` or zero-to-funded updates inside the same transaction) and verifies:
     - Every `executed` `Transaction` has **exact `COUNT(*) = 2`** balanced `ledger_entries` (closing the gap where `entry_index IN (1, 2)` + `UNIQUE` enforce only an upper bound of 2 and would not prevent `0`-entry or `1`-entry commits), with 1 debit, 1 credit, equal amounts matching `tx.amount_minor`, matching `currency`, and account/direction pairing matching `tx.transaction_type`.
     - No non-`executed` `Transaction` holds any `ledger_entries`.
     - **Dual-path balance reconciliation:** Both the `accounts` trigger (Path 1, on account insert/projection/type updates) and the `ledger_entries` trigger (Path 2, on ledger entry inserts) re-read the final persisted `Account` row and assert `accounts.balance_minor == ledger-derived balance` (`>= 0`).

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
- Revoking Stage 1 table-level `UPDATE` on `accounts`/`transactions` and applying column-level grants across mutable tables requires updating `infra/db/grants.sql` and updating `tests/db_security/test_roles.py` to test effective column privileges (`information_schema.column_privileges` and live SQL probes proving immutable columns fail with `InsufficientPrivilege`).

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
