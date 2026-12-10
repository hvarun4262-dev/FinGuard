# ADR 0003: Currency and Minor-Unit Monetary Representation

- **Status:** Accepted — Codifies Stage 1 `INR` / Minor-Unit Baseline and Stage 2 `Money` Value Type
- **Date:** 2026-12-09

## Context

FinGuard models a simulated bank handling invoices, payment proposals, double-entry ledger postings, and account balances. Financial calculations must be exact across Python domain logic, FastAPI JSON serialization, and PostgreSQL storage without rounding drift, precision mismatch, or currency-mixing bugs.

In Stage 1, `services/bank/app/models/enums.py` (`CURRENCY_MINOR_UNITS = {"INR": 2}`) and the initial ORM models (`Account`, `Transaction`, `LedgerEntry`) already adopted `INR` stored as integer minor units (`BigInteger` paise) with `CHECK (currency = 'INR')`. No ADR previously recorded this design decision formally.

## Decision

1. **Single Supported Currency (Stage 2):** FinGuard operates strictly in Indian Rupees (`'INR'`), represented as an ISO-4217 uppercase 3-character code (`CHAR(3)`).
2. **Integer Minor Units Only:** All monetary amounts and balances are stored and calculated as exact 64-bit signed integers (`BIGINT` in PostgreSQL, `int` in Python) representing **paise** (`1 INR = 100 paise`).
3. **`Money` Value Type (Stage 2):** Python domain logic wraps `(amount_minor: int, currency: str)` in an immutable `Money` type (`services/bank/app/money.py`) that enforces int64 bounds and rejects `float`, `bool`, non-integer scales, and cross-currency arithmetic/ordering.

## Rationale (Why)

- **Zero Floating-Point Drift:** Binary IEEE-754 `float` cannot represent decimal fractions like `0.10` or `0.01` exactly, creating subtle off-by-one-paisa reconciliation failures in double-entry ledgers.
- **Exact PostgreSQL Arithmetic:** Integer `SUM()` in PostgreSQL is fast, deterministic, and strictly exact for deferred double-entry balance checks (`SUM(debits) == SUM(credits)`).
- **Appropriate Scope:** Restricting Stage 2 to single-currency `'INR'` avoids premature FX conversion complexity, multi-currency rounding rules, and revaluation accounts while keeping security evaluation focused.

## Consequences & Trade-Offs

### Positive
- Preserves 100% compatibility with Stage 1 models (`Account`, `Transaction`, `LedgerEntry`, `CURRENCY_MINOR_UNITS`).
- Eliminates currency-conversion rounding ambiguity in Stage 3 invoice-binding and limit checks.

### Negative / Costs
- Adding a second currency in a future stage would require relaxing `CHECK (currency = 'INR')` via Alembic migration, adding FX accounts, and scoping `accounts.balance_minor` / global invariants per currency.
- UI and API consumers must convert integer paise to/from rupee display strings (`10050` <-> `₹100.50`) cleanly.

### Mitigations
- Centralize INR display formatting inside the Stage 2 `Money` module (`services/bank/app/money.py`); any future string-input parsing helper will likewise live inside `Money` once an explicit input contract is approved (without using `float`).
- Keep `CURRENCY_MINOR_UNITS` table-driven (`{"INR": 2}`) so currency metadata remains explicit.

## Alternatives Considered

1. **PostgreSQL `NUMERIC(18, 2)` / Python `Decimal`:**
   - *Rejected:* More verbose across JSON APIs and SQLite/PostgreSQL tests, susceptible to accidental mixed-scale `Decimal` values (`10.005`), and already superseded by Stage 1 `BigInteger` columns.
2. **IEEE-754 `float` / `DOUBLE PRECISION`:**
   - *Rejected:* Fundamentally unsafe for financial ledgers due to binary rounding errors.
3. **Multi-Currency Support in Stage 2:**
   - *Rejected:* Unnecessary complexity that violates Stage 2 scope control without advancing security research goals.

## Open Decisions

- None remaining for monetary storage or `Money` representation; API JSON field naming (`amount_minor` vs. paired display string) and any string-input parsing grammar will be finalized in upcoming Stage 2 schema specifications.

## Related Documents

- [ARCHITECTURE.md](../ARCHITECTURE.md)
- [LEDGER_DESIGN.md](../LEDGER_DESIGN.md)
