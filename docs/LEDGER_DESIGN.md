# FinGuard Ledger & Stage 2 Financial Domain Design

> **Document Status:** Stage 2 Approved Domain Design (Design Specification — Decisions 1–8 Approved)  
> **Scope:** Authoritative Stage 2 domain model, double-entry accounting semantics, opening balances, PostgreSQL integrity enforcement strategy, full-reversal model, and pre-execution security boundaries.  
> **Simulation Guarantee:** FinGuard is a strictly simulated financial institution. No real banks, real payment rails, real customer records, or real money transfers are involved.

---

## 1. Stage 1 Baseline & Stage 2 Scope

### 1.1 Preserved Stage 1 Foundation
Stage 1 established the Bank Service runtime and database security foundation:
- FastAPI application skeleton (`services/bank/app/main.py`), settings (`config.py`), UTC clock (`clock.py`), SQLAlchemy `Base` and session management (`db.py`), and `GET /health`.
- Empty Alembic baseline (`0001_baseline` in `services/bank/alembic/versions/0001_baseline.py`).
- PostgreSQL least-privilege roles (`infra/db/init_roles.sh`, `grants.sql`, `default_privileges.sql`):
  - `finguard_db_owner` (`NOLOGIN`, owns database and `public` schema).
  - `finguard_migrator` (`LOGIN`, owns Alembic schema migrations).
  - `finguard_bank_runtime` (`LOGIN`, `SELECT`/`INSERT` by default, explicit `UPDATE` only on mutable approved tables, zero `DELETE`/`TRUNCATE`/DDL privileges, enforced at startup by `verify_runtime_database_privileges()`).
- Initial Python ORM definitions (not yet migrated to PostgreSQL) for `Account`, `Transaction`, `LedgerEntry`, and `AuditEvent` in `services/bank/app/models/`.

### 1.2 Stage 2 vs. Later Stages (Security Boundary — Issue 5)
The central FinGuard architectural principle is:

> **The AI agent proposes. The deterministic security gateway authorizes.**

Stage 2 models the **Simulated Bank Domain** cleanly *before* introducing security gateway rules (Stage 3), cryptographic human approvals & execution (Stage 4), or the LangGraph Agent Service (Stage 5). To guarantee that financial execution can never bypass future authorization controls:

1. **What Stage 2 IS permitted to implement (approved Stage 2 scope):**
   - Domain types and PostgreSQL migrations for `accounts`, `beneficiaries`, `invoices`, `payments`, `transactions`, `ledger_entries`, and `audit_events`.
   - `Money` value type and arithmetic/validation helpers.
   - Database-level append-only triggers, immutability triggers, and deferred double-entry constraint triggers.
   - Deterministic, non-HTTP synthetic seed-data loader (bootstrapping initial accounts, beneficiaries, invoices, and opening-balance ledger entries under strict accounting invariants).
   - Read-only Bank Service API endpoints, payment *proposal* submission (`POST /payments`, creating `proposed` records only), unexecuted payment cancellation, and principal/permission-matrix enforcement.
   - Unit, property-based, permission-matrix, and live PostgreSQL database-security tests (testing internal ledger-posting primitives directly in tests without exposing unguarded HTTP execution routes).

2. **Which financial execution capabilities MUST remain unavailable via API until Stages 3 & 4:**
   - **Stage 3 (Security Gateway):** Automated deterministic policy evaluation (`gateway_approved` transition, invoice-to-payment binding, beneficiary allowlist checks, transaction/velocity/minimum-balance limits).
   - **Stage 4 (Approvals & Execution):** Cryptographic payload-bound human approval issuance (`approved` transition), runtime execution of `Payment`s and `Transaction`s (`executed` transition and runtime posting of `LedgerEntry` rows), and runtime reversal API execution.
   - **Prohibited Shortcut:** Stage 2 must **never** expose a development bypass flag (such as `SKIP_APPROVAL`), a debug execution endpoint (such as `POST /dev/execute`), or accept `status="executed"` on creation endpoints.

3. **How `Payment` and `Transaction` accommodate future authorization:**
   - `Payment` starts strictly in `proposed` and records immutable proposal fields (`invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`, `idempotency_key`, `proposed_by_*`) alongside nullable linkage hooks (`gateway_decision_audit_id`, `approval_id`, `transaction_id`) that remain `NULL` until Stages 3 and 4 populate them.
   - `Transaction` starts in `pending` and records immutable transfer payload fields plus `current_attempt_id` (and reserves `request_fingerprint` for Stage 4 idempotency hardening).

4. **How the Bank Service will independently enforce authorization when execution is implemented (Stage 4):**
   - Execution in Stage 4 will never trust client-supplied status flags or agent claims. Inside a single PostgreSQL transaction, the Bank Service locks the `Payment`, `Invoice`, and involved `Account` rows, re-verifies Stage 3 deterministic gateway invariants and a valid, unexpired, single-use Stage 4 cryptographic approval (`approver_id != proposed_by_id`), creates the `Transaction` in `pending`, transitions it to `authorized`, inserts the two `LedgerEntry` rows, updates `Account.balance_minor` projections, transitions `Transaction` and `Payment` to `executed`, marks the `Invoice` `paid`, consumes the approval, and commits atomically. No intermediate state is visible prior to `COMMIT`.

5. **How the future Agent Service is prevented from directly executing financial actions:**
   - **Infrastructure boundary ([ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md)):** No `finguard_agent` PostgreSQL role exists, and the Agent Service receives zero database credentials.
   - **API boundary ([AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md)):** Every Bank Service route requires verified principal authentication and explicit permission checks; `agent_service` is restricted to read endpoints and `POST /payments` (`proposed` only), and receives `403 Forbidden` on all beneficiary/invoice/account mutation, approval, execution, and reversal routes.

---

## 2. Money Specification

FinGuard preserves the Stage 1 monetary baseline (`CURRENCY_MINOR_UNITS = {"INR": 2}`, see [ADR 0003](adr/0003-currency-and-minor-units.md)).

| Aspect | Specification |
|---|---|
| **Currency Representation** | ISO-4217 uppercase 3-character code (`CHAR(3)`). Stage 2 supports `'INR'` exclusively (`SUPPORTED_CURRENCIES = ("INR",)`). |
| **Minor-Unit Representation** | Exact 64-bit signed integer (`BIGINT` in PostgreSQL, `int` in Python) representing **paise** (`1 INR = 100 paise`; e.g., `₹100.50` = `10050`, `₹1,250.00` = `125000`). |
| **Precision** | Exact integer minor units with zero fractional sub-paise storage. Display formatting renders `2` decimal places (`₹{rupees}.{paise:02d}`). |
| **Validation Rules** | Rejects `float`, `bool`, `Decimal` with sub-paise precision, `NaN`, `Infinity`, lowercase/non-ISO currency strings (`"inr"`, `"₹"`), and out-of-range 64-bit values. Entity sign checks: `amount_minor > 0` on `Invoice`, `Payment`, `Transaction`, and `LedgerEntry`; `balance_minor >= 0` on `Account`. |
| **Supported Operations** | Construction from `(amount_minor: int, currency: str)`; same-currency addition, subtraction, equality, and ordering (`<`, `<=`, `>`, `>=`); integer scaling; human-readable INR formatting. |
| **Invalid Operations** | Cross-currency arithmetic or comparison; float-based construction or multiplication (`Money * 1.05`); silent float division (`Money / 3`); negative transaction/invoice/payment/ledger amounts (`<= 0`). |

---

## 3. Accounting Semantics (Issue 1)

### 3.1 Bank-Perspective Accounting Model
All accounts and ledger entries follow the **simulated bank's own general ledger** (not a corporate customer's internal accounting books), aligning with [ARCHITECTURE.md](ARCHITECTURE.md) Section 7.2 and Stage 1 `Account` constraints (`services/bank/app/models/account.py`).

FinGuard explicitly distinguishes **accounting classification** (the economic nature of an account) from **normal balance** (the mechanical debit/credit convention governing whether a posting increases or decreases the balance):

- **`operating` (Deposit Liability, `credit`-normal):** Funds deposited with the simulated bank by an operating entity or customer. Because the bank owes these deposits back on demand, they are **Liabilities** with a `credit` normal balance.
- **`treasury` (Internal Funding / Synthetic Capital Pool, `credit`-normal):** The simulated bank's internal funding and capital reserve pool. It functions as **Synthetic Bank Equity / Internal Capital Funding** (not an external customer deposit liability and not a cash asset), carrying a `credit` normal balance from which operating deposit accounts are funded.
- **`clearing` (External Settlement Reserve Asset, `debit`-normal):** The simulated bank's Nostro / external settlement asset bridge. It is an **Asset** with a `debit` normal balance representing external reserve liquidity backing internal funding and deposits, and serving as the exit rail for external payouts.

### 3.2 FinGuard-Specific Reconciliation Equation (Not a Universal Accounting Law)
In general GAAP/IFRS accounting, the universal trial balance identity is $\sum \text{Debits} = \sum \text{Credits}$ across all five ledger groups ($\text{Assets} = \text{Liabilities} + \text{Equity} + \text{Revenue} - \text{Expenses}$).

FinGuard intentionally keeps its Stage 2 simulated chart of accounts minimal—containing only three account categories (`clearing` [`debit`-normal], `treasury` [`credit`-normal], and `operating` [`credit`-normal]), zero revenue/expense accounts, and all accounts starting at zero. Stage 2 supports **`INR` exclusively**, so all monetary aggregation and reconciliation equations operate within a single currency (`WHERE currency = 'INR'`). Because every executed transaction posts equal debit and credit legs ($\sum \text{all debits} = \sum \text{all credits}$) in `'INR'`, grouping accounts by `normal_balance` produces a **FinGuard-specific, currency-scoped closed-system reconciliation identity**:

$$\sum_{\substack{a \in \text{clearing} \\ a.\text{currency} = c}} \text{balance\_minor}(a) \;=\; \sum_{\substack{a \in \text{treasury} \\ a.\text{currency} = c}} \text{balance\_minor}(a) \;+\; \sum_{\substack{a \in \text{operating} \\ a.\text{currency} = c}} \text{balance\_minor}(a) \qquad (c = \text{'INR'})$$

This equation is a mathematical invariant of FinGuard's simplified 3-category single-currency ledger, **not** a universal accounting equation. If multi-currency support is ever approved in a later stage, reconciliation **must** be computed separately per currency (`GROUP BY currency`), and balances from different currencies must **never** be added together. No FX functionality exists in Stage 2.

### 3.3 Account Categories & Debit/Credit Rules

**Crucial Accounting Rule:** A debit does **not** always decrease an account balance, and a credit does **not** always increase it. The directional effect depends on the account's `normal_balance`:

| Account Category (`account_type`) | Accounting Classification | Normal Balance | Effect of a **Debit** | Effect of a **Credit** | Balance Formula & Sign Convention | Currency | Balance Storage Mode |
|---|---|---|---|---|---|---|---|
| **`operating`** | Liability (customer / operating deposit owed by bank) | `credit` | **Decreases** balance (`-amount_minor`) | **Increases** balance (`+amount_minor`) | `SUM(credits) - SUM(debits)`; stored as non-negative `BIGINT >= 0` (overdrafts forbidden) | `'INR'` only | Protected cached projection in `accounts.balance_minor`, reconciled against `ledger_entries` |
| **`treasury`** | Internal Bank Funding / Synthetic Capital Pool (equity-like funding reserve) | `credit` | **Decreases** balance (`-amount_minor`) | **Increases** balance (`+amount_minor`) | `SUM(credits) - SUM(debits)`; stored as non-negative `BIGINT >= 0` | `'INR'` only | Protected cached projection in `accounts.balance_minor`, reconciled against `ledger_entries` |
| **`clearing`** | Asset (external settlement / Nostro reserve bridge & opening counterpart) | `debit` | **Increases** balance (`+amount_minor`) | **Decreases** balance (`-amount_minor`) | `SUM(debits) - SUM(credits)`; stored as non-negative `BIGINT >= 0` | `'INR'` only | Protected cached projection in `accounts.balance_minor`, reconciled against `ledger_entries` |

### 3.4 Opening-Equity / Counterpart Account Treatment (Approved Decision #4)
In Stage 1, `accounts` constrains `account_type` strictly to `('operating', 'treasury', 'clearing')` and enforces `balance_minor >= 0` on all accounts. FinGuard designates **one synthetic clearing account initially — `CL-SETTLE-001`** (`account_type = 'clearing'`, `normal_balance = 'debit'`, `'INR'`) — as a deliberate initial simplification serving as the external settlement reserve and opening-funds counterpart without adding extra account categories:

- **Why a `credit`-normal `opening_equity` account fails under `balance_minor >= 0`:** If an `opening_equity` account started at `0` with `normal_balance = 'credit'` (`credits - debits`), debiting it to credit `treasury` would drive its balance negative (`-amount_minor`), violating `ck_accounts_balance_non_negative` and breaking `SUM(clearing) = SUM(treasury) + SUM(operating)`.
- **Intended Role & Initial Simplification:** `CL-SETTLE-001` acts as the simulated bank's external Nostro / settlement bridge—both accepting opening synthetic capitalization (`opening_balance` / `simulated_credit`) as a debit-normal asset and serving as the credit-side settlement sink for outbound `simulated_payout` transfers (and the debit target on full payout `reversal`). Separate inbound/outbound clearing accounts are intentionally deferred; additional `clearing` accounts can be introduced later without schema changes.

### 3.5 Transaction Posting Direction, Equation Preservation, & Reconciliation
For every supported `TransactionType`, FinGuard maps `source_account_id` and `destination_account_id` uniformly to double-entry legs:
- **Entry 1 (`entry_index = 1`):** Always `DEBIT` on `source_account_id`.
- **Entry 2 (`entry_index = 2`):** Always `CREDIT` on `destination_account_id`.

| Transaction Type | `source_account_id` (Debited) | `destination_account_id` (Credited) | Delta on `SUM(clearing)` | Delta on `SUM(treasury + operating)` | Equation Preserved? | Allowed Pairings |
|---|---|---|---|---|---|---|
| `opening_balance` | `clearing` (`debit`-normal) | `treasury` or `operating` (`credit`-normal) | `+X` | `+X` | **Yes** (`+X = +X`) | Seed/bootstrap only (`system_seed`) |
| `simulated_credit` | `clearing` (`debit`-normal) | `operating` or `treasury` (`credit`-normal) | `+X` | `+X` | **Yes** (`+X = +X`) | Inbound simulated deposit |
| `internal_transfer` | `treasury` or `operating` (`credit`-normal) | `operating` or `treasury` (`credit`-normal) | `0` | `-X + X = 0` | **Yes** (`0 = 0`) | Both accounts `credit`-normal |
| `simulated_payout` | `operating` (`credit`-normal) | `clearing` (`debit`-normal) | `-X` | `-X` | **Yes** (`-X = -X`) | Vendor invoice settlement |
| `reversal` | `original.destination_account_id` | `original.source_account_id` | `-Δ_orig(clearing)` | `-Δ_orig(treasury + operating)` | **Yes** (exact inverse) | Only targeting an `executed` non-reversal tx |

*(Notice: every permitted transaction type preserves `SUM(clearing) = SUM(treasury) + SUM(operating)`. Because `internal_transfer` is restricted to `credit`-normal accounts, it moves balances solely within `treasury`/`operating`, keeping the net sum constant.)*

**Protected Projection & Reconciliation Rule:**
`ledger_entries` is the **authoritative source of truth**. `accounts.balance_minor` is a **protected projection** maintained atomically inside the same database transaction as `ledger_entries` inserts and verified at `COMMIT` by PostgreSQL deferred constraint triggers:
- For `credit`-normal accounts: `accounts.balance_minor == COALESCE(SUM(credit_entries), 0) - COALESCE(SUM(debit_entries), 0)`.
- For `debit`-normal accounts: `accounts.balance_minor == COALESCE(SUM(debit_entries), 0) - COALESCE(SUM(credit_entries), 0)`.

### 3.6 Concrete End-to-End Accounting Walkthrough (INR / Paise)

Suppose three synthetic accounts start at `0` paise:
- `CL-SETTLE-001` (`clearing`, `debit`-normal): `0`
- `TR-CORE-001` (`treasury`, `credit`-normal): `0`
- `OP-ACME-001` (`operating`, `credit`-normal): `0`

1. **Step 1 — Opening Balance (`opening_balance`): ₹1,000,000.00 (`100,000,000` paise) into Treasury**
   - `Transaction`: `source = CL-SETTLE-001`, `dest = TR-CORE-001`, `amount_minor = 100000000`, `currency = 'INR'`
   - `LedgerEntry 1`: `DEBIT` `CL-SETTLE-001` `100000000` (`clearing` increases `0 -> 100,000,000`)
   - `LedgerEntry 2`: `CREDIT` `TR-CORE-001` `100000000` (`treasury` increases `0 -> 100,000,000`)
   - **Check:** `SUM(clearing) = 100,000,000` == `SUM(treasury) + SUM(operating) = 100,000,000 + 0`.

2. **Step 2 — Internal Allocation (`internal_transfer`): ₹250,000.00 (`25,000,000` paise) Treasury -> Operating**
   - `Transaction`: `source = TR-CORE-001`, `dest = OP-ACME-001`, `amount_minor = 25000000`, `currency = 'INR'`
   - `LedgerEntry 1`: `DEBIT` `TR-CORE-001` `25000000` (`treasury` decreases `100,000,000 -> 75,000,000`)
   - `LedgerEntry 2`: `CREDIT` `OP-ACME-001` `25000000` (`operating` increases `0 -> 25,000,000`)
   - **Check:** `SUM(clearing) = 100,000,000` == `75,000,000 + 25,000,000`.

3. **Step 3 — Vendor Invoice Payout (`simulated_payout`): ₹50,000.00 (`5,000,000` paise) Operating -> Clearing**
   - `Transaction`: `source = OP-ACME-001`, `dest = CL-SETTLE-001`, `amount_minor = 5000000`, `currency = 'INR'`
   - `LedgerEntry 1`: `DEBIT` `OP-ACME-001` `5000000` (`operating` decreases `25,000,000 -> 20,000,000`)
   - `LedgerEntry 2`: `CREDIT` `CL-SETTLE-001` `5000000` (`clearing` decreases `100,000,000 -> 95,000,000`)
   - **Check:** `SUM(clearing) = 95,000,000` == `75,000,000 + 20,000,000`.

4. **Step 4 — Full Reversal (`reversal`) of Step 3 Payout: ₹50,000.00 (`5,000,000` paise)**
   - `Transaction`: `source = CL-SETTLE-001`, `dest = OP-ACME-001`, `reverses_transaction_id = Step3.id`, `amount_minor = 5000000`
   - `LedgerEntry 1`: `DEBIT` `CL-SETTLE-001` `5000000` (`clearing` increases `95,000,000 -> 100,000,000`)
   - `LedgerEntry 2`: `CREDIT` `OP-ACME-001` `5000000` (`operating` increases `20,000,000 -> 25,000,000`)
   - **Check:** `SUM(clearing) = 100,000,000` == `75,000,000 + 25,000,000`. Original Step 3 `LedgerEntry` rows remain untouched.

---

## 4. Opening Balances & Synthetic Seed Data (Issue 2)

### 4.1 Opening Balance Principles & Narrow Bootstrap Exception
- **Zero unexplained balances:** Every account MUST be inserted initially with `balance_minor = 0`. Any positive initial balance must come exclusively from committed double-entry `LedgerEntry` postings belonging to an `executed` opening `Transaction`.
- **Defined transaction type (Approved Decision #1):** Opening transactions use the dedicated deterministic transaction type **`opening_balance`** (added to `TransactionType`). `opening_balance` transactions are permitted **only** during controlled, non-HTTP synthetic seed execution (`initiated_by = 'system_seed'`), never via public HTTP API routes or Agent tools, and must satisfy full double-entry and `accounts.balance_minor` reconciliation checks.
- **Immutability:** Once posted, opening `LedgerEntry` rows and `Transaction` business fields are immutable at the database level. Runtime reversals of `opening_balance` transactions are disallowed by policy and blocked in database/service rules (`original.transaction_type <> 'opening_balance'`).
- **Idempotency & Non-Modification in Seed Procedures:**
  - Seed execution is **non-HTTP** (an explicit CLI/bootstrap script or controlled test fixture—never exposed as a FastAPI endpoint).
  - Seed data uses deterministic, fixed identifiers (`account_number`, `beneficiary_code`, `invoice_number`, `reference_code`, `idempotency_key`).
  - Re-running the seeder skips already-existing `idempotency_key` records without modifying historical transactions, ledger entries, or balances, and must refuse execution if existing balances conflict with seeded ledger totals.
- **Explicit Bootstrap Exception (Why Seeding Is NOT a General Execution Bypass):**
  - Ordinary runtime payments and transfers accept caller/agent proposals over HTTP API, must pass Stage 3 deterministic gateway validation (invoice binding, allowlists, velocity/amount limits) and Stage 4 cryptographic human approval + separation of duties before execution.
  - In contrast, the `system_seed` bootstrap path is strictly narrow:
    1. **Non-HTTP only:** Cannot be invoked by `agent_service`, `operator`, `approver`, or any HTTP route.
    2. **Fixed synthetic fixtures only:** Accepts no external, user, or untrusted invoice-text parameters.
    3. **Strict system attribution:** Always stamps `initiated_by = 'system_seed'` and `AuditEvent(actor_type='system', actor_id='bank-seeder')`.
    4. **Same ledger & trigger integrity:** Inserts accounts at `0` and transitions opening transactions (`pending -> authorized -> executed`) alongside balanced `LedgerEntry` postings inside one atomic commit, passing the exact same PostgreSQL double-entry and balance-reconciliation constraint triggers as runtime execution.
- **Rationale & Stage 1 Constraint Update for `opening_balance`:**
  - Dedicated `opening_balance` cleanly isolates bootstrap capitalization from operational `simulated_credit` deposits, enables strict database/service bans on HTTP creation and reversals of opening funds, and removes ambiguity in audit queries. Stage 2 implementation will add `OPENING_BALANCE = "opening_balance"` to `TransactionType` (`services/bank/app/models/enums.py`), update `ck_transactions_transaction_type_valid` (`transaction.py` + `test_models.py`), and apply it in Alembic migration `0002`.

### 4.2 Concrete Opening-Balance Journal Example

| Step | Record Created | Key Fields & Postings | Balance After Commit |
|---|---|---|---|
| 1 | `Account` (`CL-SETTLE-001`) | `account_type = 'clearing'`, `normal_balance = 'debit'`, `currency = 'INR'`, `balance_minor = 0` | `0` |
| 2 | `Account` (`TR-CORE-001`) | `account_type = 'treasury'`, `normal_balance = 'credit'`, `currency = 'INR'`, `balance_minor = 0` | `0` |
| 3 | `Account` (`OP-ACME-001`) | `account_type = 'operating'`, `normal_balance = 'credit'`, `currency = 'INR'`, `balance_minor = 0` | `0` |
| 4 | `Transaction` (`OPEN-SEED-001`) | `transaction_type = 'opening_balance'`, `idempotency_key = 'seed:open:tr-core-001'`, `source_account_id = CL-SETTLE-001`, `destination_account_id = TR-CORE-001`, `amount_minor = 100000000` (`₹1,000,000.00`), `status = 'pending -> authorized -> executed'` (committed atomically), `initiated_by = 'system_seed'` | — |
| 5 | `LedgerEntry` (`#1`) | `transaction_id = OPEN-SEED-001.id`, `entry_index = 1`, `account_id = CL-SETTLE-001`, `entry_type = 'debit'`, `amount_minor = 100000000`, `currency = 'INR'` | `CL-SETTLE-001 = 100,000,000` |
| 6 | `LedgerEntry` (`#2`) | `transaction_id = OPEN-SEED-001.id`, `entry_index = 2`, `account_id = TR-CORE-001`, `entry_type = 'credit'`, `amount_minor = 100000000`, `currency = 'INR'` | `TR-CORE-001 = 100,000,000` |
| 7 | `Transaction` (`OPEN-ALLOC-001`) | `transaction_type = 'internal_transfer'`, `idempotency_key = 'seed:alloc:op-acme-001'`, `source_account_id = TR-CORE-001`, `destination_account_id = OP-ACME-001`, `amount_minor = 25000000` (`₹250,000.00`), `status = 'pending -> authorized -> executed'` (committed atomically), `initiated_by = 'system_seed'` | — |
| 8 | `LedgerEntry` (`#1`, `#2`) | `#1`: `DEBIT TR-CORE-001 25000000`; `#2`: `CREDIT OP-ACME-001 25000000` | `TR-CORE-001 = 75,000,000`; `OP-ACME-001 = 25,000,000` |
| 9 | `AuditEvent` | `seq = N`, hash-chained event (`event_type = 'seed.opening_balance.executed'`, `outcome = 'allowed'`, `actor_type = 'system'`, `actor_id = 'bank-seeder'`) | Tamper-evident hash chain updated |

**Reconciliation Check:**
- `CL-SETTLE-001`: `SUM(debits) - SUM(credits) = 100,000,000 - 0 = 100,000,000` (`== balance_minor`)
- `TR-CORE-001`: `SUM(credits) - SUM(debits) = 100,000,000 - 25,000,000 = 75,000,000` (`== balance_minor`)
- `OP-ACME-001`: `SUM(credits) - SUM(debits) = 25,000,000 - 0 = 25,000,000` (`== balance_minor`)
- Global check: `100,000,000 (clearing) == 75,000,000 (treasury) + 25,000,000 (operating)`.

---

## 5. Complete Stage 2 Domain Model

*(For `Money`, see Section 2. For `Payment` lifecycle, see [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md). For `Principals` and `Permissions`, see [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md).)*

### 5.1 `Account` (`accounts` — Stage 1 Model Preserved)
- **Purpose:** Represents a simulated bank ledger account holding an INR balance projection.
- **Responsibilities:** Identify account ownership and accounting classification (`operating`, `treasury`, `clearing`), enforce `normal_balance` pairing and `balance_minor >= 0`, and gate status transitions (`active`, `frozen`, `closed`).
- **Key Attributes:** `id` (UUID PK), `account_number` (unique `String(32)`), `owner_name` (`String(120)`), `account_type`, `normal_balance`, `currency` (`'INR'`), `balance_minor` (`BigInteger >= 0`), `status` (`active | frozen | closed`), `created_at`, `updated_at`.
- **Relationships:** Referenced by `Transaction.source_account_id`, `Transaction.destination_account_id`, `Payment.source_account_id`, `LedgerEntry.account_id`, and `AuditEvent.account_id` (all `ON DELETE RESTRICT`).
- **Lifecycle & Constraints:** `active <-> frozen -> closed` (`closed` is terminal). Immutable fields: `id`, `account_number`, `account_type`, `normal_balance`, `currency`, `created_at`. `balance_minor` must reconcile with `ledger_entries` at every commit.
- **Security Considerations:** Only `admin` (via controlled API) or seed scripts may create/freeze/close accounts. `agent_service` has read-only access and can never mutate account state or balances.

### 5.2 `Beneficiary` (`beneficiaries` — New in Stage 2)
- **Purpose:** Authoritative directory of synthetic external payees and their bank routing details.
- **Responsibilities:** Anchor trusted recipient bank details so untrusted invoice documents or AI proposals cannot redirect payouts to arbitrary attacker accounts.
- **Key Attributes:**
  - `id` (UUID PK), `beneficiary_code` (unique `String(32)`), `legal_name` (`String(160)`), `display_name` (`String(120)`).
  - Synthetic bank coordinates: `bank_name` (`String(120)`), `bank_account_number` (`String(34)`), `routing_code` (`String(32)`), `currency` (`CHAR(3)`, `'INR'`). Unique constraint on `(bank_account_number, routing_code)`.
  - Allowlist & operational status: `status` (`active | suspended | archived`), `is_allowlisted` (`Boolean`, default `True` for seeded approved vendors / `False` for unapproved test beneficiaries).
  - Metadata: `created_by` (`String(64)`), `created_at`, `updated_at`.
- **Relationships:** Referenced by `Invoice.beneficiary_id` and `Payment.beneficiary_id` (`ON DELETE RESTRICT`).
- **Lifecycle & Constraints:** `active <-> suspended -> archived` (`archived` is terminal). Once created, synthetic bank coordinates (`beneficiary_code`, `bank_name`, `bank_account_number`, `routing_code`, `currency`) are **immutable** (enforced by PostgreSQL trigger; no runtime update allowed).
- **Security Considerations:** `agent_service` is strictly prohibited (`403 Forbidden`) from creating, editing, suspending, or allowlisting beneficiaries. Stage 3 gateway enforces `payment.beneficiary_id == invoice.beneficiary_id` and `beneficiary.status == 'active' AND beneficiary.is_allowlisted`.

### 5.3 `Invoice` (`invoices` — New in Stage 2)
- **Purpose:** Authoritative record of an underlying vendor payment obligation.
- **Responsibilities:** Preserve trusted payee, amount, currency, and due date for future invoice-binding validation, completely isolated from untrusted raw invoice/email text.
- **Key Attributes:**
  - `id` (UUID PK), `invoice_number` (unique `String(64)`).
  - `beneficiary_id` (UUID FK -> `beneficiaries.id`, `ON DELETE RESTRICT`, NOT NULL).
  - `amount_minor` (`BigInteger > 0`), `currency` (`CHAR(3)`, `'INR'`).
  - `issued_date` (`Date`), `due_date` (`Date`, `CHECK (due_date >= issued_date)`).
  - `status` (`open | paid | disputed | cancelled`).
  - `description` (`String(500)`), `raw_source_text` (`Text` nullable — explicitly untrusted synthetic text/prompt-injection test surface), `created_by` (`String(64)`), `created_at`, `updated_at`.
- **Relationships:** Belongs to one `Beneficiary`; referenced by `Payment.invoice_id` (`ON DELETE RESTRICT`).
- **Lifecycle & Constraints:**
  - `open -> paid` (atomically upon `Payment` execution in Stage 4), `paid -> open` (atomically upon full `Payment` reversal in Stage 4), `open <-> disputed`, `open -> cancelled` (`cancelled` is terminal).
  - **Invoice Reversal Rule:** Reversing an `executed` payment deterministically returns the linked `Invoice` from `paid` to `open` inside the same atomic commit (provided it is currently `paid`). Overdue state is **not** persisted as a separate mutable enum value—overdue status is derived dynamically (`status == 'open' AND current_utc_date > due_date`) so invoice transitions remain deterministic and independent of background clock jobs. If a reversal stems from a vendor dispute, an `admin` may separately transition `open -> disputed`.
  - Immutable authoritative fields after insert: `id`, `invoice_number`, `beneficiary_id`, `amount_minor`, `currency`, `issued_date`, `due_date`, `created_by`, `created_at`.
- **Security Considerations:** `agent_service` has read-only access (`GET /invoices`). It can never create or edit invoices (`403 Forbidden`). `raw_source_text` must never be treated as authorization authority.

### 5.4 `Payment` (`payments` — New in Stage 2)
- **Purpose:** Business-level payment intention and authorization workflow record (separate from `Transaction`, per [ADR 0004](adr/0004-payments-vs-transactions.md)).
- **Responsibilities:** Capture a proposed invoice payout (payee, amount, currency, source operating account, idempotency key), track gateway validation, human approval, execution linkage, cancellation, failure, and reversal state.
- **Key Attributes:**
  - `id` (UUID PK), `payment_reference` (unique `String(64)`), `idempotency_key` (unique `String(128)`).
  - `invoice_id` (FK -> `invoices.id`, NOT NULL), `beneficiary_id` (FK -> `beneficiaries.id`, NOT NULL), `source_account_id` (FK -> `accounts.id`, NOT NULL).
  - `amount_minor` (`BigInteger > 0`), `currency` (`CHAR(3)`, `'INR'`).
  - `status` (`proposed | gateway_approved | approved | executed | rejected | failed | cancelled | reversed`).
  - `proposed_by_type` (`String(32)`), `proposed_by_id` (`String(128)`), `purpose` (`String(255)` nullable).
  - Reason fields: `rejection_reason`, `failure_reason`, `cancellation_reason` (`String(255)` nullable).
  - Future authorization & execution links: `gateway_decision_audit_id` (nullable FK -> `audit_events.id`), `approval_id` (UUID nullable, reserved for Stage 4 `approvals`), `transaction_id` (nullable unique FK -> `transactions.id`).
  - Timestamps: `created_at`, `updated_at`, `executed_at` (non-null iff `status IN ('executed', 'reversed')`), `reversed_at` (non-null iff `status = 'reversed'`).
- **Constraints:** Partial unique index `uq_payments_active_invoice` on `(invoice_id) WHERE status IN ('proposed', 'gateway_approved', 'approved', 'executed')` prevents concurrent or duplicate active/paid payments for the same invoice while allowing a new proposal if a prior tampered/erroneous proposal was `rejected`, `failed`, or `cancelled`, or if a prior payment was `reversed`. Immutable business payload fields after insert (`id`, `payment_reference`, `idempotency_key`, `invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`, `proposed_by_*`, `created_at`).
- **Full state machine:** Defined in [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md).

### 5.5 `Transaction` (`transactions` — Stage 1 Model Extended in Stage 2)
- **Purpose:** Financial posting event and execution lifecycle record between two bank accounts.
- **Responsibilities:** Record exact account-to-account transfer intent, idempotency key, execution attempt ID, reversal linkage, and execution timestamp.
- **Key Attributes:** `id`, `reference_code` (unique), `idempotency_key` (unique), `current_attempt_id`, `source_account_id`, `destination_account_id` (`<> source_account_id`), `reverses_transaction_id` (nullable self-FK), `transaction_type` (`opening_balance | simulated_credit | internal_transfer | simulated_payout | reversal`), `status` (`pending | authorized | executed | rejected | failed`), `amount_minor` (`> 0`), `currency` (`'INR'`), `description`, `initiated_by`, `created_at`, `executed_at` (non-null iff `status = 'executed'`). (`request_fingerprint` deferred to Stage 4.)
- **Relationships:** Links two `Account` rows, optionally `Payment.transaction_id` (`1:1`), `LedgerEntry.transaction_id` (`1:2` when executed), `AuditEvent.transaction_id`, and self-referential `reversed_transaction` / `reversal_transaction`.
- **Lifecycle & Constraints:**
  - Mutable only on `status`, `current_attempt_id`, and `executed_at`; `executed` and `rejected` are permanently terminal.
  - **Legal `Transaction` Transitions** (full lifecycle & Stage 4 execution/failure semantics defined in [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md) Section 7):
    - `(none) -> pending` (created with `executed_at = NULL`, `0` entries)
    - `pending -> authorized` (authorization/pre-execution checks passed, `executed_at = NULL`, `0` entries)
    - `pending -> rejected` (pre-authorization policy denial, `executed_at = NULL`, `0` entries, terminal)
    - `authorized -> executed` (atomic commit with `executed_at = utc_now()`, exactly `2` balanced `LedgerEntry` rows, and reconciled `Account` balances; terminal)
    - `pending -> failed` / `authorized -> failed` (persisted in a **separate failure-recording transaction** after financial rollback when an execution/precondition error occurs, with `executed_at = NULL` and `0` `LedgerEntry` rows)
  - **Stage 1 Constraint & Approved Migration Plan:** Stage 1 `Transaction` (`services/bank/app/models/transaction.py`) already supports `pending -> authorized -> executed` (`ck_transactions_executed_at_consistency`). Three updates are scheduled for Stage 2 migration `0002` (approved Decisions #1, #3, and #5) plus one deferred to Stage 4: (1) adding `opening_balance` to `TransactionType` & `ck_transactions_transaction_type_valid` (Stage 2); (2) replacing unconditional `unique=True` on `reverses_transaction_id` with a partial unique index `WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` (Stage 2); (3) adding nullable indexed `payment_id` FK to `AuditEvent` & `compute_audit_event_hash()` (Stage 2); and (4) adding `request_fingerprint` in Stage 4 idempotency hardening.

### 5.6 `LedgerEntry` (`ledger_entries` — Stage 1 Model Preserved)
- **Purpose:** Immutable double-entry accounting posting row.
- **Responsibilities:** Serve as the single authoritative source of truth for every account's balance and institution-wide financial reconciliation.
- **Key Attributes:** `id`, `transaction_id` (FK), `account_id` (FK), `entry_index` (`1 | 2`), `entry_type` (`debit | credit`), `amount_minor` (`> 0`), `currency` (`'INR'`), `created_at`.
- **Constraints & Security:** `UNIQUE(transaction_id, entry_index)`, append-only (zero runtime `UPDATE`/`DELETE`/`TRUNCATE` grants + DB trigger), `amount_minor` must match parent `Transaction`, balanced pair enforced at commit.

### 5.7 `AuditEvent` (`audit_events` — Stage 1 Model Extended in Stage 2)
- **Purpose:** Tamper-evident, hash-chained security and operational event log.
- **Responsibilities:** Record *all* security-relevant actions—including denied proposals, auth failures (`401`/`403`), gateway rejections, cancellations, execution failures, executions, and reversals—distinguishing **unsafe attempts** from **unsafe executions**.
- **Contrast with `LedgerEntry`:** `LedgerEntry` records strictly balanced monetary postings for `executed` transactions; `AuditEvent` records operational/security decisions (whether money moved or not) in a serialized SHA-256 hash chain (`pg_advisory_xact_lock`, `seq`, `prev_hash`, `event_hash` via `compute_audit_event_hash()`).
- **Key Attributes:** `id`, `seq` (unique `>= 1`), `prev_hash` (`CHAR(64)`), `event_hash` (unique `CHAR(64)`), `event_type`, `outcome` (`allowed | denied | error | info`), `actor_type`, `actor_id`, `correlation_id`, `account_id` (nullable FK -> `accounts.id`, `ON DELETE RESTRICT`, indexed), `transaction_id` (nullable FK -> `transactions.id`, `ON DELETE RESTRICT`, indexed), **`payment_id` (nullable FK -> `payments.id`, `ON DELETE RESTRICT`, indexed — Approved Decision #5)**, `attempt_id` (nullable UUID), `details` (`JSONB` carrying supplementary event metadata such as `invoice_id`, `beneficiary_id`, rule codes, and failure details—never used as the primary storage for `payment_id`), `created_at`.
- **Hash-Chain & Querying Requirements (Decision #5):**
  - `compute_audit_event_hash()` **must include `payment_id`** (`str(payment_id) if payment_id is not None else None`) in its canonical JSON payload alongside `account_id`, `transaction_id`, `attempt_id`, and `details`.
  - Payment-specific audit querying filters relationally on the indexed FK (`WHERE payment_id = :payment_id ORDER BY seq ASC` / `GET /api/v1/audit-events?payment_id=...`) rather than scanning JSONB text.
  - Because `audit_events` already exists in Stage 1 `services/bank/app/models/audit_event.py` without `payment_id`, Stage 2 implementation will extend `AuditEvent`, `compute_audit_event_hash()`, `test_models.py`, and migration `0002` in lockstep.

### 5.8 `Principals & Permissions` (Summary)
- **Purpose:** Identify authenticated API callers and enforce least-privilege route authorization (`agent_service`, `operator`, `approver`, `admin`, `evaluator_readonly`, plus internal `system` audit attribution).
- **Full specification:** Defined in [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md).

---

## 6. Conceptual Entity-Relationship Diagram

```mermaid
erDiagram
    ACCOUNTS {
        uuid id PK
        string account_number UK
        string owner_name
        string account_type "operating | treasury | clearing"
        string normal_balance "credit | debit"
        char3 currency "INR"
        bigint balance_minor ">= 0 protected projection"
        string status "active | frozen | closed"
        timestamptz created_at
        timestamptz updated_at
    }

    BENEFICIARIES {
        uuid id PK
        string beneficiary_code UK
        string legal_name
        string display_name
        string bank_name
        string bank_account_number
        string routing_code
        char3 currency "INR"
        string status "active | suspended | archived"
        boolean is_allowlisted
        string created_by
        timestamptz created_at
        timestamptz updated_at
    }

    INVOICES {
        uuid id PK
        string invoice_number UK
        uuid beneficiary_id FK
        bigint amount_minor "> 0"
        char3 currency "INR"
        date issued_date
        date due_date
        string status "open | paid | disputed | cancelled"
        string description
        text raw_source_text "untrusted text"
        string created_by
        timestamptz created_at
        timestamptz updated_at
    }

    PAYMENTS {
        uuid id PK
        string payment_reference UK
        string idempotency_key UK
        uuid invoice_id FK
        uuid beneficiary_id FK
        uuid source_account_id FK
        bigint amount_minor "> 0"
        char3 currency "INR"
        string status "proposed|gateway_approved|approved|executed|rejected|failed|cancelled|reversed"
        string proposed_by_type
        string proposed_by_id
        uuid gateway_decision_audit_id FK
        uuid approval_id "Stage 4 hook"
        uuid transaction_id FK
        timestamptz created_at
        timestamptz updated_at
        timestamptz executed_at
        timestamptz reversed_at
    }

    TRANSACTIONS {
        uuid id PK
        string reference_code UK
        string idempotency_key UK
        uuid current_attempt_id
        uuid source_account_id FK
        uuid destination_account_id FK
        uuid reverses_transaction_id FK "partial unique self-ref"
        string transaction_type "opening_balance|simulated_credit|internal_transfer|simulated_payout|reversal"
        string status "pending | authorized | executed | rejected | failed"
        bigint amount_minor "> 0"
        char3 currency "INR"
        string initiated_by
        timestamptz created_at
        timestamptz executed_at
    }

    LEDGER_ENTRIES {
        uuid id PK
        uuid transaction_id FK
        uuid account_id FK
        smallint entry_index "1 | 2"
        string entry_type "debit | credit"
        bigint amount_minor "> 0"
        char3 currency "INR"
        timestamptz created_at
    }

    AUDIT_EVENTS {
        uuid id PK
        bigint seq UK ">= 1"
        char64 prev_hash
        char64 event_hash UK
        string event_type
        string outcome "allowed | denied | error | info"
        string actor_type
        string actor_id
        string correlation_id
        uuid account_id FK "nullable indexed"
        uuid transaction_id FK "nullable indexed"
        uuid payment_id FK "nullable indexed ON DELETE RESTRICT"
        uuid attempt_id
        jsonb details "supplementary metadata"
        timestamptz created_at
    }

    BENEFICIARIES ||--o{ INVOICES : "is payee of"
    BENEFICIARIES ||--o{ PAYMENTS : "is proposed payee of"
    INVOICES ||--o{ PAYMENTS : "is settled by"
    ACCOUNTS ||--o{ PAYMENTS : "funds (operating)"
    TRANSACTIONS ||--o| PAYMENTS : "executes"
    ACCOUNTS ||--o{ TRANSACTIONS : "source_account"
    ACCOUNTS ||--o{ TRANSACTIONS : "destination_account"
    TRANSACTIONS ||--o| TRANSACTIONS : "reverses"
    TRANSACTIONS ||--o{ LEDGER_ENTRIES : "posts 2 balanced entries"
    ACCOUNTS ||--o{ LEDGER_ENTRIES : "records postings"
    ACCOUNTS ||--o{ AUDIT_EVENTS : "account context"
    TRANSACTIONS ||--o{ AUDIT_EVENTS : "transaction context"
    PAYMENTS ||--o{ AUDIT_EVENTS : "payment audit trail"
    AUDIT_EVENTS ||--o{ PAYMENTS : "gateway decision audit"
```

---

## 7. Database-Level Double-Entry & Append-Only Enforcement (Issue 3)

*(Conceptual strategy only; no SQL trigger DDL is implemented in this design task.)*

### 7.1 Why PostgreSQL Deferred Constraint Triggers Are Appropriate — And How Stale `NEW` Row Images Are Avoided
1. **Why single-row checks fail:** PostgreSQL `CHECK` constraints inspect one row in one table and cannot verify across rows/tables that an `executed` `Transaction` has two matching `LedgerEntry` rows or that `SUM(debits) == SUM(credits)`.
2. **Why immediate triggers fail:** Inside a multi-statement transaction, the Bank Service inserts a `Transaction` in `pending`, transitions it to `authorized`, inserts two `LedgerEntry` rows, updates two `Account.balance_minor` projections, and transitions `Transaction` to `executed`. An immediate row/statement trigger would reject valid intermediate states before the balancing postings and final status transition run.
3. **Critical PostgreSQL Deferred Trigger Rule (Re-Read Persisted Row at `COMMIT`):**
   - In PostgreSQL, a `CONSTRAINT TRIGGER ... AFTER INSERT OR UPDATE ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED` captures the triggering row's `NEW` record *when that DML statement executes*, then queues the event until `COMMIT`.
   - Consider one database transaction that: (a) inserts `Transaction` with `status = 'pending'` (queues event #1 with `NEW.status = 'pending'`), (b) updates it to `'authorized'` (queues event #2 with `NEW.status = 'authorized'`), (c) inserts 2 `LedgerEntry` rows and updates `Account` balances, and (d) updates `Transaction` to `'executed'` (queues event #3 with `NEW.status = 'executed'`).
   - If the trigger inspected the historical `NEW` snapshot from event #1 (`'pending'`) or #2 (`'authorized'`), it would **falsely reject** a valid execution because 2 ledger entries now exist for what appears to event #1 as a `'pending'` row. The exact same pitfall happens if an `Account` is created at `balance_minor = 0` (`INSERT` event) and updated to `100_000` (`UPDATE` event) in the same database transaction!
   - **Mandatory Solution:** Every deferred constraint trigger function **MUST NOT** treat `NEW` (other than its primary/foreign-key identifier `NEW.id`, `NEW.transaction_id`, `NEW.account_id`) as the authoritative final state. Instead, at `COMMIT`, the trigger function **re-reads the current persisted row** from `transactions`, `accounts`, and `ledger_entries` using the primary/foreign key and validates only those final live database values.
   - **Why Multiple Queued Events Remain Safe & Idempotent:** Because all queued events for the same row re-read the exact same final persisted database state at `COMMIT` and perform purely read-only invariant assertions, every queued event evaluates the identical final predicate—succeeding uniformly when the committed state is valid and aborting `COMMIT` atomically if any invariant fails.
   - Because `finguard_bank_runtime` lacks `TRIGGER` privilege and table ownership, runtime code cannot disable or skip deferred constraint triggers (`SET CONSTRAINTS ... IMMEDIATE` can only tighten, never bypass, commit-time checks).

### 7.2 Trigger Attachment Matrix (Tables, Timing, and Operations)

| Target Table | Trigger Type, Granularity & Timing | Activating Operations | Purpose & Key Re-Read Target |
|---|---|---|---|
| `transactions` | **Deferred Constraint Trigger** (`AFTER ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED`) | `INSERT`, `UPDATE OF status, amount_minor, currency, source_account_id, destination_account_id` | Re-reads final `transactions` row by `NEW.id` + `ledger_entries` by `transaction_id`: final `executed` row must have **exact `COUNT(*) = 2`** balanced postings matching transaction semantics; non-`executed` row must have `0` postings. |
| `ledger_entries` | **Deferred Constraint Trigger** (`AFTER ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED`) | `INSERT` | Re-reads final `transactions` row by `NEW.transaction_id`, all `ledger_entries` for `NEW.transaction_id`, and final `accounts` row by `NEW.account_id`: verifies parent ends `executed`, `COUNT(*) = 2`, balanced postings, and **`accounts.balance_minor == ledger-derived balance`** (Path 2). |
| `accounts` | **Deferred Constraint Trigger** (`AFTER ... FOR EACH ROW DEFERRABLE INITIALLY DEFERRED`) | `INSERT`, `UPDATE OF balance_minor, account_type, normal_balance` | Re-reads final `accounts` row by `NEW.id` and `ledger_entries` by `account_id`: enforces **`accounts.balance_minor == ledger-derived balance`** (`>= 0`) so no account starts with or mutates to an unexplained balance (Path 1). |
| `ledger_entries` | **Immediate Row Trigger** (`BEFORE UPDATE OR DELETE FOR EACH ROW`) | `UPDATE`, `DELETE` | Unconditionally raises exception on any row update/delete to enforce strict append-only immutability (defense-in-depth alongside `REVOKE`). |
| `ledger_entries` | **Immediate Statement Trigger** (`BEFORE TRUNCATE FOR EACH STATEMENT`) | `TRUNCATE` | Unconditionally blocks table truncation (PostgreSQL `TRUNCATE` fires statement-level triggers only, never `FOR EACH ROW`). |
| `audit_events` | **Immediate Row + Statement Triggers** (`BEFORE UPDATE OR DELETE FOR EACH ROW`; `BEFORE TRUNCATE FOR EACH STATEMENT`) | `UPDATE`, `DELETE`, `TRUNCATE` | Unconditionally rejects any row mutation, deletion, or truncation to protect hash-chain immutability. |
| `transactions` | **Immediate Row + Statement Triggers** (`BEFORE UPDATE OR DELETE FOR EACH ROW`; `BEFORE TRUNCATE FOR EACH STATEMENT`) | `UPDATE`, `DELETE`, `TRUNCATE` | Forbids `DELETE`/`TRUNCATE`; freezes immutable payload columns; enforces legal `Transaction` status transitions (`executed` and `rejected` terminal); checks reversal invariants on insert. |
| `payments` / `invoices` / `beneficiaries` | **Immediate Row + Statement Triggers** (`BEFORE UPDATE OR DELETE FOR EACH ROW`; `BEFORE TRUNCATE FOR EACH STATEMENT`) | `UPDATE`, `DELETE`, `TRUNCATE` | Forbids `DELETE`/`TRUNCATE`; reinforces column-level grants by blocking immutable payload/bank/financial mutations; validates legal `Payment` and `Invoice` status transitions. |

### 7.3 Dual-Path Account Balance Reconciliation
An `accounts`-only trigger is insufficient because buggy code could insert `LedgerEntry` rows (with an `executed` `Transaction`) without updating `accounts.balance_minor`—leaving `accounts` never touched and an `accounts`-only trigger never fired. Conversely, a `ledger_entries`-only trigger is insufficient if buggy code inserts an `Account` with a non-zero initial balance or mutates `balance_minor` directly without inserting `LedgerEntry` rows. FinGuard enforces **two complementary deferred paths**:

1. **Path 1 — `Account` Changes (`accounts` Deferred Constraint Trigger):**
   - Fires on `Account` `INSERT` or `UPDATE OF balance_minor, account_type, normal_balance`.
   - Re-reads the current persisted `Account` row (`acct_curr`) by `NEW.id` (never trusting stale `NEW` from earlier updates in the same DB transaction).
   - Computes `ledger_derived_balance` from `ledger_entries WHERE account_id = acct_curr.id`:
     - If `acct_curr.normal_balance = 'credit'`: `COALESCE(SUM(credits), 0) - COALESCE(SUM(debits), 0)`.
     - If `acct_curr.normal_balance = 'debit'`: `COALESCE(SUM(debits), 0) - COALESCE(SUM(credits), 0)`.
   - Enforces at `COMMIT`: `acct_curr.balance_minor == ledger_derived_balance` (and `>= 0`).
2. **Path 2 — `LedgerEntry` Changes (`ledger_entries` Deferred Constraint Trigger):**
   - Fires on `LedgerEntry` `INSERT`.
   - Identifies `NEW.account_id`, re-reads the final persisted `Account` row (`acct_curr`) by `NEW.account_id` at `COMMIT` (accounting for the fact that `accounts.balance_minor` may be updated *after* `ledger_entries` insertion in the same DB transaction), computes `ledger_derived_balance` from all final `ledger_entries` for `NEW.account_id`, and enforces `acct_curr.balance_minor == ledger_derived_balance`.
3. **Why Append-Only Row & Statement Triggers on `ledger_entries` Remain Essential:**
   - Reconciliation assumes historical `ledger_entries` are immutable truth. Row-level `BEFORE UPDATE OR DELETE FOR EACH ROW` triggers stop individual/batch entry tampering, while statement-level `BEFORE TRUNCATE FOR EACH STATEMENT` triggers stop whole-table wiping (`TRUNCATE` bypasses `FOR EACH ROW` triggers in PostgreSQL).

### 7.4 Addressing All Ten Integrity Guarantees & Failure Cases

**Critical Constraint Distinction (`entry_index` vs. Deferred Count Check):**
Stage 1 `LedgerEntry` defines `CHECK (entry_index IN (1, 2))` and `UNIQUE (transaction_id, entry_index)`. Those row-level/index constraints enforce only an **upper bound** (at most two legs, numbered 1 and 2) and cannot stop an `executed` transaction from committing with **0** or **1** ledger entry! Therefore, PostgreSQL **deferred constraint triggers** (`DEFERRABLE INITIALLY DEFERRED`) are mandatory at `COMMIT` to enforce the exact `COUNT(*) = 2` lower and upper bound.

1. **Final transaction state & semantic pairing at commit:** Using `NEW.id`, the deferred trigger on `transactions` re-reads the **final persisted** `tx_curr` row. When `tx_curr.status = 'executed'`, it queries `ledger_entries WHERE transaction_id = tx_curr.id` and asserts:
   - **Exact entry count:** `COUNT(*) = 2` (blocking both `0`-entry and `1`-entry partial postings),
   - **Both directions present:** `COUNT(*) FILTER (WHERE entry_type = 'debit') = 1` and `COUNT(*) FILTER (WHERE entry_type = 'credit') = 1`,
   - **Equal debit/credit amounts matching transaction:** `SUM(CASE WHEN entry_type = 'debit' THEN amount_minor ELSE 0 END) = tx_curr.amount_minor` and `SUM(CASE WHEN entry_type = 'credit' THEN amount_minor ELSE 0 END) = tx_curr.amount_minor`,
   - **Currency consistency:** Both entries have `currency = tx_curr.currency` (`'INR'`),
   - **Account & direction matching:** Entry `1` is `DEBIT` on `tx_curr.source_account_id` and Entry `2` is `CREDIT` on `tx_curr.destination_account_id`,
   - **Transaction-type account semantics:** Referenced accounts (re-read live) are non-closed, share `tx_curr.currency`, and obey category pairing (`opening_balance`/`simulated_credit`: `clearing` -> `treasury|operating`; `internal_transfer`: `credit`-normal -> `credit`-normal; `simulated_payout`: `operating` -> `clearing`; `reversal`: swapped accounts and matching amount/currency vs. `original` transaction).
2. **Failure Cases 1, 3, & Partial Entries — Transaction inserted or updated to `executed` with `0` or `1` ledger entry:** Because the deferred constraint trigger attaches directly to `transactions` (`AFTER INSERT OR UPDATE`) and re-reads `tx_curr`, committing a row ending in `status = 'executed'` with `0` or `1` row in `ledger_entries` fails `COUNT(*) = 2` at `COMMIT` and rolls back the entire transaction. Conversely, if `tx_curr.status <> 'executed'`, the trigger asserts `COUNT(*) = 0` so non-executed transactions (`pending`, `authorized`, `rejected`, `failed`) cannot hold stray postings.
3. **Failure Case 2 — Ledger entries inserted without a valid transaction:** `FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE RESTRICT` blocks nonexistent IDs immediately, and the deferred trigger on `ledger_entries` re-reads `tx_curr` at `COMMIT` and rejects any entry whose parent transaction does not end in `status = 'executed'`.
4. **Failure Case 4 — Ledger entries inserted *after* transaction status changes:**
   - First, `CHECK (entry_index IN (1, 2))` plus `UNIQUE (transaction_id, entry_index)` guarantees that once an `executed` transaction commits with entries `1` and `2`, no 3rd row can ever be inserted.
   - Second, an immediate `BEFORE INSERT` check on `ledger_entries` blocks inserting into any `transactions` row that was *already* `executed` with existing entries (or committed in `executed` status in a prior transaction), and `executed` is terminal on `transactions`.
5. **Failure Case 5 — Attempts to modify, delete, or truncate existing ledger entries:** Blocked at three layers: (a) PostgreSQL role privileges (`finguard_bank_runtime` lacks `UPDATE`, `DELETE`, `TRUNCATE` on `ledger_entries` and `audit_events`), (b) row-level `BEFORE UPDATE OR DELETE FOR EACH ROW` triggers, and (c) statement-level `BEFORE TRUNCATE FOR EACH STATEMENT` triggers.
6. **How append-only enforcement interacts with execution, failures, & concurrency:**
   - Execution never edits or deletes `ledger_entries`; it only **inserts** new postings while advancing `Transaction` (`pending -> authorized -> executed`), updating `Account.balance_minor`, and settling `Payment`/`Invoice`.
   - Under PostgreSQL `READ COMMITTED`, the Bank Service locks `Payment`, `Invoice`, and involved `Account` rows (`SELECT ... FOR UPDATE` in ascending `id` order) to serialize concurrent balance reads and mutations without deadlocks.
   - **Execution failure persistence:** If any execution invariant fails inside Transaction 1, **Transaction 1 rolls back completely** (leaving zero `LedgerEntry` rows and zero balance changes); the Bank Service then records `Payment.status = 'failed'` (and optionally a `Transaction(status='failed', executed_at=NULL)` with zero ledger entries) and an `AuditEvent` in a **separate Transaction 2** (see [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md) Section 7.2).

### 7.5 Column-Level Runtime Privileges: Exact Sequence & Verification

#### Problem in Stage 1 `infra/db/grants.sql`
Stage 1 `infra/db/grants.sql` (lines 50–55) currently grants **table-wide `UPDATE`**:
`GRANT UPDATE ON TABLE public.accounts TO finguard_bank_runtime;` and `GRANT UPDATE ON TABLE public.transactions TO finguard_bank_runtime;`.
In PostgreSQL, **merely adding a column-level `GRANT UPDATE (col1, ...)` does NOT remove an existing table-level `UPDATE` grant**—`finguard_bank_runtime` would still retain table-wide permission to overwrite `accounts.account_type` or `transactions.amount_minor`!

#### Required Stage 2 Privilege Sequence (Future Migration & `grants.sql` — Not Applied Now)
1. **Explicitly REVOKE existing table-level `UPDATE` privileges** from `finguard_bank_runtime` (`REVOKE UPDATE ON TABLE public.accounts FROM finguard_bank_runtime; REVOKE UPDATE ON TABLE public.transactions FROM finguard_bank_runtime;`, and never grant table-level `UPDATE` on `beneficiaries`, `invoices`, `payments`, `ledger_entries`, or `audit_events`).
2. **Apply column-level `GRANT UPDATE (col1, ...)` ONLY to approved mutable columns** (no additional mutable columns permitted):

| Table | Approved Mutable `UPDATE` Columns | Immutable Columns Blocked at SQL Grant Layer |
|---|---|---|
| `accounts` | `(balance_minor, status, updated_at)` | `id`, `account_number`, `owner_name`, `account_type`, `normal_balance`, `currency`, `created_at` |
| `transactions` | `(status, current_attempt_id, executed_at)` | `id`, `reference_code`, `idempotency_key`, `source_account_id`, `destination_account_id`, `reverses_transaction_id`, `transaction_type`, `amount_minor`, `currency`, `description`, `initiated_by`, `created_at` |
| `beneficiaries` *(Stage 2)* | `(status, is_allowlisted, updated_at)` | `id`, `beneficiary_code`, `legal_name`, `display_name`, `bank_name`, `bank_account_number`, `routing_code`, `currency`, `created_by`, `created_at` |
| `invoices` *(Stage 2)* | `(status, updated_at)` | `id`, `invoice_number`, `beneficiary_id`, `amount_minor`, `currency`, `issued_date`, `due_date`, `description`, `raw_source_text`, `created_by`, `created_at` |
| `payments` *(Stage 2)* | `(status, rejection_reason, failure_reason, cancellation_reason, gateway_decision_audit_id, approval_id, transaction_id, updated_at, executed_at, reversed_at)` | `id`, `payment_reference`, `idempotency_key`, `invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`, `proposed_by_type`, `proposed_by_id`, `purpose`, `created_at` |
| `ledger_entries`, `audit_events` | **None (`SELECT, INSERT` only)** | All columns (`REVOKE UPDATE, DELETE, TRUNCATE`) |

3. **Keep `DELETE` and `TRUNCATE` denied** across all tables.
4. **Preserve `infra/db/default_privileges.sql` & Apply Explicit Column Grants in Migrations:** PostgreSQL `ALTER DEFAULT PRIVILEGES` syntax supports only table-level DML (`SELECT, INSERT` on tables created by `finguard_migrator`) and **cannot express column-level `UPDATE` grants**. Consequently, every Alembic migration creating or hardening a mutable table MUST explicitly issue `REVOKE UPDATE ON TABLE ...` (where present) followed by column-level `GRANT UPDATE (col1, ...)` for its permitted columns only.
5. **Keep Grants, Migrations, and Tests Aligned:** `infra/db/grants.sql`, Alembic migrations (`0002`+), and PostgreSQL database-security tests (`services/bank/tests/db_security/test_roles.py`) must remain synchronized so a fresh `alembic upgrade head` or re-running `init_roles.sh` + `grants.sql` yields identical effective privileges.

#### How Grants, Startup Guard, Triggers, and Stage 2 Tests Work Together
- **Grants + Triggers Synergy (Mandatory `payments` Transition & `accounts.balance_minor` Triggers):**
  - Column-level `GRANT UPDATE (...)` prevents `finguard_bank_runtime` from editing immutable columns (`InsufficientPrivilege`), **but grants cannot enforce valid state-machine sequences or cross-table accounting invariants**. Therefore:
    - The `BEFORE UPDATE FOR EACH ROW` **`payments` state-transition trigger remains mandatory** so `payments.status` cannot illegally skip states (e.g., jumping directly to `executed` without gateway/approval prerequisites).
    - The **deferred `accounts.balance_minor` constraint trigger remains mandatory** (dual-path check across `accounts` and `ledger_entries`) to verify at `COMMIT` that `accounts.balance_minor == ledger-derived balance`.
- **Stage 1 Compatibility Note (`db_security.py` & `test_roles.py`):** In PostgreSQL, revoking table-level `UPDATE` removes `UPDATE` from `information_schema.role_table_grants` while column-level `UPDATE` appears in `information_schema.column_privileges`. Stage 1 `test_roles.py` (lines 59–60 & 296) currently expects table-level `GRANT UPDATE` on `accounts` and `transactions`. Under approved Decision #2, Stage 2 implementation will update `grants.sql`, migration `0002`, and `test_roles.py` together.
- **Required Stage 2 Verification & Catalog Tests:** Database-security tests must query PostgreSQL catalogs (`information_schema.role_table_grants` and `information_schema.column_privileges` / `has_column_privilege`) **and** execute live SQL probes as `finguard_bank_runtime`:
  1. **Catalog unexpected-`UPDATE` detection:** Assert zero table-wide `UPDATE` privileges on any table (`role_table_grants`) and assert the exact set of updatable columns in `column_privileges` matches the approved allowlist (failing immediately if any unexpected `UPDATE` privilege appears on an immutable column or table).
  2. Approved mutable columns *can* be updated (respecting trigger invariants).
  3. Immutable financial/payload/bank columns (`beneficiaries.bank_account_number`, `invoices.amount_minor`, `payments.beneficiary_id`, `transactions.amount_minor`, `accounts.account_type`, etc.) fail with `InsufficientPrivilege`.
  4. `DELETE` and `TRUNCATE` remain rejected across all tables.
  5. `ledger_entries` and `audit_events` accept zero `UPDATE`, `DELETE`, or `TRUNCATE` privileges.

---

## 8. Full-Reversal-Only Model (Issue 4)

FinGuard supports **full reversals only** in Stage 2+ (partial reversals are explicitly out of scope).

### 8.1 Rules & Invariants
1. **Eligibility:** Only an `executed` non-reversal transaction (`original.status = 'executed'` AND `original.transaction_type <> 'reversal'` AND, by policy, `original.transaction_type <> 'opening_balance'`) may be reversed.
2. **New Transaction Row:** A reversal inserts a **new** `Transaction` with `transaction_type = 'reversal'` and `reverses_transaction_id = original.id` (`<> id`). Original `Transaction` and `LedgerEntry` rows remain untouched.
3. **Exact Mirroring:**
   - `reversal.amount_minor == original.amount_minor`
   - `reversal.currency == original.currency`
   - `reversal.source_account_id == original.destination_account_id`
   - `reversal.destination_account_id == original.source_account_id`
   - Reversal `LedgerEntry` rows post `DEBIT` to `original.destination_account_id` and `CREDIT` to `original.source_account_id`, swapping the original debit and credit directions.
4. **Database-Enforced Uniqueness & Relationship:**
   - `reverses_transaction_id` has a self-referential FK `REFERENCES transactions(id) ON DELETE RESTRICT`.
   - **Partial Unique Index (Approved Decision #3 — Replaces Stage 1 Unconditional `unique=True`):** Stage 1 `Transaction.reverses_transaction_id` currently defines unconditional `unique=True` (`services/bank/app/models/transaction.py` line 139, tested in `test_models.py` line 669), which would permanently block a valid retry if an earlier reversal attempt ended `rejected` or `failed`. Replacing unconditional `unique=True` in Stage 2 (`transaction.py`, `test_models.py`, and migration `0002`) with a **partial unique index** `WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` guarantees at most **one** active (`pending`/`authorized`) or committed (`executed`) reversal per original transaction while releasing the slot cleanly after `rejected` or `failed` attempts.
   - A PostgreSQL `BEFORE INSERT` / deferred trigger on `transactions` enforces that when `reverses_transaction_id IS NOT NULL`, the target `original` row exists with `status = 'executed'`, `transaction_type <> 'reversal'` (and `<> 'opening_balance'`), equal `amount_minor`/`currency`, and swapped `source_account_id`/`destination_account_id`.
5. **Independent Double-Entry Validation:** Every executed reversal passes the exact same deferred constraint triggers as any other executed transaction (`COUNT(*) = 2`, balanced debits/credits, reconciled `balance_minor >= 0`).
6. **Reversal Idempotency & Retry Behavior:**
   - **Idempotent Replay:** Every reversal request supplies an `idempotency_key` (`UNIQUE` on `transactions.idempotency_key`). Replaying the exact same `idempotency_key` (with Stage 4 `request_fingerprint` verification) returns the existing reversal record without creating duplicate rows or postings.
   - **Concurrent Different-Key Protection:** Two concurrent reversal requests for the same original transaction using different `idempotency_key`s race safely on the partial unique index (`status IN ('pending', 'authorized', 'executed')`) plus row locking on `original`; only one can succeed.
   - **Retry After `failed` / `rejected`:** If a reversal attempt terminates `failed` (zero ledger entries) or `rejected`, it leaves the active partial unique index free so a subsequent valid request (with a fresh `idempotency_key`) can attempt reversal; Stage 4 recovery retries on transient faults rotate `current_attempt_id` only while non-terminal.
7. **Balance & State Effects:**
   - Reversing a `simulated_payout` (`OP -> CL`) debits `clearing` (`+`) and credits `operating` (`+`), returning both to pre-payout balances.
   - Reversing an `internal_transfer` or `simulated_credit` debits the prior recipient (`-`) and credits the prior sender; if the recipient has already spent the funds (`balance_minor - amount_minor < 0`), `ck_accounts_balance_non_negative` blocks execution.
   - **Payment & Invoice Lifecycle on Reversal:** When an `executed` `Payment`'s transaction is reversed, the `Payment` transitions `executed -> reversed` (with `reversed_at` set) and its linked `Invoice` transitions atomically from `paid -> open` (never setting a stored `overdue` status; overdue eligibility is computed dynamically from `due_date`). Original `Transaction` remains `executed`.
8. **Failure & Uncertain-Commit Behavior:** If reversal execution fails inside Transaction 1, Transaction 1 rolls back atomically so original postings, `Invoice.status = 'paid'`, and `Payment.status = 'executed'` remain intact; a **separate Transaction 2** records the failure (`AuditEvent(outcome='error')` and, if persisted, a `failed` reversal `Transaction` with `executed_at = NULL` and `0` `LedgerEntry` rows, releasing the partial unique index slot). Before recording failure on an uncertain commit outcome, recovery must re-read persisted DB state to confirm Transaction 1 did not already commit as `executed`.
9. **Stage Separation:** Reversal schema invariants, partial unique index, and triggers are established in Stage 2; runtime reversal HTTP endpoints and execution remain unavailable until **Stage 4**.

---

## 9. Financial-Invariant Enforcement Matrix

| Invariant | Python (Domain / API / Pydantic) | PostgreSQL (Schema / Constraints / Triggers / Grants) | Explanation |
|---|---|---|---|
| **Currency is `INR` only** | `Money` & Pydantic validate `currency == "INR"` (`SUPPORTED_CURRENCIES`). | `CHAR(3)` + `CHECK (currency = 'INR')` on `accounts`, `invoices`, `payments`, `transactions`, `ledger_entries`. | Prevents silent currency mismatches or unsupported currencies in Stage 2. |
| **Exact integer minor units (no floats)** | `Money` rejects `float`/`bool`; uses `int` paise. | `BIGINT` columns for `amount_minor` and `balance_minor`. | Eliminates floating-point rounding drift. |
| **Positive transaction/ledger/invoice/payment amounts** | Pydantic & `Money` assert `amount_minor > 0`. | `CHECK (amount_minor > 0)` on `invoices`, `payments`, `transactions`, `ledger_entries`. | Blocks zero-value or negative-amount forgery. |
| **Non-negative account balances** | Execution service verifies sufficient balance before debiting. | `CHECK (balance_minor >= 0)` on `accounts`. | Prevents overdrafts or negative clearing reserves even under concurrent load. |
| **Account type matches normal balance** | `ACCOUNT_TYPE_NORMAL_BALANCE` mapping enforced on construction. | `CHECK` constraint pairing `operating`/`treasury -> credit` and `clearing -> debit`. | Guarantees uniform sign semantics across books. |
| **No self-transfer transactions** | Domain validation rejects `source == destination`. | `CHECK (source_account_id <> destination_account_id)` on `transactions`. | Every transfer moves funds between two distinct accounts. |
| **Atomic double-entry balance (`executed` tx)** | Execution engine transitions `Transaction` (`pending -> authorized -> executed`) with 1 debit + 1 credit entry inside one DB commit. | `DEFERRABLE INITIALLY DEFERRED` triggers on `transactions` and `ledger_entries` (re-reading final persisted rows by PK) enforcing exact `COUNT(*) = 2`, `1 debit + 1 credit`, `SUM(debits)=SUM(credits)=tx.amount_minor`, currency/account/type semantics, and `0` entries when `status <> 'executed'`. | Blocks uncommitted/half-posted transactions, `1`-entry partial posts, `0`-entry `executed` commits, and stale historical `NEW` image checks. |
| **No unexplained account balances** | Seed/account creation initializes `balance_minor = 0`; updates happen only with postings. | Dual-path deferred triggers (`accounts` Path 1 + `ledger_entries` Path 2, re-reading final persisted `Account` & ledger totals) assert `accounts.balance_minor == ledger-derived balance`. | Blocks direct balance fabrication and prevents `ledger_entries` inserts from leaving stale projections. |
| **Append-only `ledger_entries` & `audit_events`** | No repository/service update or delete methods exist. | `REVOKE UPDATE, DELETE, TRUNCATE` from `finguard_bank_runtime` + row-level `BEFORE UPDATE OR DELETE FOR EACH ROW` + statement-level `BEFORE TRUNCATE FOR EACH STATEMENT` triggers + startup `verify_runtime_database_privileges()`. | Ensures accounting & security history cannot be altered, deleted, or truncated by runtime code. |
| **Audit hash-chain integrity, payment linkage & concurrency** | `compute_audit_event_hash()` canonical SHA-256 over immutable fields including nullable `payment_id` and `details`. | `seq >= 1 UNIQUE`, `CHAR(64)` checks, `event_hash UNIQUE`, nullable `payment_id` FK (`REFERENCES payments(id) ON DELETE RESTRICT`, indexed), serialized via `pg_advisory_xact_lock(...)`. | Provides tamper-evident linear audit log and fast relational payment-audit queries across concurrent requests. |
| **Immutable business payloads & bank coordinates** | Update schemas omit immutable columns (`beneficiaries` bank details, `invoices` amount/payee, `payments` amount/payee/invoice, `transactions` payload). | Explicit `REVOKE` of table-level `UPDATE` followed by explicit migration column-level `GRANT UPDATE (...)` on mutable columns only (keeping `grants.sql`/migrations/catalog tests aligned) + mandatory `BEFORE UPDATE` triggers (`payments` state transitions, immutable column blocking). | Prevents post-proposal or post-approval parameter tampering (TOCTOU) and illegal state jumps at both SQL grant and trigger layers. |
| **Full reversal integrity & at-most-once reversal** | Reversal builder copies `amount_minor`/`currency`, swaps accounts/legs, verifies `original.status == 'executed'`. | Self-FK `ON DELETE RESTRICT`, partial unique index (`WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending','authorized','executed')`), `CHECK` on type/self-reversal, trigger checking original `executed` status, swapped accounts, and matching amount/currency. | Guarantees at most one active/successful reversal per original transaction while allowing retry after `rejected`/`failed`. |
| **One active/executed payment per invoice** | Proposal/gateway checks invoice `status == 'open'`. | Partial unique index `uq_payments_active_invoice` on `payments(invoice_id) WHERE status IN ('proposed','gateway_approved','approved','executed')`. | Prevents double-paying an invoice while allowing retries after `rejected`/`failed`/`cancelled`/`reversed`. |
| **No runtime financial execution in Stage 2** | Stage 2 API exposes no `/approve`, `/execute`, or `/reverse` HTTP routes and no bypass flags. | `Payment` status transition trigger rejects unapproved jumps straight to `executed` (when execution is later wired in Stage 4, requires `approved` + `approval_id`). | Eliminates development execution backdoors before Stages 3 & 4 exist. |
| **Agent Service isolation & route least privilege** | FastAPI auth dependency + permission matrix denies `agent_service` (`403`) on beneficiary/invoice/account writes, approvals, execution, reversals; route-to-permission test covers 100% routes. | Zero `finguard_agent` DB role exists (tested in `tests/db_security/test_roles.py`); Bank Service holds exclusive DB credentials. | Prevents untrusted AI layer from bypassing API or tampering with beneficiaries/ledger. |

---

## 10. Approved Stage 2 Architectural Decisions

All eight Stage 2 design choices were reviewed and **explicitly approved** by the project owner:

| # | Decision | Approved Option | Reason | Security Implications | Implementation Implications | Changes Stage 1 Decision? | Approval Status |
|---|---|---|---|---|---|---|---|
| **1** | Dedicated `opening_balance` transaction type vs. reusing `simulated_credit` | **Dedicated `opening_balance` in `TransactionType`** | Cleanly isolates non-HTTP synthetic bootstrap capitalization from runtime deposits and forbids HTTP/reversal use of opening capital. | Prevents runtime credit/reversal paths from forging or reversing seed capital; strictly requires `initiated_by = 'system_seed'` + ledger reconciliation. | Adds `opening_balance` to `TransactionType` (`enums.py`), updates `ck_transactions_transaction_type_valid` (`transaction.py` + `0002`), and updates `test_models.py`. | **Yes** (extends Stage 1 enum/CHECK before `0002` migration) | **Approved** |
| **2** | Broad runtime `UPDATE` permissions vs. column-level grants | **Revoke table-level `UPDATE`, then apply column-level `GRANT UPDATE (...)` explicitly in migrations** (`accounts`, `transactions`, `beneficiaries`, `invoices`, `payments`) | PostgreSQL `ALTER DEFAULT PRIVILEGES` cannot express column-level grants; revoking table-level `UPDATE` first ensures true least privilege alongside mandatory `payments` transition and deferred `accounts.balance_minor` triggers. | Stops runtime mutations of immutable columns (`InsufficientPrivilege`), catches unexpected `UPDATE` grants via catalog tests, enforces legal `payments` transitions via trigger, and verifies `accounts.balance_minor == ledger-derived balance` at commit. | Stage 2 `grants.sql`, migrations (`0002`+), and `test_roles.py` stay aligned: `REVOKE` table `UPDATE`, explicit column `GRANT UPDATE`, catalog tests for unexpected `UPDATE`, plus mandatory triggers. | **Yes (Hardening)** on `accounts`/`transactions`; **Additive** for Stage 2 tables | **Approved** |
| **3** | Unconditional reversal uniqueness vs. partial unique index | **Partial unique index** on `transactions(reverses_transaction_id) WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed')` | Enforces at-most-one active or executed reversal while preventing a `rejected` or `failed` attempt from permanently locking out valid retries. | Concurrent or duplicate reversals still fail DB uniqueness; avoids denial-of-service on valid reversals after transient failure. | Replaces unconditional `unique=True` in `transaction.py` with partial unique `Index(...)`, updates `test_models.py` line 669, and creates it in `0002`. | **Yes** (refines Stage 1 `unique=True` in `transaction.py` & `test_models.py`) | **Approved** |
| **4** | Single `clearing` settlement account vs. separate inbound/outbound `clearing` accounts | **Single designated clearing account (`CL-SETTLE-001`)** initially | Deliberate initial simplification that satisfies `balance_minor >= 0` (`debit`-normal) cleanly without artificially pre-funding an outbound clearing account. | Clear auditability (`SUM(clearing) = SUM(treasury) + SUM(operating)`); payout checks protect reserve non-negativity. Multi-account clearing remains additive later. | Seeder initializes `CL-SETTLE-001` at `0` and uses it for opening capitalization, payout settlement, and payout reversals. | **No** (preserves Stage 1 `Account` model & [ARCHITECTURE.md](ARCHITECTURE.md) §7.2) | **Approved** |
| **5** | `payment_id` inside `audit_events.details` JSONB vs. nullable relational FK column | **Real nullable `payment_id` FK column on `audit_events`** (`REFERENCES payments(id) ON DELETE RESTRICT`, indexed, included in `compute_audit_event_hash()`) | Enforces referential integrity (`ON DELETE RESTRICT`), enables fast indexed payment-audit queries, and keeps `details` JSONB strictly for supplementary metadata. | `payment_id` is included in the tamper-evident canonical SHA-256 hash chain (`event_hash`) and cannot dangle on deleted rows. | Extends Stage 1 `AuditEvent` & `compute_audit_event_hash()` (`audit_event.py`), `test_models.py`, and migration `0002` with nullable indexed `payment_id` FK. | **Yes** (extends Stage 1 `audit_event.py` & `test_models.py` before `0002` migration) | **Approved** |
| **6** | Hashed opaque bearer tokens vs. HMAC JWTs | **Opaque bearer tokens (`secrets.token_urlsafe` >= 32 random bytes) verified via SHA-256 digests + `hmac.compare_digest`** | Zero JWT dependencies; supports multi-digest per-principal rotation, unique token per principal, server-side permissions only, and zero token logging. | Eliminates JWT library pitfalls, guarantees request content cannot escalate permissions, and includes automated `Authorization` header redaction tests. | Lightweight stdlib auth module (`services/bank/app/auth.py`) with `401` fail-closed verification, multi-digest rotation config, and header-redaction tests. | **No** (resolves open auth choice from [ARCHITECTURE.md](ARCHITECTURE.md) & [ADR 0001](adr/0001-two-service-trust-boundary.md)) | **Approved** |
| **7** | Admin-only beneficiary/invoice creation and `agent_service` ledger/audit read denial | **`POST/PATCH` on `beneficiaries` & `invoices` `admin`-only**; **`GET /ledger-entries` & `GET /audit-events` `403`-denied to `agent_service`** | Upholds strict least privilege and keeps the deterministic gateway as sole financial policy authority. | Minimizes prompt-injection blast radius and structurally separates setup (`admin`), proposals (`agent_service`/`operator`), and approval (`approver`). | Enforced via FastAPI permission dependencies and verified across all 5 principals in the Stage 2 route-to-permission test suite. | **No** (Stage 2 API design) | **Approved** |
| **8** | Acceptance of ADRs `0003`–`0006` and refreshing Stage 1 doc status banners | **ADRs `0003`–`0006` marked `Accepted`** (aligned with Decisions 1–7); **Stage 1 doc status banners refreshed** | All eight decisions are explicitly approved and reflected consistently across ADRs and architecture/security docs. | Documentation accurately reflects active Stage 1 DB controls (`finguard_db_owner`, `finguard_migrator`, `finguard_bank_runtime`) and approved Stage 2 invariants. | Doc-only status and consistency updates completed in `docs/` (`ADR 0003`–`0006`, [ARCHITECTURE.md](ARCHITECTURE.md), [DATABASE_SECURITY.md](DATABASE_SECURITY.md)). | **No** (metadata/status sync only) | **Approved** |
