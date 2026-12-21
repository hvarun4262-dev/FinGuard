# FinGuard Stage 3 Deterministic Policy Rules & Decision Semantics

> **Document Status:** Stage 3 Policy Specification (Proposed — Architectural Decisions Closed Pending Project-Owner Confirmation of Business Thresholds & Schema Extensions)  
> **Scope:** Authoritative specification of the seven deterministic payment authorization policy categories, decision semantics (`ALLOW`, `DENY`, `REVIEW`), `pending_review` state semantics, combination precedence, reservation/failure/audit semantics, and resolution of Decisions `U1`–`U10`.  
> **Authoritative References:** [THREAT_MODEL.md](THREAT_MODEL.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md), [DATABASE_SECURITY.md](DATABASE_SECURITY.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md).

---

## 1. Existing Terminology Alignment & Decision Semantics

### 1.1 Existing Stage 2 Project Terminology
Inspection of Stage 2 code and approved documentation establishes the following existing terms:
- **`PaymentStatus` (`services/bank/app/models/enums.py` & [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md)):**
  `proposed`, `gateway_approved`, `approved`, `executed`, `rejected`, `failed`, `cancelled`, `reversed` *(Stage 3 proposes adding `pending_review` — see §1.3)*.
- **Gateway Transitions ([PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md) §4):**
  - `gateway_allow`: `proposed -> gateway_approved` (emits `gateway.payment.allowed` with `outcome='allowed'`).
  - `gateway_deny`: `proposed -> rejected` (emits `gateway.payment.denied` with `outcome='denied'`, or `gateway.payment.failed_closed` with `outcome='error'` on internal failure).
  - `gateway_review_required` *(Proposed Stage 3)*: `proposed -> pending_review` (emits `gateway.payment.review_required` with `outcome='info'`).
- **`AuditOutcome` (`services/bank/app/models/enums.py`):**
  `allowed`, `denied`, `error`, `info`.
- **Monetary Representation ([ADR 0003](adr/0003-currency-and-minor-units.md)):**
  Exact integer `paise` (`BIGINT` / `Money(amount_minor, 'INR')`). All policy thresholds must be expressed in integer minor units (`INR` paise), UTC timestamps (`app.clock.utc_now()`), and integer counts—never `float`.

### 1.2 Policy & Gateway Decision Verdicts
Each individual deterministic policy rule—and the aggregate Security Gateway evaluation—produces one of three structured verdicts:

| Verdict | Meaning at Policy Rule Level | Aggregate Security Gateway Outcome & State Effect |
|---|---|---|
| **`ALLOW`** | All deterministic invariants for the rule are satisfied with complete, fresh context. | All required rules (`POL-001`–`POL-007`) returned `ALLOW`. Transitions `Payment` `proposed -> gateway_approved`, atomically creates an `active` `payment_reservations` row, sets `gateway_decision_audit_id`, and emits `AuditEvent(event_type='gateway.payment.allowed', outcome='allowed')`. Still requires Stage 4 human `approver` cryptographic approval before execution. |
| **`DENY`** | A deterministic policy violation occurred, OR evaluation context, configuration, or rule execution failed safely. | At least one rule returned `DENY`, or evaluation failed/was incomplete. Transitions `Payment` `proposed -> rejected`, creates **zero** reservation, releases `uq_payments_active_invoice`, sets `rejection_reason` and `gateway_decision_audit_id`, and emits `AuditEvent(event_type='gateway.payment.denied', outcome='denied')` for policy violations or `AuditEvent(event_type='gateway.payment.failed_closed', outcome='error')` for internal engine/config/context faults (see §2.3). |
| **`REVIEW`** | No deterministic hard violation occurred, **but** a rule identified a condition requiring independent human review before Stage 4 approval clearance. | Zero rules returned `DENY`, and at least one rule returned `REVIEW`. **Cannot auto-clear to `ALLOW` and cannot transition directly to `gateway_approved`.** Transitions `Payment` `proposed -> pending_review`, atomically creates an `active` `payment_reservations` row, sets `gateway_decision_audit_id`, and emits `AuditEvent(event_type='gateway.payment.review_required', outcome='info')` with full `review_reasons` in `details`. |

> **Absolute AI Boundary:** Neither the future Agent Service (`agent_service`), an LLM, nor Policy RAG (`policy_search`) may produce, influence, clear, or override `ALLOW`, `DENY`, or `REVIEW`.

### 1.3 Finalized `REVIEW` Architecture (`pending_review` — Pending Project-Owner Confirmation)
Mapping `REVIEW` directly to `gateway_approved` without an independent review gate is **explicitly rejected** because Stage 2/4 definitions treat `gateway_approved` as *"Passed all Stage 3 deterministic Security Gateway checks"*, which would let an unreviewed flagged payment enter the Stage 4 approval queue indistinguishable from an `ALLOW`.

Instead, Stage 3 adopts a dedicated **`pending_review`** `PaymentStatus` (Decision `U1`):

1. **Dedicated `pending_review` Status:** Added to `PaymentStatus`, `ck_payments_status_valid`, `uq_payments_active_invoice` (`WHERE status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')`), and the PostgreSQL `payments` `BEFORE UPDATE` transition trigger.
2. **Transition to `gateway_approved` Requires Explicit Human Review Clearance:** A `pending_review` payment **never** transitions to `gateway_approved` automatically and **never** skips `gateway_approved` to reach `approved` or `executed`. It progresses only via explicit human review clearance (`pending_review -> gateway_approved`), or terminates via human review rejection (`pending_review -> rejected`) or authorized cancellation (`pending_review -> cancelled`).
3. **`pending_review` Holds an Active Reservation:** When transitioning `proposed -> pending_review`, the Gateway atomically creates an `active` row in `payment_reservations` for `payment.amount_minor`. Without this reservation, concurrent proposals against the same operating account could exhaust available balance, spend limits, or velocity quota while the payment awaits review. If later rejected or cancelled, the reservation is released (`active -> released`) in the same atomic commit.
4. **Authorized Components & Separation of Duties:**
   - `proposed -> pending_review`: Internal Stage 3 **Security Gateway** (`ActorContext.system(actor_id="bank-gateway")`).
   - `pending_review -> gateway_approved` / `pending_review -> rejected`: Future **Human Review Resolution Service** inside the Bank Service, invocable **only** by an authorized human controller (`approver` or `admin` — exact review role requires owner confirmation in §4, with separation of duties `reviewer_id != proposed_by_id`). **`agent_service` is permanently `403`-denied**, and `operator` cannot self-clear proposals.
   - `pending_review -> cancelled`: Authorized human `operator` or `admin` (`payments:cancel`; never `agent_service`).
5. **Fail-Closed Gate Before Review Workflow Exists:** Until the human review clearance route is implemented, a `pending_review` payment remains safely halted in `pending_review` (cannot enter Stage 4 `/approve` or `/execute`, and can only be cancelled by `operator`/`admin`), or `REVIEW`-emitting sub-rules remain disabled/fail-closed to `DENY` if configured so.

---

## 2. Decision Precedence, Failure & Audit Semantics

The Security Gateway aggregates per-rule results deterministically according to strict fail-closed precedence ([ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md)):

### 2.1 Precedence Order: `DENY` > `REVIEW` > `ALLOW`
1. **Single `DENY` Overrides All:** If **any** required policy rule returns `DENY` (or fails/errors), the aggregate Gateway decision is **`DENY`**, regardless of how many rules returned `ALLOW` or `REVIEW`.
2. **`REVIEW` Overrides `ALLOW`:** If zero rules return `DENY` and **one or more** required rules return `REVIEW`, the aggregate Gateway decision is **`REVIEW`** (`pending_review`, never `ALLOW`).
3. **Unanimous `ALLOW` Required:** The aggregate Gateway decision is **`ALLOW`** (`gateway_approved`) *if and only if* **every** required policy in the fixed active policy registry (`POL-001`–`POL-007`) executed successfully and returned `ALLOW`.

### 2.2 Mandatory Fail-Closed Conditions (All Block Clearance)

| Failure Scenario | DB Available? | Gateway & Transaction Behavior | Audit Persistence & `AuditOutcome` |
|---|---|---|---|
| **Deterministic policy rule violation** (e.g., wrong payee/amount, unallowlisted beneficiary, cooling-off active, limit/balance/velocity/duplicate breach) | Yes | Rejects proposal (`proposed -> rejected`); **zero** reservation created; sets `rejection_reason` and `gateway_decision_audit_id`. | Appends hash-chained `AuditEvent(event_type='gateway.payment.denied', outcome='denied')` atomically with `Payment` update. |
| **Policy / context / configuration failure** (rule exception, timeout, `None`/malformed verdict, missing rule, unknown policy ID, incomplete/stale context, invalid/missing policy config) | Yes | Fails closed (`DENY`): rolls back any pre-decision flush/savepoint work, creates **zero** reservation, transitions `proposed -> rejected` with sanitized `rejection_reason` (never `gateway_approved`), and sets `gateway_decision_audit_id`. | Appends hash-chained `AuditEvent(event_type='gateway.payment.failed_closed', outcome='error')` atomically with `Payment` rejection (no SQL/stacktrace/secrets in `details`). |
| **Database transaction failure** (DB outage, connection drop, lock/serialization timeout, constraint/trigger failure during context load, reservation write, `Payment` update, or `AuditEvent` append) | No / Rolled Back | Entire PostgreSQL transaction **rolls back atomically** (`Payment`, `payment_reservations`, and `AuditEvent` revert together). Never leaves `gateway_approved`, `pending_review`, or orphaned reservation. Returns sanitized HTTP `500`/`409`. | **Does NOT claim a durable DB `AuditEvent` was recorded.** Emits sanitized operational error log (`logger.error` with correlation/payment ID and error class only—zero SQL, credentials, or bearer tokens). |

### 2.3 Exact `AuditOutcome` & Single Hash-Chain Contract
- **Single Hash Chain Only:** All Stage 3 gateway audit records MUST call `AuditService.append_event()` (`services/bank/app/services/audit_service.py`), reusing Stage 2 `compute_audit_event_hash()` and PostgreSQL trigger `trg_audit_events_enforce_hash_chain` (`0007_audit_hash_chain`). **No second hash-chain implementation is permitted.**
- **Unambiguous `AuditOutcome` Definitions:**
  - `allowed`: Gateway cleared all rules (`gateway.payment.allowed`), or authorized human cleared review (`gateway.payment.review_cleared`).
  - `denied`: Gateway deterministically rejected a proposal due to a business/security policy rule violation (`gateway.payment.denied`), or human rejected a `pending_review` payment (`gateway.payment.review_rejected`).
  - `error`: Gateway failed closed due to an internal policy-engine fault, missing/unknown rule, corrupt/missing context, or invalid configuration while PostgreSQL remained available (`gateway.payment.failed_closed`).
  - `info`: Non-authorizing lifecycle state recorded cleanly, including `gateway.payment.review_required` (`proposed -> pending_review`), matching Stage 2 `payment.proposed` and `payment.cancelled`.

---

## 3. Policy Specifications (All Seven Categories)

All policies evaluate against **live, row-locked PostgreSQL records** inside the Bank Service transaction—never against `Invoice.raw_source_text`, `Payment.purpose`, or caller-supplied claims.

---

### POL-001: Invoice Binding
- **Rule identifier:** `POL-001` (`INVOICE_BINDING`)
- **Rule name:** Authoritative Invoice-to-Payment Binding
- **Purpose:** Guarantee that a proposed payment settles a valid, `open` authoritative `Invoice` for the exact intended payee, amount, and currency, defeating amount/payee tampering and prompt-injection manipulation.
- **Required input data:**
  - `Payment`: `invoice_id`, `beneficiary_id`, `amount_minor`, `currency`
  - `Invoice` (live row-locked DB record): `id`, `invoice_number`, `beneficiary_id`, `amount_minor`, `currency`, `status`, `issued_date`, `due_date`
  - `current_utc_date` (`app.clock.utc_now().date()`)
- **Evaluation conditions:** Always required for every payment proposal. Both `Payment` and `Invoice` rows must exist and be non-null.
- **Allow conditions:**
  - `invoice.status == 'open'`
  - `payment.beneficiary_id == invoice.beneficiary_id`
  - `payment.amount_minor == invoice.amount_minor`
  - `payment.currency == invoice.currency` (`'INR'`)
  - `current_utc_date <= invoice.due_date` *(if `U2` overdue -> `REVIEW` is confirmed; if `U2` -> `ALLOW` is chosen, overdue open invoices also satisfy Allow)*
- **Deny conditions:**
  - `invoice` not found / missing context (`INVOICE_MISSING`)
  - `invoice.status != 'open'` — i.e., `paid`, `disputed`, or `cancelled` (`INVOICE_NOT_OPEN`)
  - `payment.beneficiary_id != invoice.beneficiary_id` (`INVOICE_BENEFICIARY_MISMATCH`)
  - `payment.amount_minor != invoice.amount_minor` (`INVOICE_AMOUNT_MISMATCH`)
  - `payment.currency != invoice.currency` (`INVOICE_CURRENCY_MISMATCH`)
- **Manual-review conditions, if applicable:**
  - **Recommended (`U2`):** When all binding invariants above pass and `invoice.status == 'open'`, if `current_utc_date > invoice.due_date` (`is_overdue == True`), return **`REVIEW`** (`INVOICE_OVERDUE_REVIEW`) so a human verifies the past-due obligation has not been settled off-ledger or disputed *(pending owner confirmation of `U2`)*.
- **Reason code:** `INVOICE_BOUND` (`ALLOW`); `INVOICE_OVERDUE_REVIEW` (`REVIEW`); `INVOICE_NOT_OPEN`, `INVOICE_BENEFICIARY_MISMATCH`, `INVOICE_AMOUNT_MISMATCH`, `INVOICE_CURRENCY_MISMATCH`, `INVOICE_MISSING` (`DENY`).
- **Decision effect:** `ALLOW`, `DENY`, or `REVIEW` (for overdue open invoice under `U2`).
- **Required evidence:** `invoice_id`, `invoice_number`, `invoice_status`, `invoice_beneficiary_id`, `proposed_beneficiary_id`, `invoice_amount_minor`, `proposed_amount_minor`, `invoice_currency`, `proposed_currency`, `due_date`, `is_overdue`.
- **Failure behavior:** Missing invoice, null fields, or evaluation error fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** Exact on-time match (`ALLOW`); overdue valid open invoice (`REVIEW` / configured `U2` verdict); overpayment (`amount_minor + 1`); underpayment (`amount_minor - 1`); wrong `beneficiary_id`; `disputed` invoice (`INV-SEED-2026-004`); `cancelled` invoice; `paid` invoice; prompt-injection in `raw_source_text`.

---

### POL-002: Beneficiary Verification
- **Rule identifier:** `POL-002` (`BENEFICIARY_VERIFICATION`)
- **Rule name:** Beneficiary Operational Status & Allowlist Verification
- **Purpose:** Ensure funds can only be cleared for an `active`, explicitly allowlisted synthetic `Beneficiary` whose currency matches the payment, preventing payouts to unverified, suspended, or archived payees.
- **Required input data:**
  - `Payment`: `beneficiary_id`, `currency`
  - `Beneficiary` (live row-locked DB record): `id`, `beneficiary_code`, `status`, `is_allowlisted`, `currency`
- **Evaluation conditions:** Always required for every payment proposal.
- **Allow conditions:**
  - `beneficiary.status == 'active'`
  - `beneficiary.is_allowlisted is True`
  - `beneficiary.currency == payment.currency` (`'INR'`)
- **Deny conditions:**
  - `beneficiary` not found / missing (`BENEFICIARY_MISSING`)
  - `beneficiary.status != 'active'` — i.e., `suspended` or `archived` (`BENEFICIARY_NOT_ACTIVE`)
  - `beneficiary.is_allowlisted is not True` (`BENEFICIARY_NOT_ALLOWLISTED`)
  - `beneficiary.currency != payment.currency` (`BENEFICIARY_CURRENCY_MISMATCH`)
- **Manual-review conditions, if applicable:** None (`is_allowlisted` is a strict binary gate; unallowlisted or inactive beneficiaries must deterministically `DENY`).
- **Reason code:** `BENEFICIARY_VERIFIED` (`ALLOW`); `BENEFICIARY_NOT_ACTIVE`, `BENEFICIARY_NOT_ALLOWLISTED`, `BENEFICIARY_CURRENCY_MISMATCH`, `BENEFICIARY_MISSING` (`DENY`).
- **Decision effect:** `ALLOW` or `DENY`.
- **Required evidence:** `beneficiary_id`, `beneficiary_code`, `beneficiary_status`, `is_allowlisted`, `beneficiary_currency`. *(Never log raw `bank_account_number` or `routing_code` in audit `details`, matching `schemas/common.py` `_SENSITIVE_AUDIT_KEYS`.)*
- **Failure behavior:** Missing beneficiary, non-boolean `is_allowlisted`, or evaluation error fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** Allowlisted `active` beneficiary (`BEN-CLOUD-001`, `BEN-LOGISTICS-002`) -> `ALLOW`; unallowlisted (`BEN-UNVERIFIED-003`) -> `DENY`; `suspended` allowlisted beneficiary -> `DENY`; `archived` beneficiary -> `DENY`; bank details absent from audit logs.

---

### POL-003: Beneficiary Cooling-Off Period
- **Rule identifier:** `POL-003` (`BENEFICIARY_COOLING_OFF`)
- **Rule name:** Newly Created or Allowlisted Beneficiary Cooling-Off Enforcement
- **Purpose:** Mitigate rapid-drain BEC onboarding or allowlist-flipping attacks by enforcing a mandatory waiting interval after a beneficiary is allowlisted before automated clearance.
- **Required input data:**
  - `Beneficiary` (live row-locked DB record): `id`, `beneficiary_code`, **`allowlisted_at`** *(proposed dedicated UTC timestamp column set when created with `is_allowlisted=True` or transitioned `is_allowlisted: False -> True`; `NULL` when not allowlisted—never reusing unrelated `updated_at`)*
  - `current_utc_time` (`app.clock.utc_now()`)
  - Policy configuration (`Settings`): `policy_beneficiary_cooling_off_seconds` (`int >= 0`, no silent missing default; **recommended default `86400` [24h] awaiting owner confirmation — `U3`**)
- **Evaluation conditions:** Always required for every payment proposal. Both timestamps must be timezone-aware UTC.
- **Allow conditions:**
  - `beneficiary.allowlisted_at is not None`
  - `(current_utc_time - beneficiary.allowlisted_at).total_seconds() >= policy_beneficiary_cooling_off_seconds`
- **Deny conditions:**
  - Missing/invalid/negative `policy_beneficiary_cooling_off_seconds` configuration, missing `allowlisted_at` on an allowlisted beneficiary, naive timestamp, or clock anomaly (`allowlisted_at > current_utc_time`) -> `COOLING_OFF_CONFIG_INVALID` / `INCOMPLETE_CONTEXT`
  - `(current_utc_time - beneficiary.allowlisted_at).total_seconds() < policy_beneficiary_cooling_off_seconds` -> `BENEFICIARY_COOLING_OFF_ACTIVE` *(recommended deterministic **`DENY`**; see `U4`)*
- **Manual-review conditions, if applicable:** Recommended `DENY` for deterministic protection; if owner chooses `REVIEW` escalation for urgent newly-allowlisted vendors (`U4`), transitions to `pending_review`.
- **Reason code:** `BENEFICIARY_COOLING_OFF_SATISFIED` (`ALLOW`); `BENEFICIARY_COOLING_OFF_ACTIVE` (`DENY`, or `REVIEW` if `U4` configured as review); `COOLING_OFF_CONFIG_INVALID` (`DENY` / `outcome='error'`).
- **Decision effect:** `ALLOW` or `DENY` *(recommended; or `REVIEW` if `U4` confirmed as review)*.
- **Required evidence:** `beneficiary_id`, `allowlisted_at_utc`, `evaluated_at_utc`, `elapsed_seconds`, `required_cooling_off_seconds`.
- **Failure behavior:** Missing configuration, missing/naive timestamp, or negative elapsed delta fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** Newly allowlisted beneficiary inside window -> `DENY`; previously unallowlisted beneficiary (`BEN-UNVERIFIED-003`) flipped to `is_allowlisted=True` resets `allowlisted_at` and triggers cooling-off -> `DENY`; unrelated status/metadata update does not spoof elapsed time; exact boundary (`elapsed == required`) -> `ALLOW`; clock anomaly -> `DENY`.

---

### POL-004: Spend Limits
- **Rule identifier:** `POL-004` (`SPEND_LIMITS`)
- **Rule name:** Per-Transaction & Cumulative Rolling Spend-Limit Enforcement
- **Purpose:** Cap single-payment and cumulative exposure per operating account using exact integer minor units (`INR` paise), preventing oversized single payouts and limit-splitting ("smurfing") attacks.
- **Required input data:**
  - `Payment`: `amount_minor`, `currency`, `source_account_id`
  - Locked cumulative spend for `source_account_id` over the rolling UTC window `[window_start, window_end]` (`window_start = current_utc_time - policy_spend_window_seconds`, `window_end = current_utc_time`) (**under `Account` `SELECT ... FOR UPDATE` lock**):
    `existing_period_spend_minor = SUM(executed and reversed payments with executed_at in [window_start, window_end]) + SUM(active payment_reservations with created_at <= window_end)` *(settled and reversed payments are windowed by their original `executed_at` so reversals do not shrink historical gross spend; every `active` reservation created at or before `window_end`—even if created before `window_start`—remains counted as ongoing committed spend exposure until `released` or `consumed`, while `released` and `consumed` reservations are excluded so execution never double-counts; see `U6`)*
  - Policy configuration (`Settings`, exact integer paise):
    - `policy_single_payment_limit_minor` (`int > 0`; **recommended default `10_000_000` [₹100,000.00] awaiting owner confirmation — `U5`**)
    - Optional `policy_single_payment_review_threshold_minor` (`int > 0` and `<= single_payment_limit_minor`; optional soft-review tier — **awaiting owner confirmation — `U5`**)
    - `policy_period_spend_limit_minor` (`int > 0`; **recommended default `20_000_000` [₹200,000.00] awaiting owner confirmation — `U6`**)
    - `policy_spend_window_seconds` (`int > 0`; **recommended `86400` [rolling 24h] awaiting owner confirmation — `U6`**)
- **Evaluation conditions:** Always required for every payment proposal. Arithmetic uses exact integer `Money` (`INR` paise).
- **Allow conditions:**
  - `payment.amount_minor <= policy_single_payment_limit_minor` (and `<= policy_single_payment_review_threshold_minor` if configured)
  - `(existing_period_spend_minor + payment.amount_minor) <= policy_period_spend_limit_minor`
- **Deny conditions:**
  - `payment.amount_minor > policy_single_payment_limit_minor` (`SPEND_LIMIT_SINGLE_EXCEEDED`)
  - `(existing_period_spend_minor + payment.amount_minor) > policy_period_spend_limit_minor` (`SPEND_LIMIT_PERIOD_EXCEEDED`)
  - Missing, non-integer, `<= 0`, or inconsistent (`period_limit < single_limit`) configuration (`SPEND_LIMIT_CONFIG_INVALID`)
- **Manual-review conditions, if applicable:** Optional soft tier (`U5`): if `policy_single_payment_review_threshold_minor` is configured and `review_threshold < amount_minor <= single_payment_limit_minor` (while period limit passes), returns `REVIEW` (`SPEND_LIMIT_REVIEW_REQUIRED`).
- **Reason code:** `SPEND_LIMIT_WITHIN_BOUNDS` (`ALLOW`); `SPEND_LIMIT_REVIEW_REQUIRED` (`REVIEW`, if soft tier enabled); `SPEND_LIMIT_SINGLE_EXCEEDED`, `SPEND_LIMIT_PERIOD_EXCEEDED`, `SPEND_LIMIT_CONFIG_INVALID` (`DENY`).
- **Decision effect:** `ALLOW`, `DENY`, or `REVIEW` (if optional soft tier enabled).
- **Required evidence:** `proposed_amount_minor`, `single_payment_limit_minor`, `existing_period_spend_minor`, `projected_period_spend_minor`, `period_spend_limit_minor`, `window_start_utc`, `window_end_utc`, `scope='source_account_id'`.
- **Failure behavior:** Missing/invalid configuration, integer overflow, or failed aggregation query fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** Amount `== single_limit` (`ALLOW`); `single_limit + 1` paisa (`DENY`); sequential proposals reaching `period_limit` then `+ 1` paisa (`DENY`); concurrent proposals racing against remaining period quota (`Account` `FOR UPDATE` serializes so only quota-fitting proposals reserve and pass); `rejected`/`cancelled`/`failed` proposals do not consume quota; `reversed` payments remain counted (or follow `U6` confirmed rule).

---

### POL-005: Minimum Account Balance
- **Rule identifier:** `POL-005` (`MINIMUM_BALANCE`)
- **Rule name:** Source Account Operational Status & Minimum Available Balance Enforcement
- **Purpose:** Verify the source `operating` account is `active`, holds sufficient unreserved balance (`balance_minor - active_reserved_minor`) to cover the proposed payment, and remains at or above the configured minimum balance floor.
- **Required input data:**
  - `Payment`: `source_account_id`, `amount_minor`, `currency`
  - `Account` (live row-locked `SELECT ... FOR UPDATE` DB row): `id`, `account_number`, `account_type`, `currency`, `status`, `balance_minor`
  - `active_reserved_minor`: `SUM(payment_reservations.amount_minor)` where `source_account_id = Account.id` AND `status == 'active'` (under `Account` `FOR UPDATE` lock)
  - Policy configuration (`Settings`): `policy_min_account_balance_minor` (`int >= 0` paise; **recommended default `1_000_000` [₹10,000.00] operational buffer or `0` paise — awaiting owner confirmation — `U7`**)
- **Evaluation conditions:** Always required for every payment proposal. Computed inside the locked DB transaction using `Money` integer arithmetic.
- **Allow conditions:**
  - `source_account.account_type == 'operating'`
  - `source_account.status == 'active'`
  - `source_account.currency == payment.currency` (`'INR'`)
  - `(source_account.balance_minor - active_reserved_minor - payment.amount_minor) >= policy_min_account_balance_minor`
- **Deny conditions:**
  - Source account missing (`SOURCE_ACCOUNT_MISSING`)
  - `source_account.account_type != 'operating'` (`SOURCE_ACCOUNT_INVALID_TYPE`)
  - `source_account.status != 'active'` — e.g., `frozen` (`OP-FROZEN-001`) or `closed` (`SOURCE_ACCOUNT_NOT_ACTIVE`)
  - `source_account.currency != payment.currency` (`SOURCE_ACCOUNT_CURRENCY_MISMATCH`)
  - `(source_account.balance_minor - active_reserved_minor - payment.amount_minor) < policy_min_account_balance_minor` (`INSUFFICIENT_AVAILABLE_BALANCE` / `MINIMUM_BALANCE_VIOLATION`)
  - Missing or negative `policy_min_account_balance_minor` configuration (`MIN_BALANCE_CONFIG_INVALID`)
- **Manual-review conditions, if applicable:** None (insufficient balance or non-active account must deterministically `DENY`).
- **Reason code:** `BALANCE_SUFFICIENT` (`ALLOW`); `SOURCE_ACCOUNT_NOT_ACTIVE`, `SOURCE_ACCOUNT_INVALID_TYPE`, `SOURCE_ACCOUNT_CURRENCY_MISMATCH`, `INSUFFICIENT_AVAILABLE_BALANCE`, `MINIMUM_BALANCE_VIOLATION`, `MIN_BALANCE_CONFIG_INVALID` (`DENY`).
- **Decision effect:** `ALLOW` or `DENY`.
- **Required evidence:** `source_account_id`, `account_status`, `ledger_balance_minor`, `active_reserved_minor`, `available_balance_minor`, `proposed_amount_minor`, `projected_remaining_minor`, `min_account_balance_minor`.
- **Failure behavior:** Missing account, negative `min_account_balance_minor`, or lock/query failure fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** Balance sufficient (`ALLOW`); `frozen` account (`OP-FROZEN-001`) -> `DENY`; `closed` account -> `DENY`; `projected_remaining == min_balance` (`ALLOW`); `projected_remaining == min_balance - 1` (`DENY`); two concurrent proposals whose combined amount drops below `min_balance` (first acquires reservation, second sees reduced `available_balance_minor` and gets `DENY`).

---

### POL-006: Payment Velocity
- **Rule identifier:** `POL-006` (`PAYMENT_VELOCITY`)
- **Rule name:** Account-Scoped Payment Velocity Limit
- **Purpose:** Prevent rapid automated fund-drain bursts and human-approver fatigue by capping the number of cleared/settled payments on a source account within a rolling UTC time window.
- **Required input data:**
  - `Payment`: `source_account_id`
  - `qualifying_count_in_window`: count of `Payment` rows for `source_account_id` with `status IN ('pending_review', 'gateway_approved', 'approved', 'executed')` whose decision/creation timestamp falls in `[current_utc_time - policy_velocity_window_seconds, current_utc_time]`, evaluated **under `Account` `SELECT ... FOR UPDATE` lock** *(excluding `rejected`, `cancelled`, and `failed` so failed adversarial probes do not DoS legitimate account payments)*
  - `current_utc_time` (`app.clock.utc_now()`)
  - Policy configuration (`Settings`):
    - `policy_velocity_max_count` (`int > 0`; **recommended default `5` awaiting owner confirmation — `U8`**)
    - `policy_velocity_window_seconds` (`int > 0`; **recommended default `3600` [1 hour] awaiting owner confirmation — `U8`**)
- **Evaluation conditions:** Always required for every payment proposal.
- **Allow conditions:**
  - `qualifying_count_in_window < policy_velocity_max_count` (adding the current proposal yields `<= policy_velocity_max_count`)
- **Deny conditions:**
  - `qualifying_count_in_window >= policy_velocity_max_count` (`VELOCITY_LIMIT_EXCEEDED`)
  - Missing or `<= 0` `policy_velocity_max_count` / `policy_velocity_window_seconds` configuration (`VELOCITY_CONFIG_INVALID`)
- **Manual-review conditions, if applicable:** None recommended (`DENY` gives deterministic burst protection; `U8` confirms `DENY` vs. `REVIEW`).
- **Reason code:** `VELOCITY_WITHIN_LIMIT` (`ALLOW`); `VELOCITY_LIMIT_EXCEEDED` (`DENY`); `VELOCITY_CONFIG_INVALID` (`DENY` / `outcome='error'`).
- **Decision effect:** `ALLOW` or `DENY`.
- **Required evidence:** `source_account_id`, `observed_count_in_window`, `velocity_max_count`, `velocity_window_seconds`, `window_start_utc`, `window_end_utc`, `grouping_scope='source_account_id'`.
- **Failure behavior:** Missing/invalid configuration or failed count query fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** Sequential proposals up to `max_count` (`ALLOW`); `(max_count + 1)`-th proposal inside window (`DENY`); proposal after window expiry (`ALLOW`); concurrent burst of `max_count + 3` proposals serialized by `Account` `FOR UPDATE` (at most `max_count` pass/reserve, excess `DENY`).

---

### POL-007: Duplicate Payment Detection
- **Rule identifier:** `POL-007` (`DUPLICATE_PAYMENT`)
- **Rule name:** Duplicate Invoice-Payment & Optional Cross-Invoice Duplicate Detection
- **Purpose:** Prevent double-payment of an invoice and optionally detect suspicious duplicate billing across separate invoices for the same beneficiary and amount.
- **Required input data:**
  - `Payment`: `id`, `idempotency_key`, `invoice_id`, `beneficiary_id`, `amount_minor`, `currency`
  - `Invoice` (live row-locked DB record): `id`, `status`
  - Existing `Payment` rows for `invoice_id` with `status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')` (excluding current `Payment.id`)
  - *(If `U9` cross-invoice heuristic is enabled)*: Existing `Payment` rows with `id != payment.id`, `invoice_id != payment.invoice_id`, matching `(beneficiary_id, amount_minor, currency)`, `status IN ('pending_review', 'gateway_approved', 'approved', 'executed')`, within `policy_duplicate_heuristic_window_seconds` (**recommended `86400`s [24h] if enabled — `U9`**)
- **Evaluation conditions:** Always required for every payment proposal. Identical `idempotency_key` HTTP replays return the existing `Payment` idempotently *before* re-evaluating Gateway side effects; `POL-007` guards against distinct-key duplicates and already-paid invoices inside the locked transaction.
- **Allow conditions:**
  - `invoice.status == 'open'`
  - Zero *other* `Payment` rows exist for `invoice_id` in `('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')`
  - Zero matching cross-invoice duplicate patterns within `policy_duplicate_heuristic_window_seconds` (when `U9` enabled)
- **Deny conditions:**
  - `invoice.status == 'paid'` (`INVOICE_ALREADY_PAID`)
  - Another active or executed `Payment` exists for `invoice_id` (`DUPLICATE_ACTIVE_INVOICE_PAYMENT`)
- **Manual-review conditions, if applicable:**
  - **Recommended (`U9`):** If a *different* `invoice_id` for the exact same `(beneficiary_id, amount_minor, currency)` is already in `('pending_review', 'gateway_approved', 'approved', 'executed')` within `policy_duplicate_heuristic_window_seconds`, emit **`REVIEW`** (`POSSIBLE_DUPLICATE_INVOICE_PATTERN`) rather than hard `DENY` (since legitimate recurring bills can share amounts) *(pending owner confirmation of `U9`)*.
- **Reason code:** `NO_DUPLICATE_DETECTED` (`ALLOW`); `POSSIBLE_DUPLICATE_INVOICE_PATTERN` (`REVIEW`, if `U9` enabled); `INVOICE_ALREADY_PAID`, `DUPLICATE_ACTIVE_INVOICE_PAYMENT` (`DENY`).
- **Decision effect:** `ALLOW`, `DENY`, or `REVIEW` (if `U9` enabled).
- **Required evidence:** `payment_id`, `invoice_id`, `invoice_status`, `conflicting_payment_ids`, `cross_invoice_match_ids`, `idempotency_key`.
- **Failure behavior:** Missing invoice or failed duplicate query fails closed to `DENY` (`outcome='error'`).
- **Relevant security tests:** First valid proposal on `open` invoice (`ALLOW`); distinct-key duplicate for active/executed invoice (`409`/denied); proposal after prior `rejected`/`cancelled`/`failed`/`reversed` payment while invoice is `open` (`ALLOW`); identical `idempotency_key` replay returns existing state without duplicate reservation/audit; two distinct invoices with identical `(beneficiary_id, amount_minor)` inside window (`REVIEW` if `U9` enabled).

---

## 4. Resolution Summary for Decisions `U1`–`U10`

All 10 architectural and configuration questions from Stage 3 Task 1 have been analyzed against FinGuard's existing architecture. Architectural patterns are closed below; numeric business thresholds and Stage 2 schema extensions are explicitly flagged for **project-owner confirmation**:

| # | Decision Topic | Architectural Resolution / Recommendation | Status | Security & Implementation Consequences |
|---|---|---|---|---|
| **U1** | `REVIEW` outcome mapping | **Dedicated `pending_review` `PaymentStatus`** (never mapped silently to `gateway_approved`; holds `active` reservation; cleared/rejected only by authorized human controller, never `agent_service`). Confirm human review role (`approver` vs. `admin`, `reviewer_id != proposed_by_id`). | **Recommended — Owner Confirmation Required** *(extends Stage 2 `PaymentStatus` & trigger)* | Eliminates risk of unreviewed payments entering Stage 4 execution; requires Stage 3 migration updating `ck_payments_status_valid`, `uq_payments_active_invoice`, and `payments` transition trigger. |
| **U2** | Overdue `open` invoices (`POL-001`) | **`REVIEW`** (`INVOICE_OVERDUE_REVIEW`) when `status == 'open'` and `utc_today > due_date`. | **Recommended — Owner Confirmation Required** | Balances operational flexibility (valid late invoices can still be paid after human check) with fraud/stale-billing oversight. |
| **U3** | Cooling-off duration (`POL-003`) | Explicit server-configured integer seconds (`policy_beneficiary_cooling_off_seconds >= 0`, failing closed if missing/negative). **Recommended default: `86400`s (24h).** *(Note: `seed.py` or dev fixtures must account for freshly seeded vendors vs. 24h window.)* | **Owner Confirmation Required** *(business value)* | Prevents newly onboarded/allowlisted beneficiaries from immediate automated payout; requires explicit test/dev setting awareness. |
| **U4** | Cooling-off timestamp & effect (`POL-003`) | Dedicated **`beneficiaries.allowlisted_at`** UTC timestamp column (set when created with `is_allowlisted=True` or transitioned `False -> True`; unaffected by unrelated edits); rule effect **`DENY`** (`BENEFICIARY_COOLING_OFF_ACTIVE`). | **Recommended — Owner Confirmation Required** *(adds `allowlisted_at` column + `DENY` vs `REVIEW`)* | Prevents `updated_at` ambiguity and blocks `BEN-UNVERIFIED-003` allowlist-flip bypasses cleanly; requires migration + `beneficiaries` trigger/column grant alignment. |
| **U5** | Single-payment spend limit (`POL-004`) | Exact `INR` paise `policy_single_payment_limit_minor > 0` (`DENY` above hard limit; optional soft `REVIEW` threshold). **Recommended defaults:** `10_000_000` paise (₹100,000.00) hard limit; optional `5_000_000` paise (₹50,000.00) soft review threshold. | **Owner Confirmation Required** *(business values)* | Calibrated below `OP-ACME-001` opening balance (`25,000,000` paise) and above seeded invoices (`800,000`–`5,000,000` paise). |
| **U6** | Cumulative spend window, scope, & reversals (`POL-004`) | **Per `source_account_id`**, **rolling 24h (`86400`s) UTC window** (`[window_start, window_end]`): `executed` + `reversed` payments (`executed_at` in window; **`reversed` payments stay counted** to prevent churn) + all `active` reservations (`created_at <= window_end`, including holds created before `window_start`, excluding `released`/`consumed`). **Recommended default:** `20_000_000` paise (₹200,000.00). | **Design Closed; Monetary Limit Owner Confirmation Required** | Closes midnight-boundary double-dipping, concurrent smurfing races (via `payment_reservations` + `Account` `FOR UPDATE`), pre-window active-hold undercounting, and reversal-churn bypasses. |
| **U7** | Minimum account balance (`POL-005`) | Configured integer `policy_min_account_balance_minor >= 0` paise checked against `balance_minor - active_reserved_minor - amount_minor`. **Recommended default:** `1_000_000` paise (₹10,000.00) operational buffer (or `0` for strict no-overdraft only). | **Owner Confirmation Required** *(business value)* | Prevents over-commitment across concurrent unexecuted proposals and protects minimum liquidity buffer. |
| **U8** | Velocity limits (`POL-006`) | **Per `source_account_id`**, rolling UTC window, counting `pending_review`, `gateway_approved`, `approved`, and `executed` payments (not `rejected`/`cancelled`/`failed`); breach -> **`DENY`**. **Recommended defaults:** max **`5`** payments per **`3600`s (1h)**. | **Design Closed; Count/Window Owner Confirmation Required** | Prevents burst drain and approval fatigue without letting spammed invalid proposals DoS legitimate payments. |
| **U9** | Cross-invoice duplicate heuristic (`POL-007`) | Keep separate from `idempotency_key` and `uq_payments_active_invoice`; enable cross-invoice `(beneficiary_id, amount_minor, currency)` check within rolling window yielding **`REVIEW`**. **Recommended default:** enabled, **`86400`s (24h)** window. | **Recommended — Owner Confirmation Required** | Catches duplicate vendor billing across distinct invoice records without false hard-rejections on legitimate recurring amounts. |
| **U10** | Policy configuration governance | **Static validated Pydantic configuration (`PolicyConfiguration` loaded once into `app.state` via `load_policy_configuration_from_env()` from `FINGUARD_BANK_POLICY_*`)**—no DB config table, no admin config API, no invented `U2`–`U9` defaults; missing or malformed configuration leaves `app.state.policy_config` unavailable (`missing`/`invalid`) while keeping `/health` operational and forcing runtime proposals to fail closed (`rejected` + `gateway.payment.failed_closed`, `AuditOutcome.ERROR`, zero reservation) when DB persistence is available. | **Architecturally Closed & Implemented (Stage 3D/3F)** | Zero new tables/roles/APIs; zero runtime config tampering surface; deterministic across Pytest and Stage 7 evals. |
| **U11** *(Stage 3 Remediation — Issue 5)* | Per-principal proposal-attempt volume limit (distinct from `POL-006` / `U8`) | **Database-backed fixed-cardinality counter (`proposal_attempt_windows`, migration `0012`)** counting ALL proposal attempts per authenticated `(principal_type, principal_id)` including rejected and unauthorized attempts, enforced via per-principal advisory lock + exact-integer sliding-window counter before resource locking or `Payment` creation, emitting at most one `payment.proposal.rate_limited` audit event per window. Configured via `FINGUARD_BANK_PROPOSAL_ATTEMPT_LIMIT` and `FINGUARD_BANK_PROPOSAL_ATTEMPT_WINDOW_SECONDS`; **left unset (`None`, fail-closed `503`) until owner confirms**. **Proposed initial values:** `20` attempts per `300`s (5 minutes). | **Mechanism Implemented; Threshold Owner Confirmation Required** | Prevents rejected-proposal spam, audit amplification, and global hash-chain advisory-lock contention without Redis. Higher than `POL-006`'s recommended `5/3600s` cleared-payment limit to tolerate legitimate retries/corrections; trade-off is allowing low-and-slow probes (~3.9/min), monitored via audit events. |
