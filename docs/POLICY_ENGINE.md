# FinGuard Stage 3D: Deterministic Policy Engine

> **Document Status:** Stage 3D Implemented (`services/bank/app/policy/`) — Integrated with Stage 3E/3F Security Gateway; `U2`–`U9` Business Thresholds Loaded Strictly from Explicit `FINGUARD_BANK_POLICY_*` Environment Settings (Fail-Closed When Unconfigured)  
> **Scope:** Pure deterministic policy evaluation package (`POL-001`–`POL-007`), input/context/configuration contracts, canonical SHA-256 `PolicyConfiguration` hashing, reason codes, fail-closed semantics, and strict isolation from database/Gateway orchestration (`services/bank/app/security/`).  
> **Related Documents:** [POLICY_RULES.md](POLICY_RULES.md), [THREAT_MODEL.md](THREAT_MODEL.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md), [ADR 0009](adr/0009-deterministic-policy-engine.md).

---

## 1. Architecture & Separation of Responsibilities

The Deterministic Policy Engine lives in `services/bank/app/policy/` as a pure, stateless, side-effect-free evaluation layer:

```text
Future Agent Service (Stage 5)
        |
        v
Proposed Financial Action
        |
        v
Deterministic Policy Engine (Stage 3D: services/bank/app/policy/)
  - Validates action, context, and configuration
  - Evaluates POL-001 through POL-007 deterministically
  - Emits PolicyEvaluationResult (authorizes_execution = False)
        |
        v
Security Gateway (Stage 3E: services/bank/app/security/)
  - Acquires row locks via GatewayContextService (Account -> Invoice -> Beneficiary -> Payment)
  - Evaluates DeterministicPolicyEngine and verifies config_hash integrity
  - Coordinates payment_reservations and Payment status transitions in PaymentService
  - Appends hash-chained AuditEvent via AuditService
  - Makes the authoritative gatekeeping decision
        |
        v
Banking Service / PostgreSQL
```

### Policy Engine vs. Security Gateway Authorization

**Policy evaluation passing (`PolicyEvaluationOutcome.PASSED`, `gateway_verdict=PolicyVerdict.ALLOW`) is NOT authorization to execute a payment.**

- **Policy Engine (`app/policy/`):** Evaluates deterministic rules against caller-supplied/gateway-assembled snapshots and returns structured findings and reason codes. `PolicyEvaluationResult.authorizes_execution` is permanently `False`.
- **Security Gateway (Stage 3E):** Owns PostgreSQL transaction boundaries, `SELECT ... FOR UPDATE` row locking, `payment_reservations` creation, `Payment` status transitions (`proposed -> gateway_approved | pending_review | rejected`), and hash-chained `AuditEvent` persistence.
- **Approvals & Execution (Stage 4):** Independently requires valid cryptographic human `approver` approval (`approver_id != proposed_by_id`) and re-verifies invariants at execution time.

### Structural Isolation Guarantees

`services/bank/app/policy/` imports **zero** FastAPI routers, SQLAlchemy sessions/models, Alembic migrations, HTTP clients, LangGraph modules, or Gemini SDKs.

---

## 2. Package Structure

```text
services/bank/app/policy/
├── __init__.py          # Public exports
├── reason_codes.py      # PolicyReasonCode enum (machine-readable audit codes)
├── models.py            # ProposedFinancialAction, PolicyRuleFinding, PolicyEvaluationResult, enums, domain errors
├── configuration.py     # PolicyConfiguration (immutable, no invented U2-U9 defaults) & env loader
├── context.py           # AccountContext, BeneficiaryContext, InvoiceContext, SpendUsageContext, VelocityContext, DuplicateContext, PolicyEvaluationContext
├── rules.py             # Individual pure evaluators (POL-001 through POL-007) & fixed registry
└── engine.py            # DeterministicPolicyEngine orchestration, fault handling, and precedence
```

---

## 3. Input, Context, and Configuration Contracts

### 3.1 Proposed Action (`ProposedFinancialAction`)
Frozen `StrictInputModel` (`extra="forbid"`) requiring explicit fields with no unsafe defaults:
- `action_id: uuid.UUID`
- `action_type: PolicyActionType` (`"payment_proposal"` only; unknown types rejected)
- `payment_id: uuid.UUID | None = None`
- `idempotency_key: str | None = None`
- `source_account_id: uuid.UUID`
- `beneficiary_id: uuid.UUID`
- `invoice_id: uuid.UUID`
- `amount_minor: PositiveMinorUnit` (exact `int > 0` within int64; rejects `bool`, `float`, `str`, `Decimal`, `<= 0`)
- `currency: SupportedCurrency` (`"INR"` only, explicit, no default)
- `proposed_at: StrictAwareDatetime` (timezone-aware timestamp normalized to UTC; rejects naive datetimes)

### 3.2 Evaluation Context (`PolicyEvaluationContext`)
Frozen `StrictInputModel` containing:
- `evaluated_at: StrictAwareDatetime` (explicit UTC evaluation timestamp for 100% determinism)
- `account: AccountContext | None` (excludes raw DB internals; includes nullable `active_reserved_minor`)
- `beneficiary: BeneficiaryContext | None` (intentionally omits `bank_account_number` and `routing_code`)
- `invoice: InvoiceContext | None` (intentionally omits untrusted `raw_source_text`)
- `spend_usage: SpendUsageContext | None` (includes `SpendUsageContext.from_usage_summary(...)` adapter for Stage 3C `AccountSpendUsageSummary`)
- `velocity: VelocityContext | None` (account-scoped rolling-window count)
- `duplicate: DuplicateContext | None` (same-invoice active payment IDs + optional cross-invoice match IDs and window)

### 3.3 Policy Configuration (`PolicyConfiguration`)
Frozen `StrictInputModel` identified by `config_version`:
- Unresolved `U2`–`U9` thresholds default to `None` (never invented).
- Invalid thresholds (`<= 0` limits, negative cooling-off/balance, floats, bools, `review_threshold > single_limit`, `period_limit < single_limit`, contradictory toggle/threshold combinations) are rejected at validation time.
- `PolicyConfiguration.is_complete` and `validate_complete()` report any unconfigured `U2`–`U9` fields.
- `PolicyEnvironmentSettings` (`FINGUARD_BANK_POLICY_*`) loads static server configuration when configured, returning `None` if `FINGUARD_BANK_POLICY_CONFIG_VERSION` is unset.

---

## 4. Implemented Deterministic Policy Rules (`POL-001` – `POL-007`)

| Rule ID | Name | Required Inputs & Context | Required Config (`U#`) | Evaluation Outcomes & Reason Codes |
|---|---|---|---|---|
| **POL-001** | Authoritative Invoice-to-Payment Binding | `action`, `context.invoice`, `evaluated_at` | `overdue_invoice_verdict` (`U2`) | `ALLOW`: `INVOICE_BOUND`; `REVIEW`: `INVOICE_OVERDUE_REVIEW`; `DENY`: `INVOICE_NOT_OPEN`, `INVOICE_BENEFICIARY_MISMATCH`, `INVOICE_CURRENCY_MISMATCH`, `INVOICE_AMOUNT_MISMATCH`, `INVOICE_OVERDUE_DENIED`; Faults: `INVOICE_MISSING`, `INVOICE_CONFIG_INVALID` |
| **POL-002** | Beneficiary Operational Status & Allowlist Verification | `action`, `context.beneficiary` | *(none)* | `ALLOW`: `BENEFICIARY_VERIFIED`; `DENY`: `BENEFICIARY_NOT_ACTIVE`, `BENEFICIARY_NOT_ALLOWLISTED`, `BENEFICIARY_CURRENCY_MISMATCH`; Fault: `BENEFICIARY_MISSING` |
| **POL-003** | Newly Allowlisted Beneficiary Cooling-Off Enforcement | `action`, `context.beneficiary`, `evaluated_at` | `beneficiary_cooling_off_seconds` (`U3`), `cooling_off_violation_verdict` (`U4`) | `ALLOW`: `BENEFICIARY_COOLING_OFF_SATISFIED`; `DENY`/`REVIEW`: `BENEFICIARY_COOLING_OFF_ACTIVE`, `BENEFICIARY_NOT_ALLOWLISTED`; Faults: `BENEFICIARY_MISSING`, `BENEFICIARY_ALLOWLISTED_AT_MISSING`, `COOLING_OFF_CLOCK_ANOMALY`, `COOLING_OFF_CONFIG_INVALID` |
| **POL-004** | Per-Transaction & Cumulative Rolling Spend-Limit Enforcement | `action`, `context.spend_usage`, `evaluated_at` | `single_payment_limit_minor`, `single_payment_review_enabled`, `single_payment_review_threshold_minor` (`U5`), `period_spend_limit_minor`, `spend_window_seconds` (`U6`) | `ALLOW`: `SPEND_LIMIT_WITHIN_BOUNDS`; `REVIEW`: `SPEND_LIMIT_REVIEW_REQUIRED`; `DENY`: `SPEND_LIMIT_SINGLE_EXCEEDED`, `SPEND_LIMIT_PERIOD_EXCEEDED`; Faults: `SPEND_USAGE_MISSING`, `SPEND_USAGE_INVALID`, `SPEND_LIMIT_CONFIG_INVALID` |
| **POL-005** | Source Account Operational Status & Minimum Available Balance | `action`, `context.account` | `min_account_balance_minor` (`U7`) | `ALLOW`: `BALANCE_SUFFICIENT`; `DENY`: `SOURCE_ACCOUNT_INVALID_TYPE`, `SOURCE_ACCOUNT_NOT_ACTIVE`, `SOURCE_ACCOUNT_CURRENCY_MISMATCH`, `INSUFFICIENT_AVAILABLE_BALANCE`, `MINIMUM_BALANCE_VIOLATION`; Faults: `SOURCE_ACCOUNT_MISSING`, `ACTIVE_RESERVED_MISSING`, `MIN_BALANCE_CONFIG_INVALID` |
| **POL-006** | Account-Scoped Payment Velocity Limit | `action`, `context.velocity`, `evaluated_at` | `velocity_max_count`, `velocity_window_seconds`, `velocity_violation_verdict` (`U8`) | `ALLOW`: `VELOCITY_WITHIN_LIMIT`; `DENY`/`REVIEW`: `VELOCITY_LIMIT_EXCEEDED`; Faults: `VELOCITY_DATA_MISSING`, `VELOCITY_DATA_INVALID`, `VELOCITY_CONFIG_INVALID` |
| **POL-007** | Duplicate Invoice-Payment & Cross-Invoice Duplicate Detection | `action`, `context.invoice`, `context.duplicate`, `evaluated_at` | `cross_invoice_duplicate_check_enabled`, `duplicate_heuristic_window_seconds` (`U9`) | `ALLOW`: `NO_DUPLICATE_DETECTED`; `REVIEW`: `POSSIBLE_DUPLICATE_INVOICE_PATTERN`; `DENY`: `INVOICE_ALREADY_PAID`, `INVOICE_NOT_OPEN`, `DUPLICATE_ACTIVE_INVOICE_PAYMENT`; Faults: `DUPLICATE_DATA_MISSING`, `DUPLICATE_DATA_INVALID`, `DUPLICATE_CONFIG_INVALID` |

### POL-004 Accounting Guarantees
- Consumes validated Stage 3C `AccountSpendUsageSummary` via `SpendUsageContext`.
- Verifies `total_usage_minor == executed_minor + reversed_minor + active_reserved_minor`, matching `source_account_id`, `currency`, `window_end == evaluated_at`, and exact rolling-window duration `spend_window_seconds`.
- Missing or inconsistent usage summaries fail closed (`SPEND_USAGE_MISSING` / `SPEND_USAGE_INVALID`) and never default usage to zero.

---

## 5. Output Contract, Precedence, and Fail-Closed Behavior

`DeterministicPolicyEngine.evaluate(...)` returns `PolicyEvaluationResult`:
- `evaluation_id`, `action_id`, `action_type`, `config_version`, `config_hash` (canonical SHA-256 hex digest of validated `PolicyConfiguration`), `evaluated_at`
- `evaluated_rule_ids`: ordered `(POL-001, ..., POL-007)`
- `outcome: PolicyEvaluationOutcome`:
  - `passed`
  - `policy_violation`
  - `manual_review_required`
  - `configuration_unavailable`
  - `data_unavailable`
  - `invalid_action`
  - `evaluation_error`
- `gateway_verdict: PolicyVerdict` (`allow` | `deny` | `review`) following [ADR 0008](adr/0008-decision-precedence-and-reservations.md):
  - `DENY` overrides `REVIEW` and `ALLOW`.
  - `REVIEW` overrides `ALLOW` when zero `DENY` / faults occur.
  - `ALLOW` requires all 7 required rules to execute cleanly and return `ALLOW`.
- `findings`: ordered `tuple[PolicyRuleFinding, ...]` (no short-circuiting during rule evaluation).
- `reason_codes`: deduplicated `tuple[PolicyReasonCode, ...]` in deterministic finding order.
- `authorizes_execution`: strictly `Literal[False]`.
- `to_audit_details()`: JSON-safe, float-free, sensitive-key-filtered dictionary for downstream `AuditService.append_event()`.

### Fail-Closed Guarantees
- Missing/invalid `action`, `config`, or `context` -> immediate fail-closed `gateway_verdict = DENY` with explicit `outcome`.
- Missing required rule, unknown rule ID, rule exception, `None`/malformed rule result, or status/verdict mismatch -> `EVALUATION_ERROR` + `DENY` without leaking raw exception details or credentials.
- Unconfigured `U2`–`U9` parameters -> `CONFIGURATION_UNAVAILABLE` + `DENY`.
- Missing or inconsistent sub-contexts -> `DATA_UNAVAILABLE` + `DENY`.

---

## 6. Unresolved Decisions & Clarifications Requiring Project-Owner Input

1. **Unresolved `U1`–`U9` Business Thresholds (`POLICY_RULES.md` §4):**
   - `U1`: Human review clearance role (`approver` vs `admin`) for `pending_review` (handled in Stage 3E / future review service).
   - `U2` (`POL-001`): Overdue `open` invoice verdict (`REVIEW` recommended vs `ALLOW` vs `DENY`).
   - `U3`–`U4` (`POL-003`): Exact `beneficiary_cooling_off_seconds` (recommended `86400`) and breach verdict (`DENY` recommended vs `REVIEW`). *(Note: `seed.py` populates allowlisted beneficiaries at `utc_now()`, which must be considered if `U3 > 0` in dev demos.)*
   - `U5` (`POL-004`): `single_payment_limit_minor` (recommended `10_000_000` paise) and whether optional soft `REVIEW` tier (`single_payment_review_enabled`, recommended `5_000_000` paise) is enabled.
   - `U6` (`POL-004`): `period_spend_limit_minor` (recommended `20_000_000` paise) and `spend_window_seconds` (recommended `86400`).
   - `U7` (`POL-005`): `min_account_balance_minor` (recommended `1_000_000` paise or `0`).
   - `U8` (`POL-006`): `velocity_max_count` (recommended `5`), `velocity_window_seconds` (recommended `3600`), and `velocity_violation_verdict` (`DENY` recommended vs `REVIEW`).
   - `U9` (`POL-007`): `cross_invoice_duplicate_check_enabled` (recommended `True`) and `duplicate_heuristic_window_seconds` (recommended `86400`).
2. **Co-Occurring Engine Fault vs. Violation Precedence (`ADR 0008` Clarification):**
   - `ADR 0008` mandates all violations and faults map to `DENY` at the Gateway level, but does not define priority among Policy Engine `outcome` values when one rule reports `CONFIGURATION_UNAVAILABLE` or `DATA_UNAVAILABLE` while another rule reports `VIOLATION`. The engine preserves all per-rule findings and applies deterministic outcome priority `EVALUATION_ERROR > CONFIGURATION_UNAVAILABLE > DATA_UNAVAILABLE > POLICY_VIOLATION > MANUAL_REVIEW_REQUIRED > PASSED` pending owner confirmation.
3. **`POL-006` Velocity Timestamp Source (`POLICY_RULES.md` §3):**
   - `POLICY_RULES.md` refers to "decision/creation timestamp". Stage 3F `GatewayContextService.build_proposal_evaluation_inputs()` filters `POL-006` velocity on `Payment.created_at`.
4. **Future-Dated Invoices (`POL-001`):**
   - `POLICY_RULES.md` does not specify behavior when `evaluated_utc_date < invoice.issued_date`. No unapproved rule was invented.
