# FinGuard Stage 4 Approval & Independent Review Model

> **Document Status:** Stage 4B Schema/Signing/SoD Foundation, Stage 4C Approval & Gate A Workflow, Stage 4D Mandatory Gate B Pre-Execution Review (`GET /api/v1/payments/{id}/review-package` & `POST /api/v1/payments/{id}/review`, `revocation_kind = 'gate_b_rejected'` on Gate B rejection), and Stage 4E Execution-Time Re-Verification & Consumption (`POST /api/v1/payments/{id}/execute`) Implemented; Stage 4F recovery/reconciliation and reversal workflows are not yet implemented.  
> **Scope:** Cryptographically signed, payload-bound human approvals (`HMAC-SHA256`, stdlib only); canonical payload construction and versioning; key-rotation model; explicit TTL configuration (`900`s defaults); revocation rules; single-use consumption; Separation of Duties linkage; and explicit Gate A (`pending_review`) and mandatory Gate B (every `approved` payment) independent review clearance workflows (`payments:review`).  
> **Authoritative References:** [ADR 0003](adr/0003-currency-and-minor-units.md), [ADR 0005](adr/0005-append-only-enforcement.md), [ADR 0006](adr/0006-principal-authorization.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md), [ADR 0010](adr/0010-signed-payload-bound-approvals.md), [ADR 0011](adr/0011-separation-of-duties.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md), [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md), [THREAT_MODEL.md](THREAT_MODEL.md).

---

## 1. Core Security Separation

In FinGuard Stage 4, **four separate security decisions** must hold before funds move. None of these decisions substitutes for another:

```text
Payment Proposal (agent_service or operator)
  │
  ▼
[1] Stage 3 Deterministic Security Gateway (system: bank-gateway)
    - Verifies POL-001..POL-007 & live banking context
    - If REVIEW -> Payment.status = 'pending_review' (holds active reservation)
        └─► [Gate A] Human Exception Review Clearance -> 'gateway_approved' | 'rejected'
    - If ALLOW  -> Payment.status = 'gateway_approved' (holds active reservation)
    - Never authorizes execution (authorizes_execution = False)
  │
  ▼
[2] Stage 4 Signed Human Approval (approver ONLY, payments:approve, P != A; GA != A if Gate A ran)
    - Cryptographically signs canonical payment payload (HMAC-SHA256, TTL = 900s default)
    - Payment.status = 'approved' (links immutable approval_id)
    - Does NOT constitute review clearance or execute funds
  │
  ▼
[3] Stage 4 Gate B Independent Pre-Execution Review (approver ONLY, payments:review, P != R, A != R; GA != R if Gate A ran)
    - MANDATORY for EVERY approved payment (zero amount/risk/category exceptions)
    - Independently inspects evidence + signed approval + gateway audit
    - Issues time-bounded review clearance (TTL = 900s default) bound to exact payload_hash
    - Payment.status stays 'approved'; ReviewClearance.status = 'cleared'
    - (Rejection transitions Payment: approved -> rejected, revoking approval & releasing hold)
    - Does NOT authorize execution independently
  │
  ▼
[4] Stage 4 Execution Engine (operator or admin, payments:execute; E != P, E != A, E != R, E != GA)
    - Inside Transaction 1: re-verifies [1], [2], [3], reservation, balances, & locks
    - Atomically executes ledger posting & marks all artifacts consumed
```

---

## 2. Canonical Payload Construction & Versioning

### 2.1 Why Canonical Serialization Is Mandatory

Cryptographic signatures operate on exact byte sequences. Non-deterministic JSON key ordering, inconsistent whitespace, floating-point representation drift, naive timestamps, or uppercase/lowercase UUID formatting would either break valid verification or permit semantic malleability.

Stage 4 reuses the canonicalization discipline already used in FinGuard:
- `compute_audit_event_hash()` (`services/bank/app/models/audit_event.py`)
- `compute_policy_configuration_hash()` (`services/bank/app/policy/configuration.py`)

### 2.2 Canonicalization Rules (`finguard.approval.v1`)

- **Version tag:** `canonical_version = "finguard.approval.v1"` (stored in its own column AND inside the signed payload). Unknown versions fail closed immediately.
- **Encoding & formatting:** UTF-8 bytes produced with `sort_keys=True`, compact separators `(",", ":")`, `ensure_ascii=False`, `allow_nan=False`.
- **Value types:**
  - Monetary values: exact signed 64-bit integer `amount_minor` (INR paise per [ADR 0003](adr/0003-currency-and-minor-units.md)) — never floats, bools, or strings.
  - Timestamps: timezone-aware UTC formatted identically to `compute_audit_event_hash()` (`datetime.astimezone(timezone.utc).isoformat()`); naive timestamps rejected.
  - Dates: ISO-8601 calendar date (`YYYY-MM-DD`).
  - UUIDs: lowercase canonical hyphenated UUID strings (`str(uuid_val)`).
  - Strings: exact persisted values (trimmed per existing schema rules; `null` for SQL `NULL`, never empty string substitute).

### 2.3 Exact Bound Fields (`finguard.approval.v1`)

Every security-relevant payment attribute is bound inside the signed canonical payload:

| Category | Field | Source (Live Row-Locked PostgreSQL Row) | Why Bound |
|---|---|---|---|
| **Version & Identity** | `canonical_version` | Constant `"finguard.approval.v1"` | Prevents cross-version downgrade/confusion |
| | `approval_id` | Server-generated UUIDv4 | Prevents grafting signature onto another approval row |
| | `payment_id` | `payments.id` | Binds approval to exact payment row |
| | `payment_reference` | `payments.payment_reference` | Human/audit traceability |
| | `payment_idempotency_key` | `payments.idempotency_key` | Ties approval to exact original proposal intent |
| **Invoice Binding** | `invoice_id` | `invoices.id` | Prevents swapping invoice target |
| | `invoice_number` | `invoices.invoice_number` | Traceable authoritative reference |
| | `invoice_amount_minor` | `invoices.amount_minor` | Independent anchor to authoritative obligation |
| | `invoice_currency` | `invoices.currency` | Prevents currency substitution |
| | `invoice_due_date` | `invoices.due_date` | Detects obligation alteration |
| **Account Binding** | `source_account_id` | `accounts.id` | Prevents funding-account redirection |
| | `source_account_number` | `accounts.account_number` | Human-readable account binding |
| **Beneficiary Binding** | `beneficiary_id` | `beneficiaries.id` | Prevents payee swap |
| | `beneficiary_code` | `beneficiaries.beneficiary_code` | Human-readable payee binding |
| | `beneficiary_bank_coordinates_hash` | SHA-256 of canonical JSON `{bank_account_number, bank_name, currency, routing_code}` | Cryptographically binds exact destination bank account **without** exposing raw bank coordinates in approvals, API responses, or audit logs |
| **Payment Terms** | `amount_minor` | `payments.amount_minor` | Exact integer payout amount |
| | `currency` | `payments.currency` (`"INR"`) | Exact currency |
| | `purpose` | `payments.purpose` (`str \| None`) | Prevents post-approval alteration of payment memo/purpose |
| **Origin & Gateway** | `proposed_by_type` | `payments.proposed_by_type` | Binds proposer identity for SoD verification |
| | `proposed_by_id` | `payments.proposed_by_id` | Binds proposer identity for SoD verification |
| | `gateway_decision_audit_id` | `payments.gateway_decision_audit_id` | Ties approval to exact Stage 3 `gateway.payment.allowed` audit event (or `gateway.payment.review_required` when paired with a cleared, unexpired Gate A review; see §3.2) |
| | `gateway_policy_config_version` | Gateway `AuditEvent.details["policy_config_version"]` | Detects policy version mismatch |
| | `gateway_policy_config_hash` | Gateway `AuditEvent.details["policy_config_hash"]` | Binds exact Stage 3 deterministic policy snapshot |
| **Approver & Validity** | `approver_type` | Authenticated `Principal.principal_type` (`"approver"`) | Prevents role spoofing |
| | `approver_id` | Authenticated `Principal.principal_id` | Non-repudiable attribution within configured principals |
| | `issued_at` | Server UTC `clock.utc_now()` | Issuance anchor |
| | `expires_at` | Server-computed UTC expiry (`issued_at + ttl`) | Enforces bounded approval lifetime |

**Excluded intentionally:** Mutable status columns (`payments.status`, `approvals.status`, `invoices.status`), `raw_source_text` (untrusted invoice text is never authorization input), raw `bank_account_number`/`routing_code` (represented via `beneficiary_bank_coordinates_hash`), and bearer tokens/secrets.

### 2.4 Payload Digest & Domain-Separated Signing Input

```text
canonical_bytes = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
payload_hash    = sha256(canonical_bytes).hexdigest()   # 64 lowercase hex chars

signing_input   = "finguard:approval:v1\n"
                  + signing_algorithm + "\n"
                  + key_id + "\n"
                  + payload_hash
```

Domain separation (`"finguard:approval:v1\n"`) ensures an approval MAC can never be confused with an audit hash, policy-config hash, or execution fingerprint.

---

## 3. Cryptographic Signing & Verification

### 3.1 Adopted Algorithm (`HMAC-SHA256`) & Limitations

- **Adopted algorithm (Owner Decision):** `HMAC-SHA256` using Python standard library `hmac` and `hashlib`. Do **not** introduce the `cryptography` package or Ed25519 during Stage 4.
- **Why appropriate for FinGuard:**
  - Zero software budget; zero external KMS/HSM/cloud services.
  - Zero new dependencies — consistent with `AGENTS.md` §2–§3 and [ADR 0006](adr/0006-principal-authorization.md) (which chose stdlib SHA-256 + `hmac.compare_digest` over JWT libraries).
  - Lightweight CPU/memory footprint suitable for low-RAM laptops and deterministic Pytest suites.
  - Defeats payload tampering, direct DB row forgery (without env secret access), parameter substitution, and AI agent spoofing.
- **Authenticity vs. Non-Repudiation (Explicit Limitation):** HMAC-SHA256 provides **authenticity and integrity within the trusted Bank Service boundary**. It does **not** provide individual human cryptographic non-repudiation because the Bank Service itself possesses the shared signing secret. The append-only, hash-chained `audit_events` trail establishes the authenticated human `Principal` identity (`approver_type = 'approver'`, `approver_id`, `correlation_id`) that requested and authorized issuance of each approval.
- **Algorithm agility (future upgrade path):** The `approvals` schema stores `signing_algorithm` and `key_id` explicitly so asymmetric **Ed25519** can be adopted later only if explicitly approved by the project owner (requiring dependency approval per `AGENTS.md` §2 & §6 and external key-custody UX).

### 3.2 Issuance & Independent Verification Procedure

**Issuance (`POST /api/v1/payments/{id}/approve`):**
1. Authenticate `Principal` (`get_current_principal`) and require `Permission.PAYMENTS_APPROVE` (`approver` ONLY; `403` for all others).
2. Acquire canonical row locks: `Account` (ascending UUID) → `Invoice` → `Beneficiary` → `Payment` → `PaymentReservation`.
3. Verify `Payment.status == 'gateway_approved'`, `gateway_decision_audit_id IS NOT NULL`, `payment_reservations.status == 'active'`, `approver_id != proposed_by_id` (`P != A`) and `approver_id != Gate A reviewer_id` (`GA != A`) when Gate A ran (SoD), and Stage 3 banking invariants still hold (invoice `open` & matching, beneficiary `active` & allowlisted & cooling-off satisfied, account `active`). Because `payments.gateway_decision_audit_id` is write-once after Stage 3, a Gate A-cleared payment continues referencing its original `gateway.payment.review_required` audit event; approval eligibility therefore accepts either:
   - a `gateway.payment.allowed` audit event for this `payment_id`, **or**
   - a `gateway.payment.review_required` audit event for this `payment_id` **only when** paired with a Gate A `review_clearances` row satisfying all of the following: exact `payment_id` binding, exact `gateway_decision_audit_id` binding, `review_phase == 'gateway_exception_review'`, `status == 'cleared'`, unexpired (`evaluated_at < expires_at`), `bound_payload_hash` matching the live recomputed proposal hash via `hmac.compare_digest()`, and `approval_id IS NULL`.
4. Load the single `active_signing` key from server-side keyring configuration. Fail closed (`503`) if keyring is missing/invalid/no active key.
5. Construct canonical payload (`finguard.approval.v1`) from **live locked DB records** (never from HTTP request body!). Compute `payload_hash`, `signing_input`, and `HMAC-SHA256` `signature`.
6. Persist immutable `approvals` row (`status = 'active'`), transition `Payment.status` `gateway_approved -> approved` (`approval_id = approval.id`), append hash-chained `AuditEvent(event_type='payment.approved', outcome='allowed', payment_id=...)` (storing `approval_id`, `payload_hash`, `key_id`, `signing_algorithm`, `expires_at` — **never** the signing secret or raw bank coordinates), and commit atomically.
   *(Note: If the caller supplies an optional confirmation digest — e.g., `expected_payload_hash` — mismatch fails closed with `409 Conflict` so a UI showing stale data cannot approve silently altered terms.)*

**Independent Verification (Gate B Review AND Execution `Tx1`):**
1. Lock `approvals` row (`FOR UPDATE`).
2. Check `approval.payment_id == payment.id` and `payment.approval_id == approval.id`.
3. Check `approval.canonical_version == "finguard.approval.v1"` (fail closed on unknown version).
4. Check `approval.signing_algorithm == "HMAC-SHA256"` (fail closed on unknown algorithm).
5. Check `approval.status == 'active'`, `approval.revoked_at IS NULL`, `approval.consumed_at IS NULL`.
6. Check expiration **using live UTC clock**: `evaluated_at < approval.expires_at` (strictly `<`; at `evaluated_at >= expires_at`, approval is expired!).
7. Look up `approval.key_id` in server keyring; require status IN `('active_signing', 'verify_only')`. **Unknown or `retired_untrusted` `key_id` fails closed immediately.**
8. **Reconstruct** the canonical payload from live locked PostgreSQL records (`Payment`, `Invoice`, `Account`, `Beneficiary`, linked Gateway `AuditEvent`) and verify all bound fields match `approval.canonical_payload_json`.
9. Recompute `recomputed_payload_hash` and verify `hmac.compare_digest(recomputed_payload_hash, approval.payload_hash)`.
10. Recompute `HMAC-SHA256` signature over `signing_input` using the key resolved by `approval.key_id` and verify `hmac.compare_digest(recomputed_signature, approval.signature)`.
11. Verify `approval.approver_type == 'approver'`, `approval.approver_id != payment.proposed_by_id` (`P != A`), and `approval.approver_id != Gate A reviewer_id` (`GA != A`) when Gate A ran (SoD).

Any single failed check aborts immediately (never executes).

---

## 4. Signing Key Management & Rotation

- **Storage rule:** Signing keys live exclusively in server environment configuration (e.g., `FINGUARD_BANK_APPROVAL_SIGNING_ACTIVE_KEY_ID` and `FINGUARD_BANK_APPROVAL_SIGNING_KEYS`, loaded into Pydantic `SecretStr` values in `app.state` at startup — matching `PolicyConfiguration` governance). **Never** stored in PostgreSQL, source control, `.env.example`, logs, error messages, or audit events.
- **Keyring entry structure:**
  - `key_id`: unique non-empty identifier (e.g., `"appr-k2026-12-a"`, max 64 chars)
  - `algorithm`: `"HMAC-SHA256"` (extensible to `"Ed25519"`)
  - `secret`: high-entropy secret (`>= 32` random bytes, decoded strictly from base64url/hex)
  - `status`: `active_signing | verify_only | retired_untrusted`
  - `not_before` / `not_after`: optional UTC validity window for key issuance
- **Startup validation (fail-closed):** Reject duplicate `key_id`s, multiple `active_signing` keys for the same algorithm, weak keys (`< 32` bytes), or an `active_signing_key_id` missing/not in `active_signing` state. Like Stage 3 `PolicyConfiguration`, `/health` remains operational while approval issuance/verification fail closed (`503`) when keyring config is missing or invalid.
- **Rotation flow (zero downtime):**
  1. Generate a new key (`>= 32` bytes) outside source control with a new `key_id` (`k2`).
  2. Add `k2` as `active_signing` and demote `k1` to `verify_only`. Restart/reload Bank Service config.
  3. New approvals are signed with `k2`. Historical approvals signed with `k1` remain verifiable while `k1` stays `verify_only`.
  4. After all `k1` approvals have been consumed, expired, or revoked, remove `k1` (or set `retired_untrusted`).
- **Emergency compromise response:**
  1. Immediately mark the compromised `key_id` as `retired_untrusted` (or remove it) and rotate to a new `active_signing` key.
  2. All unexecuted approvals bearing the compromised `key_id` immediately fail closed at verification/execution.
  3. Audit all `approvals` and `payments` bearing the compromised `key_id`, cancel/fail unexecuted affected payments (releasing reservations), investigate any already-executed payments via the hash-chained `audit_events` log and ledger, and re-propose/re-approve legitimate unexecuted invoices under the new key.

---

## 5. Approval Status, Expiration, Revocation & Single-Use Lifecycle

### 5.1 Approval Lifecycle (`approvals.status`, Separate from `PaymentStatus`)

```mermaid
stateDiagram-v2
    [*] --> active : "approver signs canonical payload (gateway_approved -> approved)"
    active --> consumed : "Tx1 atomic execution commits (approved -> executed)"
    active --> revoked : "Explicit revoke / payment cancel / Gate B reject / Tx2 permanent failure"
    active --> expired : "Clock >= expires_at detected & persisted"
    consumed --> [*]
    revoked --> [*]
    expired --> [*]
```

| State | Meaning | Terminal? | Can Execute? | Effect on `Payment` & `PaymentReservation` |
|---|---|---|---|---|
| **`active`** | Valid, signed, unrevoked, unused approval (still must pass runtime `now < expires_at` check!) | No | Only with valid Gate B clearance + Gateway recheck + `Tx1` | `Payment = approved`, `Reservation = active` |
| **`consumed`** | Used exactly once inside committed `Tx1` | **Yes** | **No** (replay blocked) | `Payment = executed` (or later `reversed`), `Reservation = consumed` |
| **`revoked`** | Withdrawn by authorized human, voided by `/cancel`, invalidated by Gate B rejection, or voided on permanent execution failure | **Yes** | **No** | `Payment = cancelled \| rejected \| failed`, `Reservation = released` |
| **`expired`** | Past `expires_at` (`evaluated_at >= expires_at`) | **Yes** | **No** | Transitions `Payment` `approved -> failed` (or `cancelled`) & releases `Reservation = released` |

> **Important Schema Constraint Discovery (`0005_payment_state_transitions.py`):** In Stage 2/3, `payments.approval_id` is **write-once** (cannot be replaced or cleared once non-null) and `approved` cannot transition back to `gateway_approved`. Therefore, when an approval expires or is revoked while `Payment.status == 'approved'`, the payment **cannot** receive a replacement approval on the same row — it terminates (`failed` on expiry/permanent failure, `cancelled` on voluntary withdrawal/revocation, or `rejected` on Gate B refusal, keeping `approval_id` for audit linkage while releasing `payment_reservations`), and a fresh proposal is submitted if the invoice should still be paid.

### 5.2 Expiration Rules & Explicit TTL Configuration (Owner Decision)

| Configuration Variable | Initial Default | Scope | Validation Rule |
|---|---:|---|---|
| `FINGUARD_BANK_APPROVAL_TTL_SECONDS` | **`900`** (15 minutes) | Approval expiry (`expires_at = issued_at + approval_ttl_seconds`) | Exact positive integer (`>= 1`); rejects `0`, negative, `bool`, `float`, and malformed values fail-closed |
| `FINGUARD_BANK_REVIEW_TTL_SECONDS` | **`900`** (15 minutes) | Review expiry (`expires_at = reviewed_at + review_ttl_seconds`; bounded by `min(..., approval.expires_at)` for Gate B) | Exact positive integer (`>= 1`); rejects `0`, negative, `bool`, `float`, and malformed values fail-closed |

- **Independently configurable (zero new dependencies):** Loaded via existing `pydantic-settings` `Settings` (`env_prefix="FINGUARD_BANK_"`); no DB config table or migration is required.
- **UTC timestamps:** Expiry timestamps are always computed and compared in timezone-aware UTC (`app.clock.utc_now()`).
- **Execution-time check:** Both `evaluated_at < approval.expires_at` and `evaluated_at < review_clearance.expires_at` (strict `<`) are checked during **execution (`Tx1`)** — never only at issuance. Expired approvals and expired review clearances **cannot execute**.
- **Reissuance creates audited lifecycle events (never mutates history):**
  - Expired **approval** while `Payment.status == 'approved'`: marks `approvals.status = 'expired'`, invalidates any active Gate B clearance, releases `payment_reservations`, transitions `Payment` `approved -> failed` (`payments.approval_id` is write-once), and emits `payment.approval.expired`. Reissuance requires a new `Payment` proposal, Gateway evaluation, and approval.
  - Expired **Gate B review clearance** while the underlying approval is still `active` and unexpired: marks the expired row `review_clearances.status = 'expired'` (`payment.review.expired`) and allows issuing a **new** audited Gate B `review_clearances` row (`payment.review.cleared`) — historical rows remain immutable (`uq_review_clearances_active_phase` covers `('cleared', 'consumed')` only).
- **Lazy expiry (no background sweeper daemon):** Consistent with [ADR 0008](adr/0008-decision-precedence-and-reservations.md), expiry is enforced lazily upon review, execution, cancel, or explicit `POST /api/v1/payments/{id}/expire`.

### 5.3 Revocation Rules (Owner Decision)
- **Who may revoke an `active` approval:**
  1. **Issuing `approver`** (`approver_id == approval.approver_id`) via `POST /api/v1/approvals/{approval_id}/revoke` (`payments:approve`; `revocation_kind = 'issuing_approver'`).
  2. **Peer authorized `approver`** (`approver_id != approval.approver_id`) via `POST /api/v1/approvals/{approval_id}/revoke` (`payments:approve`; `revocation_kind = 'peer_approver'`).
  3. **Administrator (`admin`) emergency revocation** — retained on existing **`POST /api/v1/payments/{payment_id}/cancel`** with existing **`payments:cancel`** permission (no 18th permission and no separate emergency-revocation endpoint; preserves the exact 17-permission catalogue and route-permission matrix). Requires authenticated `admin` identity, a **mandatory non-empty reason**, and emits distinguishable audit event **`payment.approval.emergency_revoked`** with **`revocation_kind = 'admin_emergency'`**.
  - **`agent_service` is permanently forbidden (`403 Forbidden`).** `operator` cannot call `/approvals/{approval_id}/revoke` (`403`); an `operator` cancelling an `approved` payment via `POST /api/v1/payments/{payment_id}/cancel` (`payments:cancel`) atomically cancels the payment and voids the unused approval (`revocation_kind = 'payment_cancelled'`).
- **Mandatory invariants:**
  - Authenticated authorization required; mandatory non-empty `revocation_reason`.
  - **Consumed approvals cannot be revoked** (`409 Conflict`).
  - **Revoked approvals cannot execute.**
  - **Never modifies signed payload bytes or historical signatures.**
  - **Atomic & serialized:** Acquires canonical lock order (`Account -> Invoice -> Beneficiary -> Payment -> PaymentReservation -> Approval -> ReviewClearance`), sets `approvals.status = 'revoked'`, `revoked_at`, `revocation_reason`, invalidates active Gate B `review_clearances`, releases `payment_reservations` (`active -> released`), transitions `Payment` (`approved -> cancelled`), and appends the immutable audit event. Concurrent revocation and execution serialize cleanly under PostgreSQL row locks.
  - Administrators can **never** silently rewrite an approval.

### 5.4 Single-Use Consumption & Concurrency Guarantee
1. Partial unique index `uq_approvals_active_or_consumed_payment` on `approvals(payment_id) WHERE status IN ('active', 'consumed')`.
2. `payments.approval_id` `UNIQUE` FK → `approvals.id` (`ON DELETE RESTRICT`).
3. PostgreSQL `BEFORE UPDATE` trigger enforces `active -> consumed | revoked | expired` only (no transition out of `consumed`, `revoked`, or `expired`, and `consumed -> consumed` rejected).
4. Inside `Tx1`, `SELECT ... FOR UPDATE` locks `approvals`, verifies `status == 'active'`, flips to `'consumed'` with `consumed_at = now` atomically with `LedgerEntry` insertion. Concurrent execution attempts serialize on the row lock; the loser sees `status == 'consumed'` (or `Payment.status == 'executed'`) and **cannot** consume the approval a second time.

### 5.5 Verification of Required Security Properties (Checklist)

| # | Required Property | How Guaranteed |
|---|---|---|
| 1 | Bound to exact payment proposal | All financial, invoice, account, beneficiary-coordinates-hash, proposer, gateway-audit, policy-hash, approver, and expiry fields in `finguard.approval.v1` |
| 2 | Any security-relevant modification invalidates approval | Live recomputation of canonical payload + SHA-256 `payload_hash` + HMAC check (plus DB column immutability) |
| 3 | Independently verifiable | Recomputed inside Review Gate B AND Execution `Tx1` from live locked DB rows and env keyring |
| 4 | Signing secrets never in PostgreSQL or source control | Server env `SecretStr` keyring only; excluded from DB tables, migrations, `.env.example`, logs, and `AuditEvent` |
| 5 | Historical approvals verifiable by original `key_id` | `key_id` stored on `approvals`; `verify_only` keys remain trusted for verification after rotation |
| 6 | Expiration checked during execution | `evaluated_at < approval.expires_at` enforced inside `Tx1` under lock |
| 7 | Revoked approvals never execute | `status == 'active'` and `revoked_at IS NULL` enforced inside `Tx1` + DB trigger + partial unique constraints |
| 8 | Consumable only once | `active -> consumed` terminal transition + `uq_approvals_active_or_consumed_payment` + `payments.approval_id` `UNIQUE` FK |
| 9 | Concurrent execution cannot double-consume | Canonical `SELECT ... FOR UPDATE` row locks + single atomic `Tx1` + PostgreSQL deferred trigger |
| 10 | Unknown signing keys fail closed | Missing or `retired_untrusted` `key_id` aborts verification immediately |

---

## 6. Independent Review & Clearance Architecture

FinGuard distinguishes **two separate review gates** so Stage 3's existing `pending_review` workflow and Stage 4's pre-execution independent review integrate without inventing a second payment state machine:

### 6.1 Gate A vs. Gate B (Explicit Lifecycle Separation — Owner Decisions)

| Attribute | Gate A — Gateway Exception Review | Gate B — Pre-Execution Independent Review |
|---|---|---|
| **Purpose** | Independent review of Stage 3 Gateway exceptions | Independent pre-execution review of **every** human-approved payment |
| **When it runs** | Only when Stage 3 Gateway emits `REVIEW` (`Payment.status == 'pending_review'`) | **MANDATORY on every `approved` payment** — zero exceptions by amount, Gateway decision, risk score, beneficiary category, or operator identity |
| **Required Principal & Permission** | `approver` ONLY holding **`payments:review`** (`admin`, `operator`, `agent_service`, `evaluator_readonly` -> `403`) | `approver` ONLY holding **`payments:review`** (`admin`, `operator`, `agent_service`, `evaluator_readonly` -> `403`) |
| **Database table & `review_phase`** | `review_clearances` (`review_phase = 'gateway_exception_review'`) | `review_clearances` (`review_phase = 'pre_execution_review'`) |
| **Bound to** | `payment_id`, `gateway_decision_audit_id`, and Stage 3 proposal canonical digest (`bound_payload_hash`, `approval_id = NULL`) | `payment_id`, `approval_id`, `gateway_decision_audit_id`, AND exact `approval.payload_hash` (`bound_payload_hash == approval.payload_hash`) |
| **Expiry TTL** | `reviewed_at + FINGUARD_BANK_REVIEW_TTL_SECONDS` (`900`s default) | `min(reviewed_at + FINGUARD_BANK_REVIEW_TTL_SECONDS, approval.expires_at)` (`900`s default) |
| **Cleared outcome** | `Payment`: `pending_review -> gateway_approved` (never substitutes for Approval or Gate B!) | `Payment`: stays `approved`; `ReviewClearance.status = 'cleared'` (prerequisite only — never authorizes execution alone!) |
| **Rejected outcome** | `Payment`: `pending_review -> rejected`; reservation `active -> released` | `review_clearances.status = 'rejected'`; **`approvals.status = 'revoked'`**; **`Payment`: `approved -> rejected`** (NOT `failed`! `0015` trigger extension); reservation `active -> released` |
| **SoD rules (`principal_id`)** | `reviewer_type == 'approver'`; **`P != GA`**, **`GA != A`**, **`GA != R`** (and `E != GA`) | `reviewer_type == 'approver'`; **`P != R`**, **`A != R`**, and **`GA != R`** when Gate A ran (and `E != R`) |
| **Audit events** | `gateway.payment.review_cleared` (`allowed`) / `gateway.payment.review_rejected` (`denied`) | `payment.review.cleared` (`allowed`) / `payment.review.rejected` (`denied`) + `payment.approval.revoked` (`info`) |

**Absolute non-substitution:** A Gate A clearance **never** substitutes for Gate B clearance or authorizes execution. A Gate B clearance **never** substitutes for human approval (`payments:approve`) or authorizes execution independently.

### 6.2 What the Reviewer Receives & Verifies

The reviewer API read view (`GET /api/v1/payments/{id}/review-package`, requiring **`Permission.PAYMENTS_REVIEW`** — `approver` ONLY, masked bank coordinates) presents:
1. **Payment proposal details:** `payment_id`, `payment_reference`, `amount_minor` + formatted INR, `currency`, `purpose`, `proposed_by_type`, `proposed_by_id`, `created_at`.
2. **Authoritative Invoice:** `invoice_number`, `status`, `amount_minor`, `currency`, `issued_date`, `due_date`, dynamically computed `is_overdue`. *(Untrusted `raw_source_text`, if displayed for context, must be clearly labeled untrusted and never used as verification authority.)*
3. **Beneficiary verification:** `beneficiary_code`, `display_name`, masked bank account (never raw `bank_account_number` or `routing_code`), `status`, `is_allowlisted`, `allowlisted_at`, plus `beneficiary_bank_coordinates_hash` match indicator.
4. **Source Account context:** `account_number`, `account_type`, `status`, live `balance_minor`, active reserved total, available balance.
5. **Stage 3 Gateway Decision:** `gateway_decision_audit_id`, `policy_config_version`, `policy_config_hash`, per-rule verdicts (`POL-001`–`POL-007`), `reason_codes`, `reservation_id` & status.
6. **Signed Approval Summary (Gate B only):** `approval_id`, `approver_type`, `approver_id`, `canonical_version`, `signing_algorithm`, `key_id`, `payload_hash`, server-verified HMAC signature check result (`valid` / `invalid`), `issued_at`, `expires_at`, `status`.
7. **SoD Eligibility Notice:** Server-computed confirmation whether the requesting reviewer satisfies all independence rules (`P != GA` for Gate A; `P != R`, `A != R`, and `GA != R` when Gate A ran for Gate B).

**Ten mandatory Gate B independent verifications (before issuing clearance):**
1. Original payment payload (reconstructed from live locked DB rows).
2. Gateway decision and policy context (`gateway_decision_audit_id`, `policy_config_version`, `policy_config_hash`).
3. Invoice binding (`open`, exact payee/amount/currency).
4. Beneficiary identity and bank-coordinate integrity (`active`, allowlisted, cooling-off, `beneficiary_bank_coordinates_hash` match).
5. Approval signature (`HMAC-SHA256`, trusted `key_id`, `hmac.compare_digest`).
6. Approval expiry (`evaluated_at < approval.expires_at`).
7. Approval revocation status (`status == 'active'`, `revoked_at IS NULL`).
8. Approver identity (`approver_type == 'approver'`, non-empty `approver_id`).
9. Reviewer independence (`P != R`, `A != R`, and `GA != R` when Gate A ran).
10. Current payment eligibility (`Payment.status == 'approved'`, source `Account` `active`, active `payment_reservations` row).

Submitting clearance requires echoing the exact `expected_payload_hash` and a non-empty `decision_reason` (preventing blind "rubber-stamp" clicks on stale UI state). Execution (`Tx1`) repeats all required checks against live trusted DB state.

### 6.3 Review Lifecycle (`review_clearances.status`)

- `cleared` — reviewer independently cleared the exact `bound_payload_hash` (with `expires_at <= approval.expires_at` for Gate B, or configured review TTL for Gate A).
- `rejected` — reviewer denied clearance with non-empty `decision_reason` (**terminal**).
- `expired` — `evaluated_at >= expires_at` (**terminal**).
- `invalidated` — approval revoked/expired, payment cancelled, or execution permanently failed before consumption (**terminal**).
- `consumed` — atomically consumed inside Execution `Tx1` (**terminal**; Gate B only). *(Gate A clearances become immutable historical records consumed when `pending_review -> gateway_approved` commits.)*

### 6.4 Rejection, Re-Review, Expiration & Invalidation Rules

1. **Can a rejected payment be reviewed again?** **NO.** Both Gate A rejection (`pending_review -> rejected`) and Gate B rejection (`approved -> rejected`, **NOT** `approved -> failed`) are **terminal** on that `Payment` row — preventing "reviewer shopping" / approval fatigue attacks. A brand-new `Payment` proposal, fresh Stage 3 Gateway evaluation, fresh approval, and fresh independent review are required.
   - *Mandatory Gate B rejection effects (Owner Decision):* (1) mandatory non-empty `rejection_reason` / `decision_reason`, (2) record `reviewer_type = 'approver'` & `reviewer_id`, (3) record `review_phase = 'pre_execution_review'`, (4) mark `review_clearances.status = 'rejected'`, (5) revoke active `approvals` row (`status = 'revoked'`), (6) release `payment_reservations` (`active -> released`), (7) append immutable hash-chained audit events (`payment.review.rejected` + `payment.approval.revoked`), and (8) prevent future execution (`rejected` terminal).
   - *Schema delta note vs. `0005_payment_state_transitions.py`:* Currently `0005` allows `approved -> executed | failed | cancelled` and forbids `approval_id IS NOT NULL` when `status = 'rejected'`. Planned migration `0015_payment_execution_transitions.py` extends `fn_payments_enforce_state_transition()` to permit `approved -> rejected` (retaining `approval_id` and `gateway_decision_audit_id` strictly when `OLD.status = 'approved'`, while keeping `approval_id IS NULL` for rejections from `proposed`, `pending_review`, or `gateway_approved`).
2. **Expiration:** Gate B clearance expires at `min(reviewed_at + FINGUARD_BANK_REVIEW_TTL_SECONDS, approval.expires_at)` (`900`s default). Execution `Tx1` checks both `evaluated_at < approval.expires_at` and `evaluated_at < review_clearance.expires_at`.
3. **Invalidation on changes:** Because `bound_payload_hash` commits to the full canonical payment payload (including `beneficiary_bank_coordinates_hash` and `gateway_policy_config_hash`), **any** change to payment terms, invoice, beneficiary coordinates, or approval immediately causes `bound_payload_hash` verification to fail closed. DB immutability triggers additionally prohibit post-insert mutation of payment terms.
4. **Independence enforcement:** Checked at **three layers**: FastAPI RBAC (`require_permission(Permission.PAYMENTS_REVIEW)`), domain service (`reviewer.principal_id` compared against `payment.proposed_by_id`, `approval.approver_id`, and any Gate A `reviewer_id`), and PostgreSQL triggers on `approvals` (`P != A`, `GA != A` when Gate A exists) and `review_clearances` (`BEFORE INSERT`: `P != GA`, `P != R`, `A != R`, and `GA != R` when Gate A exists).
5. **Audit attribution:** Every clearance, rejection, denial (including SoD violations), expiry, invalidation, and consumption appends a hash-chained `AuditEvent` with `payment_id`, `actor_type`, `actor_id`, `correlation_id`, `review_clearance_id`, `approval_id`, `review_phase`, `bound_payload_hash`, and `decision_reason`.

---

## 7. Relationship Summary: Approval vs. Review vs. Execution

- **Approval does NOT equal review clearance:** An `approver` signing `finguard.approval.v1` never creates a `review_clearances` record and cannot review their own approval.
- **Review clearance does NOT equal execution authorization:** Clearing Gate A moves `pending_review -> gateway_approved`; clearing Gate B marks `review_clearances.status = 'cleared'`. Neither creates a `Transaction` or `LedgerEntry`.
- **Neither replaces the Security Gateway:** Stage 3 Gateway invariants are evaluated at proposal time **and** re-verified live inside Execution `Tx1`.
- **Execution requires ALL gates simultaneously** under canonical PostgreSQL row locks inside one atomic transaction.

---

## 8. Resolved Owner Decisions & Remaining Phase 4B Clarifications

**Resolved in Phase 4A Finalization:**
- **Signing algorithm:** `HMAC-SHA256` (Python stdlib `hmac` + `hashlib`; zero new dependencies; schema retains `signing_algorithm` / `key_id` agility for potential future Ed25519).
- **TTL defaults:** `FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` and `FINGUARD_BANK_REVIEW_TTL_SECONDS = 900` (independently configurable exact positive integers).
- **Review permission & `U1`:** Dedicated 17th permission `payments:review` granted solely to existing `approver` principal type (no new HTTP principal type; [ADR 0006](adr/0006-principal-authorization.md) amended).
- **Gate B scope:** Mandatory for **every** `approved` payment — zero exceptions.
- **Strict SoD (all 6 Gate A rules finalized):** `P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, `A != R` (requiring 3 distinct `approver` `principal_id`s for Gate A payments, using existing `approver` principal type + `payments:review`), plus `E != P`, `E != A`, `E != R`, `E != GA`, and `Rev != E/A/R/GA/P`.
- **Approval revocation & admin emergency revocation:** Issuing `approver` or peer `approver` (`POST /api/v1/approvals/{approval_id}/revoke`, `payments:approve`); `admin` emergency revocation **retained on `POST /api/v1/payments/{payment_id}/cancel`** (`payments:cancel`, mandatory non-empty reason, `payment.approval.emergency_revoked`, `revocation_kind = 'admin_emergency'`; no 18th permission and no separate endpoint).
- **Gate B rejection:** `approved -> rejected` (NOT `approved -> failed`), implemented in planned migration `0015_payment_execution_transitions.py`.

**Remaining Clarifications Before Implementing Specific Phase 4B+ Features:**
1. **High-value reversal dual-control threshold & workflow:** See [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md) §6.2 — no threshold is invented; unconfigured threshold must fail closed before high-value reversal is enabled.
2. **Future Ed25519 upgrade:** Remains optional future work requiring separate owner approval for the `cryptography` dependency and external key-custody design.

---

## 9. Planned Approval & Review Schema (Summary)

Detailed migration planning (including actual Alembic head `0012_proposal_attempt_windows` adjustment) lives in [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md) §8:
- **`approvals`** (`0013_approvals_and_reviews.py`) — immutable canonical payload, version, `signing_algorithm`, `key_id`, `payload_hash`, `signature`, `approver_type`, `approver_id`, `issued_at`, `expires_at`, `payment_id` FK, `gateway_decision_audit_id` FK, `audit_event_id` FK, mutable `(status, consumed_at, revoked_at, revocation_reason, updated_at)`.
- **`review_clearances`** (`0013_approvals_and_reviews.py`) — `review_phase` (`gateway_exception_review | pre_execution_review`), `payment_id` FK, nullable `approval_id` FK (NOT NULL iff `pre_execution_review`), `bound_payload_hash`, `reviewer_type`, `reviewer_id`, `decision_reason`, `reviewed_at`, `expires_at`, `audit_event_id` FK, mutable `(status, invalidated_at, invalidation_reason, consumed_at, updated_at)`.
- **`payments.approval_id`** — gains `ON DELETE RESTRICT` FK to `approvals.id` and `UNIQUE` constraint (where non-null).
- **Column grants & triggers** (`0015_payment_execution_transitions.py`, `0016_approval_grants.py`) — enforced in lockstep with `infra/db/grants.sql`, `services/bank/app/db_security.py`, and `services/bank/tests/db_security/test_roles.py`.
