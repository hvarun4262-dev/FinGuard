# ADR 0010: Signed, Payload-Bound Human Approvals

- **Status:** Owner Decisions Incorporated — Stage 4 Phase 4A Finalization (Pending Final Architecture Review; No Code/Migrations Implemented)
- **Date:** 2026-12-24
- **Related Migration (Planned):** `0013_approvals_and_reviews` (depends on verified head `0012_proposal_attempt_windows`; followed by `0014_execution_fingerprint`, `0015_payment_execution_transitions`, `0016_approval_grants`; see [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md) §8)

## Context

FinGuard completed Stage 3 with a fail-closed, deterministic Security Gateway ([ADR 0007](0007-fail-closed-gateway.md), [ADR 0008](0008-decision-precedence-and-reservations.md), [ADR 0009](0009-deterministic-policy-engine.md)) that evaluates `proposed` payments against live PostgreSQL records (`POL-001`–`POL-007`) and transitions valid proposals to `gateway_approved` (or `pending_review` when manual exception review is required). The Gateway permanently sets `SecurityDecision.authorizes_execution = False`.

In Stage 4, a `gateway_approved` payment requires an explicit human approval before it may proceed to independent pre-execution review and execution. Without cryptographic binding between the approval artifact and the exact payment parameters, several attacks become possible:

1. **Parameter tampering / TOCTOU:** An approval recorded loosely by `payment_id` alone could be reused if any financial field, invoice reference, beneficiary coordinate, or policy context were mutated after approval (including by a bug or privileged DB modification).
2. **Forged approval rows:** A runtime bug or SQL write could insert a fake `approvals` row referencing a `gateway_approved` payment without passing through the Bank Service signing boundary.
3. **Approval replay & concurrency:** A valid approval could be presented twice or consumed concurrently by two execution requests to produce duplicate ledger postings.
4. **Stale or withdrawn approvals:** An approval that expired after issuance or was revoked by an authorized human could still execute if checked only when issued.
5. **Key compromise or unknown keys:** Hardcoded keys, keys stored in PostgreSQL, or missing key rotation prevent recovering from secret exposure or validating historical approvals.

Project constraints ([AGENTS.md](../../AGENTS.md)) require zero software budget, minimal dependencies, no external paid KMS/HSM infrastructure, no signing secrets in PostgreSQL or source control, and explicit discussion before introducing any new technology or dependency (currently `services/bank/pyproject.toml` contains no third-party cryptography library).

## Considered Alternatives

1. **Unsigned Database Row (`approved_by` + timestamp only):**
   - *Rejected:* Provides zero cryptographic tamper evidence against direct database modification, row forgery, or detached parameter mutation; fails `AGENTS.md` §4 ("Cryptographically bind human approvals to exact transaction details").
2. **JWT / JWS Using a Third-Party Library (e.g., `PyJWT`):**
   - *Rejected:* Conflicts with Approved Decision #6 ([ADR 0006](0006-principal-authorization.md)) avoiding JWT dependencies and introduces avoidable algorithm-confusion (`alg: none`, key confusion) attack surface.
3. **Asymmetric Ed25519 Signatures (via external `cryptography` package):**
   - *Deferred as Recommended Upgrade Path (Not Baseline):* Ed25519 provides stronger non-repudiation because the Bank Service verifier needs only a public key while human approvers hold distinct private keys externally. However, Ed25519 requires adding the third-party `cryptography` package (which is not currently in `services/bank/pyproject.toml`) and client-side key-custody UX for human approvers. Per `AGENTS.md` §2 & §6, a new dependency must not be introduced without explicit owner approval. The Stage 4 approval schema includes explicit `signing_algorithm` and `key_id` columns so Ed25519 can be added later without breaking historical records.
4. **External Paid KMS / HSM / Cloud Signing Service:**
   - *Rejected:* Violates zero-budget and local lightweight constraints.
5. **HMAC-SHA256 with Key-ID Keyring (Python stdlib `hmac` + `hashlib`):**
   - *Selected (Owner Decision):* Zero new dependencies, zero external infrastructure, matches FinGuard's existing stdlib cryptographic pattern (`auth.py` SHA-256 + `hmac.compare_digest`; `audit_event.py` canonical JSON + SHA-256; `configuration.py` canonical JSON + SHA-256), supports multi-key rotation via `key_id`, and keeps all secrets strictly in environment configuration outside PostgreSQL and source control. Do **not** introduce the `cryptography` package or Ed25519 during Stage 4 Phase 4A.

## Decision

FinGuard adopts **versioned, canonical, HMAC-SHA256 signed payload-bound approvals** (with schema-level algorithm agility for a future owner-approved upgrade to Ed25519), stored in a dedicated `approvals` table and independently verified at issuance, review, and execution time.

### 1. Canonical Payment Payload & Versioning

- **Canonicalization version:** Explicit string field `canonical_version = "finguard.approval.v1"` included inside both the database row and the signed bytes. Any future change to field set, encoding, or hashing increments the version (`v2`, etc.); verifiers dispatch strictly on known versions and **fail closed** on unknown versions.
- **Deterministic serialization:** Canonical UTF-8 JSON using `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`, matching `compute_audit_event_hash()` (`services/bank/app/models/audit_event.py`) and `compute_policy_configuration_hash()` (`services/bank/app/policy/configuration.py`). No floating-point values, no naive timestamps (UTC ISO-8601 only), exact integer `amount_minor` (`INR` paise per [ADR 0003](0003-currency-and-minor-units.md)), lowercase canonical UUID strings.
- **Bound fields in `v1`:**
  - `canonical_version`, `approval_id`, `payment_id`, `payment_reference`, `payment_idempotency_key`
  - `invoice_id`, `invoice_number`, `invoice_amount_minor`, `invoice_currency`, `invoice_due_date`
  - `source_account_id`, `source_account_number`
  - `beneficiary_id`, `beneficiary_code`, `beneficiary_bank_coordinates_hash` (SHA-256 of canonicalized `bank_name`, `bank_account_number`, `routing_code`, `currency` — binds exact destination bank account **without** exposing raw bank coordinates in approvals or audit logs!)
  - `amount_minor`, `currency`, `purpose` (canonical string or `null`)
  - `proposed_by_type`, `proposed_by_id`
  - `gateway_decision_audit_id`, `gateway_policy_config_version`, `gateway_policy_config_hash`
  - `approver_type`, `approver_id`, `issued_at`, `expires_at`
- **Payload digest:** `payload_hash = sha256(canonical_payload_bytes).hexdigest()` (64 lowercase hex chars).
- **Domain-separated signing input:**
  ```text
  signing_input = "finguard:approval:v1\n"
                  + signing_algorithm + "\n"
                  + key_id + "\n"
                  + payload_hash
  ```
  Domain separation prevents cross-protocol MAC substitution between approval signatures, audit hashes, and policy-config hashes.

### 2. Cryptographic Signing & Verification

- **Algorithm (`signing_algorithm`):** `"HMAC-SHA256"` using Python stdlib `hmac.new(secret_bytes, signing_input.encode("utf-8"), hashlib.sha256).hexdigest()` (64 lowercase hex chars). Only the trusted Bank Service signing component may access signing secrets.
- **Trusted issuance & no client-supplied crypto metadata:** Signing requests must originate from an authenticated, authorized human `approver` (`payments:approve`). The server derives `approver_type` and `approver_id` strictly from the authenticated `Principal`, and never trusts client-supplied signatures, `approver_id`s, `key_id`s, `payload_hash`es, or signing metadata.
- **Constant-time verification:** Always compare digests with `hmac.compare_digest(expected_sig, stored_sig)`.
- **Independent recomputation (never trust stored hashes blindly):** During Gate B pre-execution review AND inside execution Transaction 1, the Bank Service **reconstructs** the canonical payload from live, row-locked PostgreSQL records (`Payment`, `Invoice`, `Account`, `Beneficiary`, linked Gateway `AuditEvent`), recomputes `payload_hash`, verifies `recomputed_hash == approval.payload_hash`, resolves the signing secret strictly by `approval.key_id` from server configuration, recomputes the signature, and checks `hmac.compare_digest`.
- **Fail-closed verification:** Any unknown `canonical_version`, unknown `signing_algorithm`, unknown or untrusted `key_id`, missing keyring configuration, hash mismatch, or signature mismatch causes verification to fail closed (HTTP `409`/`403` + sanitized `AuditEvent(outcome='denied' | 'error')`), never proceeding to execution.
- **Authenticity vs. Non-Repudiation (Explicit Limitation):** HMAC-SHA256 provides **authenticity and integrity within the trusted Bank Service boundary**. It does **not** provide individual human cryptographic non-repudiation because the Bank Service itself possesses the shared signing secret. The append-only, hash-chained `audit_events` trail (`AuditService.append_event()`) establishes the authenticated human `Principal` identity (`actor_type = 'approver'`, `actor_id`, `correlation_id`) that requested and authorized issuance of each approval. Schema-level `signing_algorithm` and `key_id` preserve algorithm agility for a possible future owner-approved Ed25519 upgrade.

### 3. Signing Key Management & Rotation

- **Zero DB / source-control storage:** Signing secrets are loaded strictly from server environment configuration (e.g., `FINGUARD_BANK_APPROVAL_SIGNING_ACTIVE_KEY_ID` and `FINGUARD_BANK_APPROVAL_SIGNING_KEYS` mapping `key_id -> SecretStr` containing base64/hex >= 32 random bytes from `secrets.token_bytes(32)`). Never stored in PostgreSQL, Alembic migrations, `AuditEvent.details`, logs, HTTP responses, or `.env.example` / Git.
- **Rotation semantics:**
  - Each key entry has an immutable `key_id` (e.g., `"appr-k2026-12-a"`), `algorithm`, `secret` (`SecretStr`), `status` (`active_signing | verify_only | retired_untrusted`), and `not_before` / `not_after` timestamps.
  - At most **one** key is `active_signing` for issuing new approvals.
  - Previous keys are demoted to `verify_only` so historical approvals signed with that `key_id` remain verifiable until consumed, expired, or explicitly retired.
  - **Compromised keys** are immediately marked `retired_untrusted` (or removed from config). Verification for any `key_id` that is missing or `retired_untrusted` **fails closed** immediately — preventing any forged approval under a compromised key from executing, and requiring affected unexecuted `approved` payments to be cancelled/failed and re-proposed and re-approved under the new active key.
- **Minimum entropy & startup checks:** Reject blank, duplicate `key_id`, or `< 32`-byte secrets fail-closed (keeping `/health` operational while refusing approval issuance/verification, consistent with Stage 3 `PolicyConfiguration` fail-closed loading).

### 4. Lifecycle: Expiration, Revocation, and Single-Use Consumption

- **Approval statuses (separate from `PaymentStatus`):**
  - `active` — issued, verified, unexpired, unrevoked, not yet consumed.
  - `consumed` — atomically used inside Transaction 1 of payment execution (**terminal**).
  - `revoked` — explicitly revoked by authorized actor, voided on payment cancellation, or invalidated by Gate B review rejection (**terminal**).
  - `expired` — `now >= expires_at` evaluated dynamically at verification time and/or persisted terminally by cleanup/failure Transaction 2 (**terminal**).
- **Execution-time expiration check & explicit TTL default (Owner Decision):**
  - Default TTL: **`FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900`** (15 minutes; independently configurable from `FINGUARD_BANK_REVIEW_TTL_SECONDS = 900`). Validated as an exact positive integer (`>= 1`); zero, negative, bool, float, or malformed values are rejected fail-closed.
  - Approval expiry (`expires_at = issued_at + approval_ttl_seconds`) uses timezone-aware UTC timestamps (`app.clock.utc_now()`).
  - Expiration (`evaluated_at < approval.expires_at`, strictly `<`, so at `expires_at` the approval is expired) is **always** re-checked during Gate B review and inside Transaction 1 under lock — never only at issuance.
  - Expired approvals cannot execute. Reissuing an approval after expiry creates a **new** audited lifecycle event (and new `Payment` proposal since `payments.approval_id` is write-once), never silently mutating historical records.
- **Revocation (Owner Decision):**
  - Revocation authority: (1) the issuing `approver` (`approver_id == approval.approver_id`, `POST /api/v1/approvals/{approval_id}/revoke`, `payments:approve`), (2) another authorized peer `approver` (`POST /api/v1/approvals/{approval_id}/revoke`, `payments:approve`), or (3) an `admin` performing **emergency revocation** — **retained on existing `POST /api/v1/payments/{payment_id}/cancel`** with existing **`payments:cancel`** permission (no 18th permission and no separate emergency-revocation endpoint; preserves the exact 17-permission catalogue and route-permission matrix), requiring authenticated `admin` identity, a mandatory non-empty reason, and distinguishable audit event **`payment.approval.emergency_revoked`** with **`revocation_kind = 'admin_emergency'`**.
  - A `consumed` approval **cannot** be revoked. Revoked approvals (`status == 'revoked'` or `revoked_at IS NOT NULL`) can **never** execute. Revocation never modifies signed payload bytes or historical signatures.
  - Revocation is serialized with execution via canonical PostgreSQL `FOR UPDATE` row locks, atomically updating `approvals.status = 'revoked'`, invalidating Gate B `review_clearances`, releasing `payment_reservations` (`active -> released`), cancelling the unexecuted `Payment` (`approved -> cancelled`), and appending the immutable audit event.
- **Single-use & concurrency protection:**
  - `approvals` has a partial unique index preventing more than one `active` or `consumed` approval per `payment_id`.
  - `payments.approval_id` gains a foreign key (`ON DELETE RESTRICT`) and unique constraint (1:1 active/settled binding).
  - Inside Transaction 1, the Bank Service locks `approvals` `FOR UPDATE`, asserts `status == 'active'`, transitions `status = 'consumed'` (`consumed_at = utc_now()`), and PostgreSQL enforces legal transitions (`active -> consumed | revoked | expired`; terminal states immutable) and uniqueness so two concurrent executions **cannot both consume** the same approval.

## Consequences & Trade-Offs

### Positive
- Zero new third-party dependencies, zero paid services, and full alignment with [ADR 0006](0006-principal-authorization.md) stdlib cryptographic conventions.
- Strong tamper evidence binding approvals to exact payment, invoice, account, beneficiary bank-coordinate hash, proposer, approver, and Stage 3 gateway policy configuration hash.
- Clean key rotation and fail-closed revocation without storing secrets in PostgreSQL.
- Schema-level `signing_algorithm` and `key_id` enable future migration to asymmetric Ed25519 without breaking historical auditability.

### Negative / Costs
- **Symmetric-key trust boundary (HMAC-SHA256 limitation):** Because HMAC-SHA256 uses a shared secret, the Bank Service process itself holds both signing and verification capability. It defeats DB tampering, client parameter tampering, and AI-agent forgery, **but does not provide cryptographic non-repudiation against a compromised Bank Service host/process** that can read the signing key environment variable.
- If a compromised key is removed (`retired_untrusted`), legitimately issued unexecuted approvals signed by that key must be re-issued after cancellation/new proposal.
- Requires operator discipline to inject distinct high-entropy keys outside source control and rotate them before expiry.

### Mitigations
- Strictly restrict Bank Service host/env access; never log secrets (`_SENSITIVE_AUDIT_KEYS` + redaction tests); use `SecretStr`.
- Record every issuance, verification failure, revocation, expiry, and consumption in the existing hash-chained `audit_events` trail (`AuditService.append_event()`).
- Document Ed25519 upgrade path explicitly for owner review if third-party non-repudiation is later required (requires owner approval for the `cryptography` dependency and client-side signing workflow).

## Security Considerations

- **No raw bank coordinates in signed envelope or audit logs:** Only `beneficiary_bank_coordinates_hash` (SHA-256) enters the canonical payload and verification checks.
- **No secret leakage:** Signing keys, `signing_input` secrets, and `Authorization` tokens never enter `AuditEvent.details`, HTTP responses, or logs.
- **Database defense-in-depth:** `finguard_bank_runtime` receives `SELECT, INSERT` and column-level `UPDATE (status, consumed_at, revoked_at, revocation_reason, updated_at)` only; all payload/signature/key/actor/expiry columns are immutable by both column grants and `BEFORE UPDATE` triggers; `DELETE`/`TRUNCATE` remain denied.
- **No client-supplied approvals or signatures:** `POST /api/v1/payments/{id}/approve` derives `approver_type`, `approver_id`, `issued_at`, `canonical_payload`, `payload_hash`, `key_id`, and `signature` strictly server-side from the authenticated `Principal` and live row-locked database state (under the HMAC-SHA256 baseline). Callers cannot inject `payload_hash`, `signature`, `key_id`, or `approver_id`.

## Related Documents

- [APPROVAL_MODEL.md](../APPROVAL_MODEL.md)
- [AUTHORIZATION_MODEL.md](../AUTHORIZATION_MODEL.md)
- [THREAT_MODEL.md](../THREAT_MODEL.md)
- [ADR 0003: Currency and Minor-Unit Monetary Representation](0003-currency-and-minor-units.md)
- [ADR 0005: Append-Only Enforcement and Double-Entry Integrity](0005-append-only-enforcement.md)
- [ADR 0006: Principal Categories and Route-Level Authorization](0006-principal-authorization.md)
- [ADR 0007: Fail-Closed Deterministic Security Gateway](0007-fail-closed-gateway.md)
- [ADR 0011: Separation of Duties](0011-separation-of-duties.md)
