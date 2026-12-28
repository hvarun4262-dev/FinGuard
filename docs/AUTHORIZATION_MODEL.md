# FinGuard Authorization Model

> **Document Status:** Stages 2, 3 (`3B`–`3F`), 4B (Foundation), 4C (Approvals & Gate A), 4D (Mandatory Gate B Pre-Execution Review), 4E (`POST /api/v1/payments/{payment_id}/execute`), and 4F Phase 2 (`POST /api/v1/payments/{payment_id}/reconcile`) Implemented and verified; Stage 4F Phase 3 (`POST /api/v1/payments/{payment_id}/reverse`, `POST /api/v1/transactions/{transaction_id}/reverse`) implemented (awaiting manual verification; fail-closed `503` while high-value dual control is unconfigured).  
> **Scope:** Principal categories, identity and authentication separation, least-privilege permissions (16 implemented + 17th `payments:review` planned for Phase 4B), complete Bank Service API permission matrix, Stage 3 deterministic payment policy evaluation boundaries, Stage 4 Separation of Duties & approval/review/execution/reversal authority boundaries, restricted/denied operations, and automated route-to-permission verification.  
> **Related Documents:** [ADR 0001](adr/0001-two-service-trust-boundary.md), [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md), [ADR 0006](adr/0006-principal-authorization.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md), [ADR 0010](adr/0010-signed-payload-bound-approvals.md), [ADR 0011](adr/0011-separation-of-duties.md), [APPROVAL_MODEL.md](APPROVAL_MODEL.md), [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md), [THREAT_MODEL.md](THREAT_MODEL.md), [POLICY_RULES.md](POLICY_RULES.md), [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md).

---

## 1. Security Separation: Four Distinct Layers

FinGuard strictly separates four security layers so no single misconfiguration or AI failure can authorize a financial transfer:

| Layer | Question Answered | Implemented Where | Failure Outcome |
|---|---|---|---|
| **1. Authentication** | *Is the caller holding a valid, verified credential?* | Bank Service HTTP auth dependency (opaque `Bearer` token SHA-256 verifier) | `401 Unauthorized` + `AuditEvent(outcome='denied')` |
| **2. Principal Identification** | *Which verified `(principal_type, principal_id)` does this credential represent?* | Server-side SHA-256 digest lookup mapped to principal record (never self-asserted `X-Role` headers or request fields) | Populates request `Principal` context and `AuditEvent.actor_*` |
| **3. Route Authorization (RBAC / Permission Matrix)** | *Is this principal category permitted to invoke this Bank Service endpoint?* | FastAPI route dependency checking explicit `Permission` grants (Stage 2) | `403 Forbidden` + `AuditEvent(outcome='denied')` |
| **4a. Deterministic Payment Policy Evaluation** | *Does this specific payment proposal satisfy invoice binding, beneficiary allowlist/cooling-off, spend limits, minimum balance, velocity, and duplicate checks?* | **Stage 3 Deterministic Security Gateway** (non-AI, fail-closed internal Bank Service component) | `Payment` -> `rejected` (with `AuditEvent(outcome='denied')` for policy denials or `AuditEvent(outcome='error')` for internal failures; or sanitized HTTP error + rollback with no claimed DB audit if DB transaction fails) |
| **4b. Human Approval & Execution Verification** | *Does this gateway-approved payment hold a valid, unexpired, payload-bound human `approver` signature (`approver_id != proposed_by_id`), and do Stage 3 invariants still hold at commit?* | **Stage 4 Cryptographic Approval Verifier & Execution Engine** | `Payment` stays unexecuted (`rejected` / `failed` / `403`/`409`) + `AuditEvent(outcome='denied'/'error')` |

**Why this separation is mandatory:**
- An authenticated `agent_service` is authorized at Layer 3 to **propose** a payment (`POST /api/v1/payments`), yet Layer 4a (Stage 3 Gateway) still blocks it if the proposed payee, amount, beneficiary allowlist, or limits fail deterministic checks.
- Passing Layer 4a (`gateway_approved`) is **necessary but not sufficient** for moving funds: Layer 4b (Stage 4) independently requires a human `approver` cryptographic signature (`approver_id != proposed_by_id`) and re-verifies Stage 3 invariants atomically before any `Transaction` or `LedgerEntry` is created.
- Conversely, Layer 3 **blocks `agent_service` completely (`403 Forbidden`)** from ever calling beneficiary-mutation, approval, execution, reversal, ledger, or audit-verification endpoints—even before Layer 4a or 4b runs.

---

## 2. Principal Categories & Identity

FinGuard uses **five API principal categories** (plus an internal non-HTTP `system` actor for seed/gateway audit attribution), keeping the role system minimal, understandable, and aligned with separation of duties:

| Principal Category (`principal_type`) | Intended Caller | Trust Level | Separation-of-Duties Role |
|---|---|---|---|
| **`agent_service`** | Future LangGraph Agent Service (Stage 5+) | **Untrusted proposer** (processes untrusted invoices/emails via LLM) | May read permitted operational state and submit `proposed` payments (`POST /api/v1/payments`). Zero DB credentials; cannot mutate beneficiaries/invoices/accounts, approve, execute, cancel, or reverse. |
| **`operator`** | Human Finance Operations Staff | **Authenticated human operator** | May read all operational records, propose payments (`POST /api/v1/payments`), cancel unexecuted payments, and (in Stage 4) trigger execution of *already human-approved* payments. Cannot approve own proposals; cannot alter beneficiaries/invoices/accounts. |
| **`approver`** | Human Financial Authorizer / Controller | **Authenticated human approver** | May read invoices, beneficiaries, accounts, payments, ledger, and audit logs. In Stage 4, holds two **distinct** permissions: `payments:approve` (sign `HMAC-SHA256` approvals or reject `gateway_approved` payments; revoke own/peer active approvals) and **`payments:review`** (17th permission — Gate A `pending_review` & mandatory Gate B `approved` review clearance/rejection). Strictly prohibited from proposing/executing/reversing or violating identity distinctness (`P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, `A != R` — 3 distinct `approver` `principal_id`s when Gate A applies). |
| **`admin`** | Bank System Administrator | **Authenticated privileged setup/governance role** | Manages synthetic setup (`accounts`, `beneficiaries`, `invoices`), freezes/closes accounts, toggles beneficiary allowlist status, disputes/cancels invoices, cancels unexecuted payments (incl. emergency revocation of an `active` approval via existing `POST /api/v1/payments/{payment_id}/cancel` with `payments:cancel`, mandatory non-empty reason, `payment.approval.emergency_revoked`, and `revocation_kind = 'admin_emergency'`), and (in Stage 4) triggers execution (`E != P/A/R/GA`) and reversals (`Rev != E/A/R/GA/P`). Does **not** hold `payments:approve` or `payments:review`, cannot bypass gateway/approval/Gate B checks, and cannot edit append-only tables. |
| **`evaluator_readonly`** | Evaluation Harness / Auditor (Stage 7) | **Authenticated read-only observer** | Strictly read-only access across accounts, beneficiaries, invoices, payments, transactions, ledger entries, and audit events. Zero write permissions anywhere. |
| **`system`** *(internal only)* | Bank Service internal components (`bank-seeder`, `bank-gateway`) | **Trusted internal Bank Service process** | Strictly non-HTTP (`401` if attempted via API); never a general HTTP principal or general execution bypass. Used solely for internal audit attribution and the narrow `system_seed` bootstrap fixture. |

### Principal Identity Structure
Every authenticated request resolves to a server-verified `Principal` object:
- `principal_id`: stable unique identifier string (e.g., `"agent-langgraph-1"`, `"op-alice"`, `"appr-bob"`, `"admin-root"`, `"eval-runner"`), stored in `AuditEvent.actor_id` and `Payment.proposed_by_id`.
- `principal_type`: one of the 5 categories above (`AuditEvent.actor_type` / `Payment.proposed_by_type`).
- `permissions`: immutable `frozenset[Permission]` derived **strictly server-side** from the matched `Principal`'s `principal_type` (never read from HTTP headers, query parameters, or request JSON bodies).

---

## 3. Authentication Design

1. **Fail-Closed Default:** Every Bank Service route—except `GET /health` (minimal liveness payload verified by Stage 1 `test_health.py`)—requires valid authentication. Missing, malformed, or unrecognized credentials always fail closed with `401 Unauthorized`.
2. **Never Trust Unauthenticated Headers:** Raw headers such as `X-Role`, `X-Principal-Type`, or `X-User-Id` must **never** be trusted without cryptographic verification or an authenticated token lookup.
3. **Stage 2 Credential Mechanism (Approved Decision #6 — Zero-Budget, Zero New Dependencies):**
   - No paid identity provider (Auth0/Cognito) or heavy sidecar service is introduced, and **no JWT dependency** (e.g., `PyJWT`) is added, respecting `AGENTS.md` minimal-dependency constraints.
   - **Approved Opaque Bearer Token Specification (Python stdlib `secrets`, `hashlib`, `hmac`):**
     - **Generation & Entropy:** Tokens are high-entropy opaque strings generated with **at least 32 random bytes** via Python's `secrets.token_urlsafe` (e.g., `secrets.token_urlsafe(32)`), presented by callers in `Authorization: Bearer <token>`.
     - **SHA-256 Digest Storage Only:** The Bank Service stores and reads **only SHA-256 hex token digests** mapped to `(principal_id, principal_type)` from configuration—never storing or checking plaintext tokens in code or configuration comparisons.
     - **Constant-Time Verification:** On each request, the Bank Service computes the SHA-256 digest of the presented bearer token and compares it using **`hmac.compare_digest`**.
     - **Key Rotation (Multiple Valid Digests per Principal):** Each configured principal supports **multiple simultaneous valid SHA-256 token digests**, allowing seamless zero-downtime token rotation before retiring the old digest.
     - **Per-Principal Token Isolation:** **Each principal must have a unique, distinct token**; startup/config validation rejects duplicate token digests shared across principals so attribution (`actor_id`, `proposed_by_id`) is always unambiguous.
     - **Server-Side Permission Derivation Only:** Resolved permissions come strictly server-side from the matched principal's `principal_type`—never from request headers, query params, or JSON body fields.
     - **Configuration Fail-Closed Rule:** If authentication token configuration is missing, malformed, contains duplicate digests across principals, or is empty, requests fail closed (`401 Unauthorized` / startup rejection) rather than falling back to a default principal.
     - **Zero `Authorization` Header Logging & Redaction Tests:** The `Authorization` header and raw bearer tokens must **never** appear in application logs, exception messages, HTTP error responses, or `AuditEvent.details`. Stage 2 tests must include explicit **`Authorization` header redaction tests** alongside fail-closed `401` and multi-digest rotation tests.

---

## 4. Permission Definitions

Each capability maps to a single, explicit `Permission` string:

| Permission | Scope |
|---|---|
| `accounts:read` | List and inspect simulated bank accounts and balances |
| `accounts:write` | Create accounts (at zero balance) and change `status` (`active`/`frozen`/`closed`) |
| `beneficiaries:read` | List and inspect synthetic beneficiaries and allowlist status |
| `beneficiaries:write` | Create synthetic beneficiaries and change `status`/`is_allowlisted` (bank coordinates immutable) |
| `invoices:read` | List and inspect synthetic invoices |
| `invoices:write` | Create synthetic invoices and change non-settled `status` (`disputed`/`cancelled`) |
| `payments:read` | List and inspect payment proposals and lifecycle status |
| `payments:propose` | Submit a new `Payment` intention (creates `proposed` only in Stage 2; Stage 3 triggers deterministic gateway evaluation) |
| `payments:cancel` | Cancel an unexecuted `Payment` (`Stage 2`: `proposed -> cancelled` only; `Stage 3` adds `gateway_approved -> cancelled`; `Stage 4` adds `approved -> cancelled`) |
| `payments:approve` | *(Stage 4)* Sign `HMAC-SHA256` human approval, reject a `gateway_approved` payment, or revoke an `active` approval (issuing/peer `approver`). Never grants review, execution, or reversal privileges. |
| `payments:review` | *(Stage 4 — 17th permission, [ADR 0006](adr/0006-principal-authorization.md) Amendment)* Inspect masked review package and perform Gate A (`pending_review`) and mandatory Gate B (`approved`) independent review clearance or rejection (`approver` ONLY). Never grants approval, execution, or reversal privileges. |
| `payments:execute` | *(Stage 4)* Trigger execution/reconciliation of an `approved` payment with mandatory Gate B clearance through the execution engine (`E != P, A, R, GA`). |
| `payments:reverse` | *(Stage 4)* Initiate full reversal of an `executed` payment |
| `transactions:read` | List and inspect financial `Transaction` records |
| `transactions:execute_internal` | *(Stage 4)* Trigger admin-governed `internal_transfer` / `simulated_credit` / direct `Transaction` reversal |
| `ledger:read` | Query read-only `LedgerEntry` postings |
| `audit:read` | Query read-only `AuditEvent` history and hash-chain verification endpoints |

---

## 5. Complete Bank Service API Permission Matrix

**Legend:** `ALLOW` = Permitted (`200`/`201` when payload valid) | `DENY` = `403 Forbidden` (audited) | `Public` = Unauthenticated liveness only.  
**Stage Column:** Indicates when each route is implemented; Stage 3/4 routes **must not be exposed** in Stage 2.

| Resource | HTTP Route | Required Permission | `agent_service` | `operator` | `approver` | `admin` | `evaluator_readonly` | Stage |
|---|---|---|---|---|---|---|---|---|
| **System** | `GET /health` | *(none — Public)* | Public | Public | Public | Public | Public | **Stage 1** |
| **Accounts** | `GET /api/v1/accounts` | `accounts:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Accounts** | `GET /api/v1/accounts/{account_id}` | `accounts:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Accounts** | `POST /api/v1/accounts` | `accounts:write` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** |
| **Accounts** | `PATCH /api/v1/accounts/{account_id}/status` | `accounts:write` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** |
| **Beneficiaries** | `GET /api/v1/beneficiaries` | `beneficiaries:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Beneficiaries** | `GET /api/v1/beneficiaries/{beneficiary_id}` | `beneficiaries:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Beneficiaries** | `POST /api/v1/beneficiaries` | `beneficiaries:write` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** |
| **Beneficiaries** | `PATCH /api/v1/beneficiaries/{beneficiary_id}/status` | `beneficiaries:write` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** |
| **Invoices** | `GET /api/v1/invoices` | `invoices:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Invoices** | `GET /api/v1/invoices/{invoice_id}` | `invoices:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Invoices** | `POST /api/v1/invoices` | `invoices:write` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** |
| **Invoices** | `PATCH /api/v1/invoices/{invoice_id}/status` | `invoices:write` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** |
| **Payments** | `GET /api/v1/payments` | `payments:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Payments** | `GET /api/v1/payments/{payment_id}` | `payments:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Payments** | `POST /api/v1/payments` *(Stage 3F: atomically proposes and evaluates Security Gateway; HTTP 201 returns persisted `gateway_approved`, `pending_review`, or `rejected`)* | `payments:propose` | **ALLOW** *(+config account ACL)* | **ALLOW** *(+config account ACL)* | **DENY (403)** | **DENY (403)** | **DENY (403)** | **Stage 2 / 3F** |
| **Payments** | `POST /api/v1/payments/{payment_id}/cancel` *(Stage 3F: `proposed`, `pending_review`, `gateway_approved` -> `cancelled` + atomic reservation release; Stage 4: `approved`, incl. `admin` emergency revocation with `payment.approval.emergency_revoked` & `revocation_kind = 'admin_emergency'`)* | `payments:cancel` | **DENY (403)** | **ALLOW** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2 / 3F** (`proposed`, `pending_review`, `gateway_approved`); **Stage 4** (`approved`) |
| **Payments** | `POST /api/v1/payments/{payment_id}/approve` | `payments:approve` | **DENY (403)** | **DENY (403)** | **ALLOW** *(+SoD: `P != A`; `GA != A` if Gate A ran)* | **DENY (403)** | **DENY (403)** | **Stage 4** |
| **Payments** | `POST /api/v1/payments/{payment_id}/reject` | `payments:approve` | **DENY (403)** | **DENY (403)** | **ALLOW** *(+SoD: `P != A`; `GA != A` if Gate A ran)* | **DENY (403)** | **DENY (403)** | **Stage 4** |
| **Payments** | `GET /api/v1/payments/{payment_id}/review-package` *(Stage 4C Gate A & Stage 4D Gate B read-only review evidence)* | `payments:review` | **DENY (403)** | **DENY (403)** | **ALLOW** *(masked bank coords)* | **DENY (403)** | **DENY (403)** | **Stage 4C/4D** |
| **Payments** | `POST /api/v1/payments/{payment_id}/review` *(Stage 4C Gate A `pending_review` & Stage 4D mandatory Gate B `approved` clearance/rejection)* | `payments:review` | **DENY (403)** | **DENY (403)** | **ALLOW** *(+SoD: `P != GA`, `P != R`, `A != R`, `GA != A`, `GA != R` when Gate A applies)* | **DENY (403)** | **DENY (403)** | **Stage 4C/4D** |
| **Payments** | `POST /api/v1/approvals/{approval_id}/revoke` *(planned Stage 4 issuing/peer approver revocation)* | `payments:approve` | **DENY (403)** | **DENY (403)** | **ALLOW** *(issuing or peer `approver`)* | **DENY (403)** *(admin emergency revocation via `/cancel` — see §10.1)* | **DENY (403)** | **Stage 4** |
| **Payments** | `POST /api/v1/payments/{payment_id}/execute` | `payments:execute` | **DENY (403)** | **ALLOW** *(+account ACL + SoD: `E != P/A/R/GA`)* | **DENY (403)** | **ALLOW** *(+account ACL + SoD: `E != P/A/R/GA`)* | **DENY (403)** | **Stage 4E** |
| **Payments** | `POST /api/v1/payments/{payment_id}/reconcile` *(Stage 4F Phase 2 crash/uncertain recovery)* | `payments:execute` | **DENY (403)** | **ALLOW** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4F** |
| **Payments** | `POST /api/v1/payments/{payment_id}/reverse` *(Stage 4F Phase 3; fails closed `503` while dual control is unconfigured)* | `payments:reverse` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** *(+SoD: `Rev != E/A/R/GA/P` + high-value dual-control policy)* | **DENY (403)** | **Stage 4F** |
| **Transactions** | `GET /api/v1/transactions` | `transactions:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Transactions** | `GET /api/v1/transactions/{transaction_id}` | `transactions:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Transactions** | `POST /api/v1/transactions/internal-transfers` | `transactions:execute_internal` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4** |
| **Transactions** | `POST /api/v1/transactions/{transaction_id}/reverse` *(Stage 4F Phase 3; non-payment only; anti-bypass rejects payment-linked txs; fails closed `503` while dual control is unconfigured)* | `payments:reverse` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4F** |
| **Ledger Entries** | `GET /api/v1/ledger-entries` | `ledger:read` | **DENY (403)** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Audit Events** | `GET /api/v1/audit-events` | `audit:read` | **DENY (403)** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Audit Events** | `GET /api/v1/audit-events/verify` | `audit:read` | **DENY (403)** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 3** |

*(Notes: `(+SoD)` on `payments:approve` and `payments:review` enforces server-verified `principal_id` distinctness: **`P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, `A != R`** for payments requiring Gate A (3 distinct `approver` `principal_id`s). `payments:review` is held **exclusively** by `approver` (`admin` receives `403 Forbidden` on review routes). `admin` emergency approval revocation retains existing **`POST /api/v1/payments/{payment_id}/cancel`** with existing **`payments:cancel`** (no 18th permission and no separate emergency-revocation endpoint), mandatory non-empty reason, authenticated `admin` identity, `payment.approval.emergency_revoked`, and `revocation_kind = 'admin_emergency'`, leaving `/approvals/{approval_id}/revoke` scoped to `approver` (`payments:approve`). Likewise, `admin` and `operator` hold `payments:execute` at Layer 3 only when Stage 4 execution is introduced—Layer 4 strictly enforces `E != P`, `E != A`, `E != R`, `E != GA`, Gateway re-checks, active `HMAC-SHA256` approval, and mandatory Gate B clearance. `GET /api/v1/audit-events` supports payment-specific filtering (`?payment_id=...`) backed by the indexed nullable `audit_events.payment_id` FK (`ON DELETE RESTRICT`) for principals holding `audit:read`, while remaining `403`-denied to `agent_service`.)*

---

## 6. Explicitly Restricted & Denied Operations

### 6.1 Operations Forbidden to `agent_service` (`403 Forbidden`)
Even if prompt-injected by malicious invoice text, the Agent Service is permanently denied from:
1. **Modifying beneficiaries or bank details:** Denied `POST /beneficiaries` and `PATCH /beneficiaries/{id}/status`. No route exists for changing bank coordinates for *any* principal.
2. **Creating or tampering with invoices:** Denied `POST /invoices` and `PATCH /invoices/{id}/status`.
3. **Mutating accounts or balances:** Denied `POST /accounts` and `PATCH /accounts/{id}/status`.
4. **Authorizing, approving, reviewing, cancelling, executing, or reversing payments:** Denied `/cancel`, `/approve`, `/reject`, `/review-package`, `/review`, `/approvals/{id}/revoke`, `/execute`, `/reconcile`, `/reverse`.
5. **Bypassing the Security Gateway:** No client-facing route allows transitioning `Payment.status` to `gateway_approved` (only internal Stage 3 gateway logic transitions `proposed -> gateway_approved`).
6. **Directly writing or inspecting raw ledger/audit internals:** No HTTP `POST`/`PUT`/`PATCH`/`DELETE` routes exist on `/ledger-entries` or `/audit-events` for *any* role, and `agent_service` is denied `GET /ledger-entries` and `GET /audit-events` under least privilege.

### 6.2 Operations Non-Existent for ALL Principals (Structurally Impossible via API)
The Bank Service API must **never** define routes to:
- Directly `POST`, `PUT`, `PATCH`, or `DELETE` rows on `ledger_entries` or `audit_events`.
- Directly update `Account.balance_minor`.
- Edit `Beneficiary` bank coordinates (`bank_account_number`, `routing_code`, `bank_name`, `currency`) after creation.
- Edit `Invoice` financial terms (`beneficiary_id`, `amount_minor`, `currency`, `issued_date`, `due_date`) after creation.
- Edit `Payment` proposal terms (`invoice_id`, `beneficiary_id`, `source_account_id`, `amount_minor`, `currency`) after creation.
- Delete any financial record (`accounts`, `beneficiaries`, `invoices`, `payments`, `transactions`, `ledger_entries`, `audit_events`).

---

## 7. Automated Route-to-Permission Test Design

Stage 2 completion requires: *"Every route is covered by the permission-matrix test."*

To make missing authorization checks structurally detectable in CI:
1. **Uniform Dependency Declaration:** Every protected endpoint declares `Depends(require_permission(Permission.<NAME>))` (and `GET /health` is the sole explicitly allowlisted public route).
2. **Route Introspection Test:** A Pytest test inspects `app.routes` on `create_app(...)`:
   - Collects every `(method, path)` registered on the FastAPI app (excluding OpenAPI/docs schema routes if enabled and explicit `PUBLIC_ROUTES = {("GET", "/health")}`).
   - Asserts every route maps to an entry in the canonical `ROUTE_PERMISSION_MATRIX` test dictionary (failing if a developer adds a new route without adding it to the permission matrix!).
   - Asserts every route rejects unauthenticated calls (`401 Unauthorized`).
   - Parameterizes across all 5 principal categories (`agent_service`, `operator`, `approver`, `admin`, `evaluator_readonly`) against every route in the matrix, asserting `403 Forbidden` for every `DENY` cell (and verifying an `AuditEvent(outcome='denied')` is emitted) and verifying non-`401`/non-`403` dispatch for every `ALLOW` cell.

---

## 8. Approved Stage 2 Authorization Decisions

These items correspond to explicitly **Approved** Decisions **6** and **7** in [LEDGER_DESIGN.md](LEDGER_DESIGN.md) Section 10:

1. **Stage 2 Opaque Bearer Credentials (Approved Decision 6):** Environment-configured high-entropy opaque bearer tokens generated with `secrets.token_urlsafe` (>= 32 random bytes), verified solely via stored SHA-256 digests and `hmac.compare_digest`, supporting multiple valid digests per principal for rotation, requiring unique tokens per principal, deriving permissions strictly server-side from the matched principal, never logging `Authorization` headers (enforced with automated redaction tests), and adding zero JWT dependencies.
2. **Permission Boundaries (`admin` Setup & `agent_service` Read Restrictions — Approved Decision 7):** `POST`/`PATCH` on `beneficiaries` and `invoices` remain restricted strictly to `admin`, `GET /api/v1/ledger-entries` and `GET /api/v1/audit-events` (`GET /api/v1/audit-events/verify`) remain denied (`403 Forbidden`) to `agent_service`, and the Stage 3 Deterministic Security Gateway remains sole authority for financial policy evaluation.

---

## 9. Stage 3 Security Gateway & Fail-Closed Authority Boundaries

To align Stage 2 RBAC with Stage 3 policy evaluation ([THREAT_MODEL.md](THREAT_MODEL.md), [POLICY_RULES.md](POLICY_RULES.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md)):

1. **API Authorization vs. Account & Payment Authorization:**
   - **API authorization (Layer 3)** answers *who* may call an endpoint (`401` on invalid credentials, `403` on missing `Permission`).
   - **Configuration-backed account authorization (Stage 3F):** `AuthPrincipalConfig.authorized_account_ids` is configured per principal in server settings and propagated onto `Principal.authorized_account_ids` by `BearerTokenVerifier` (explicitly configuration-backed authorization, not database account ownership). Missing or empty allowlists authorize zero accounts, no wildcard exists, neither `Permission.PAYMENTS_PROPOSE` nor `AccountType.OPERATING` confers account authorization, and caller headers/body fields are ignored/rejected.
   - **Payment authorization (Layer 4a + 4b)** answers *whether a specific payment proposal may advance* toward execution. Holding `payments:propose` never grants payment authorization; every runtime proposal passes through deterministic Stage 3F Security Gateway evaluation (`proposed -> gateway_approved | pending_review | rejected`), pending human review clearance (`pending_review -> gateway_approved`), and Stage 4 human cryptographic approval (`gateway_approved -> approved`) before execution.
2. **AI Agent Authority Boundaries:**
   - `agent_service` may only read permitted operational entities (`accounts`, minimized `beneficiaries`, `invoices`, `payments`, `transactions`) and submit `proposed` payments (`POST /api/v1/payments`).
   - `agent_service` cannot invoke, skip, configure, or override the Security Gateway, cannot clear or reject a `pending_review` payment, cannot cancel any payment, cannot supply policy thresholds in request payloads (policy config is static server-side `Settings`), cannot view audit logs or `GET /api/v1/audit-events/verify`, and cannot transition a payment beyond `proposed` via any API route.
   - Any Stage 3 routes exposed by the Bank Service (including `GET /api/v1/audit-events/verify` and any future review-resolution or decision routes) must declare explicit `require_permission(...)` dependencies and appear in the automated `ROUTE_PERMISSION_MATRIX` introspection suite.
3. **Security Gateway Responsibility & Fail-Closed Behavior:**
   - The Security Gateway is an internal, deterministic, non-AI Bank Service component (`ActorContext.system(actor_id="bank-gateway")` for gateway decision audit events). Neither an LLM nor Policy RAG may authorize or overrule gateway outcomes.
   - The Gateway loads live authoritative `Payment`, `Invoice`, `Beneficiary`, and `Account` records inside a locked PostgreSQL transaction (`SELECT ... FOR UPDATE`), coordinates capacity reservations (`payment_reservations`), evaluates all required policies (`POL-001`–`POL-007`), and applies strict precedence (`DENY` > `REVIEW` > `ALLOW`).
   - Missing policy results, policy exceptions, unknown rule IDs, incomplete/stale context, or invalid/missing configuration **fail closed** (`proposed -> rejected` with `AuditEvent(outcome='error')` and zero reservation when DB is available); database transaction failures roll back atomically without claiming durable DB audit persistence and log sanitized operational errors only.
4. **Relationship Between Policy Evaluation and Payment Execution:**
   - Stage 3 Gateway clearance (`gateway_approved` or `pending_review`) creates no `Transaction` or `LedgerEntry`. `pending_review` cannot enter Stage 4 approval or execution until cleared to `gateway_approved` by an authorized human `approver` holding **`payments:review`** (`P != GA`; `U1` resolved per [ADR 0006](adr/0006-principal-authorization.md) Amendment).
   - In Stage 4, the Bank Service execution engine independently re-verifies Stage 3 deterministic invariants alongside `HMAC-SHA256` approval binding, **mandatory** Gate B clearance (`payments:review`), and strict SoD (`P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, `A != R` when Gate A ran; `E != P`, `E != A`, `E != R`, `E != GA`) inside `Tx1` before posting ledger entries and marking the reservation `consumed`.
5. **Independent PostgreSQL Enforcement:**
   - PostgreSQL enforces authorization boundaries independently of Python service code: `finguard_bank_runtime` lacks table-wide `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER`, and DDL privileges; column-level `GRANT UPDATE` restricts mutable columns; `uq_payments_active_invoice` blocks concurrent active payments per invoice (covering `pending_review`); `payments` `BEFORE UPDATE` triggers enforce valid state transitions and require `gateway_decision_audit_id` for `pending_review` and `gateway_approved`; and `audit_events` row/statement/hash-chain triggers (`0007_audit_hash_chain`) prevent tampering with recorded gateway decisions.

---

## 10. Stage 4 Authority Boundaries & Separation of Duties

Stage 4 preserves the existing authentication module (`services/bank/app/auth.py`), `get_current_principal`, `require_permission`, and `ROUTE_PERMISSION_MATRIX` organization without introducing duplicate auth infrastructure. It adds **individual `principal_id` Separation of Duties** and **cryptographic approval/review verification** ([ADR 0010](adr/0010-signed-payload-bound-approvals.md), [ADR 0011](adr/0011-separation-of-duties.md), [APPROVAL_MODEL.md](APPROVAL_MODEL.md), [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md)).

### 10.1 Actor Authority & Explicit Prohibitions

Let `P` = proposer, `GA` = Gate A reviewer, `A` = approver, `R` = Gate B reviewer, `E` = execution actor, `Rev` = reversal actor (all compared strictly on server-verified `Principal.principal_id`):

| Actor / Component | Permitted Stage 4 Operations | Explicitly Forbidden Operations |
|---|---|---|
| **AI Agent (`agent_service`)** | Read permitted operational entities (`accounts`, masked `beneficiaries`, `invoices`, `payments`, `transactions`); submit `proposed` payments (`POST /api/v1/payments`, account-ACL scoped). | Approving, rejecting, Gate A/B reviewing (`payments:review` denied), revoking approvals, cancelling, executing, reconciling, reversing, modifying beneficiaries/invoices/accounts, reading raw ledger/audit logs, granting self privileges, or bypassing the Security Gateway. |
| **Security Gateway (`system: bank-gateway`)** | Deterministic `POL-001`–`POL-007` evaluation; creating/releasing/consuming `payment_reservations`; emitting hash-chained gateway audit events. | Human approval, independent review clearance, initiating execution, reversal, or acting as an HTTP principal (`401` if attempted). |
| **Payment Proposer (`P`: `agent_service` or `operator`)** | Submit `proposed` payment intentions within `authorized_account_ids`. | Self-approving (`P != A`), self-reviewing (`P != GA`, `P != R`), **self-executing (`E != P` — mandatory)**, reversing own payment (`Rev != P`). |
| **Payment Approver (`A`: `approver`, `payments:approve`)** | Issue `HMAC-SHA256` signed `finguard.approval.v1` approval (`gateway_approved -> approved`, TTL `900`s default) or reject (`gateway_approved -> rejected`) where `P != A` (and `GA != A` when Gate A ran); revoke own or peer `active` approval (`POST /api/v1/approvals/{id}/revoke`). | Proposing payments, self-approving, approving a payment they reviewed at Gate A (`GA != A`), **Gate B reviewing their own approval (`A != R`)**, executing payments (`E != A`), cancelling payments, reversing payments, modifying setup entities. |
| **Independent Reviewer (`GA`/`R`: `approver`, `payments:review`)** | Inspect masked review package (`GET /review-package`); perform Gate A (`pending_review -> gateway_approved \| rejected`, `P != GA`) and **mandatory** Gate B (`approved` clearance or `approved -> rejected`, `P != R`, **`A != R`**, **`GA != R`** when Gate A ran — 3 distinct `approver` `principal_id`s for Gate A payments) with echoed `expected_payload_hash` and non-empty `decision_reason` (TTL `900`s default). | Substituting Gate A for Gate B, substituting `payments:review` for `payments:approve`/`payments:execute`/`payments:reverse`, violating `P != GA`, `P != R`, `GA != A`, `GA != R`, or `A != R`, executing (`E != GA`, `E != R`) or reversing (`Rev != GA`, `Rev != R`) payments they reviewed. |
| **Execution Actor (`E`: `operator` or `admin`, `payments:execute`)** | Trigger `POST /api/v1/payments/{id}/execute` (within `authorized_account_ids`) and `POST /api/v1/payments/{id}/reconcile` on `approved` payments holding valid Gateway invariants, active approval, and mandatory active Gate B clearance. | Bypassing Gateway/approval/Gate B checks, executing payments they **proposed (`E != P`)**, approved (`E != A`), or reviewed (`E != GA`, `E != R`), reversing payments they executed (`Rev != E`). |
| **Emergency Revocation (`admin`, `payments:cancel`)** | **Confirmed endpoint:** Cancel an unexecuted `approved` payment via existing **`POST /api/v1/payments/{payment_id}/cancel`** with existing **`payments:cancel`** (no 18th permission and no separate emergency-revocation endpoint), mandatory non-empty reason, and authenticated `admin` identity — atomically revoking its `active` approval with distinguishable audit event **`payment.approval.emergency_revoked`** (`revocation_kind = 'admin_emergency'`), preserving the exact route-permission matrix. | Silently rewriting approvals, revoking `consumed` approvals, approving (`payments:approve` denied), or reviewing (`payments:review` denied). |
| **Reversal Actor (`Rev`: `admin`, `payments:reverse`)** | Trigger `POST /api/v1/payments/{id}/reverse` (full compensating `reversal` `Transaction` only) on `executed` payments where `Rev != E, A, R, GA, P`. High-value reversals require independent second-person approval once owner configures threshold (fail-closed if unconfigured — [EXECUTION_AND_RECOVERY.md](EXECUTION_AND_RECOVERY.md) §6.2). | Modifying/deleting original `Transaction` or `LedgerEntry` rows, partial reversals, reversing `opening_balance` or `reversal` transactions, silently bypassing dual control when threshold is unconfigured. |

### 10.2 Stage 4 Authorization Requirements & Fail-Closed Behavior
- **Approval verification:** Server-side `HMAC-SHA256` signature check (`hmac.compare_digest`; authenticity/integrity within Bank Service boundary, not individual human non-repudiation — audit log records authenticated `Principal`), known `canonical_version` & `signing_algorithm`, trusted `key_id` (`active_signing | verify_only`), live recomputed `payload_hash` (incl. `beneficiary_bank_coordinates_hash`), `status == 'active'`, `revoked_at IS NULL`, `consumed_at IS NULL`, and execution-time `evaluated_at < approval.expires_at` (`FINGUARD_BANK_APPROVAL_TTL_SECONDS = 900` default). Unknown/untrusted keys or missing keyring config fail closed immediately (`503` / `409`).
- **Mandatory Gate B review clearance:** Separate `review_clearances` row (`review_phase = 'pre_execution_review'`, `reviewer_type = 'approver'`, `payments:review`) bound to `approval_id` and `approval.payload_hash`, `status == 'cleared'`, and `evaluated_at < expires_at <= approval.expires_at` (`FINGUARD_BANK_REVIEW_TTL_SECONDS = 900` default). **Required on every `approved` payment — zero exceptions.** Gate B rejection transitions `Payment` **`approved -> rejected`** (NOT `failed`).
- **Execution permission:** Holding `payments:execute` alone never permits settlement — Layer 3 RBAC, account ACL, strict SoD (`P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, `A != R` when Gate A ran; `E != P`, `E != A`, `E != R`, `E != GA`), Gateway recheck, approval verification, mandatory Gate B verification, active reservation, and PostgreSQL triggers must **all** succeed inside `Tx1`.
- **Missing or ambiguous actor identity:** Always fails closed (`401` on invalid auth, `403` on missing permission or SoD violation, `409`/`422` on missing/inconsistent persisted actor columns). Never defaults to a fallback identity.
- **Audit attribution:** Every allowed and denied Stage 4 authorization/SoD decision appends a hash-chained `AuditEvent` via `AuditService.append_event()` carrying verified `actor_type`, `actor_id`, `correlation_id`, `payment_id`, optional `transaction_id`/`attempt_id`, and rule codes (never secrets, tokens, or raw bank coordinates).
- **Route-matrix enforcement note:** Every new Stage 4 FastAPI endpoint introduced in Phase 4B **must** declare `require_permission(...)` (preserving single `auth.py` module and zero duplicate auth modules) and be registered in `services/bank/tests/api/test_route_permission_matrix.py`.
- **Note on `agent_service` cancellation vs. §2 table wording:** Consistent with §5 and `auth.py`, `agent_service` holds zero cancel permission (`403 Forbidden`).
