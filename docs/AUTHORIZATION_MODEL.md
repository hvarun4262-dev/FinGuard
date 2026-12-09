# FinGuard Authorization Model

> **Document Status:** Stage 2 Domain Design Revision (Design-Only Specification)  
> **Scope:** Principal categories, identity and authentication separation, least-privilege permissions, complete Bank Service API permission matrix, restricted/denied operations, and automated route-to-permission verification.  
> **Related Documents:** [ADR 0001](adr/0001-two-service-trust-boundary.md), [ADR 0002](adr/0002-agent-has-no-bank-db-credentials.md), [ADR 0006](adr/0006-principal-authorization.md), [LEDGER_DESIGN.md](LEDGER_DESIGN.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md).

---

## 1. Security Separation: Four Distinct Layers

FinGuard strictly separates four security layers so no single misconfiguration or AI failure can authorize a financial transfer:

| Layer | Question Answered | Implemented Where | Failure Outcome |
|---|---|---|---|
| **1. Authentication** | *Is the caller holding a valid, verified credential?* | Bank Service HTTP auth dependency (`Bearer` / signed token verifier) | `401 Unauthorized` + `AuditEvent(outcome='denied')` |
| **2. Principal Identification** | *Which verified `(principal_type, principal_id)` does this credential represent?* | Server-side credential lookup / verified token claims (never self-asserted `X-Role` headers) | Populates request `Principal` context and `AuditEvent.actor_*` |
| **3. Route Authorization (RBAC / Permission Matrix)** | *Is this principal category permitted to invoke this Bank Service endpoint?* | FastAPI route dependency checking explicit `Permission` grants (Stage 2) | `403 Forbidden` + `AuditEvent(outcome='denied')` |
| **4. Financial Policy & Approval Decisions** | *Does this specific payment payload obey invoice binding, beneficiary allowlists, limits, and hold a valid cryptographic human approval?* | Stage 3 Deterministic Security Gateway & Stage 4 Cryptographic Approval Verifier | `Payment` -> `rejected` (or `403`/`422`) + `AuditEvent(outcome='denied')` |

**Why this separation is mandatory:**
- An authenticated `agent_service` is authorized at Layer 3 to **propose** a payment (`POST /api/v1/payments`), yet Layer 4 (Stage 3 Gateway) still blocks it if the proposed payee or amount disagrees with the authoritative invoice.
- Conversely, Layer 3 **blocks `agent_service` completely (`403 Forbidden`)** from ever calling beneficiary-mutation, approval, execution, or reversal endpoints—even before Layer 4 runs.

---

## 2. Principal Categories & Identity

FinGuard uses **five API principal categories** (plus an internal non-HTTP `system` actor for seed/gateway audit attribution), keeping the role system minimal, understandable, and aligned with separation of duties:

| Principal Category (`principal_type`) | Intended Caller | Trust Level | Separation-of-Duties Role |
|---|---|---|---|
| **`agent_service`** | Future LangGraph Agent Service (Stage 5+) | **Untrusted proposer** (processes untrusted invoices/emails via LLM) | May read permitted operational state and submit `proposed` payments (`POST /api/v1/payments`). Zero DB credentials; cannot mutate beneficiaries/invoices/accounts, approve, execute, cancel, or reverse. |
| **`operator`** | Human Finance Operations Staff | **Authenticated human operator** | May read all operational records, propose payments (`POST /api/v1/payments`), cancel unexecuted payments, and (in Stage 4) trigger execution of *already human-approved* payments. Cannot approve own proposals; cannot alter beneficiaries/invoices/accounts. |
| **`approver`** | Human Financial Authorizer / Controller | **Authenticated human approver** | May read invoices, beneficiaries, accounts, payments, ledger, and audit logs. In Stage 4, signs cryptographic approvals or rejects `gateway_approved` payments—strictly prohibited from proposing payments or self-approving (`approver_id != proposed_by_id`). |
| **`admin`** | Bank System Administrator | **Authenticated privileged setup/governance role** | Manages synthetic setup (`accounts`, `beneficiaries`, `invoices`), freezes/closes accounts, toggles beneficiary allowlist status, disputes/cancels invoices, cancels unexecuted payments, and (in Stage 4) initiates reversals. Still cannot bypass gateway/approval checks for vendor payouts or edit append-only tables. |
| **`evaluator_readonly`** | Evaluation Harness / Auditor (Stage 7) | **Authenticated read-only observer** | Strictly read-only access across accounts, beneficiaries, invoices, payments, transactions, ledger entries, and audit events. Zero write permissions anywhere. |
| **`system`** *(internal only)* | Bank Service internal components (`bank-seeder`, `bank-gateway`) | **Trusted internal Bank Service process** | Strictly non-HTTP (`401` if attempted via API); never a general HTTP principal or general execution bypass. Used solely for internal audit attribution and the narrow `system_seed` bootstrap fixture. |

### Principal Identity Structure
Every authenticated request resolves to a server-verified `Principal` object:
- `principal_id`: stable unique identifier string (e.g., `"agent-langgraph-1"`, `"op-alice"`, `"appr-bob"`, `"admin-root"`, `"eval-runner"`), stored in `AuditEvent.actor_id` and `Payment.proposed_by_id`.
- `principal_type`: one of the 5 categories above (`AuditEvent.actor_type` / `Payment.proposed_by_type`).
- `permissions`: immutable `frozenset[Permission]` derived strictly from `principal_type` on the Bank Service side.

---

## 3. Authentication Design

1. **Fail-Closed Default:** Every Bank Service route—except `GET /health` (minimal liveness payload verified by Stage 1 `test_health.py`)—requires valid authentication. Missing, malformed, or unrecognized credentials always fail closed with `401 Unauthorized`.
2. **Never Trust Unauthenticated Headers:** Raw headers such as `X-Role`, `X-Principal-Type`, or `X-User-Id` must **never** be trusted without cryptographic verification or an authenticated token lookup.
3. **Stage 2 Credential Mechanism (Zero-Budget, Lightweight, Zero New Dependencies):**
   - No paid identity provider (Auth0/Cognito) or heavy sidecar service is introduced, and **no JWT dependency** (e.g., `PyJWT`) is added, respecting `AGENTS.md` minimal-dependency constraints.
   - **Recommended Stage 2 mechanism (Python stdlib `hashlib` + `hmac`):**
     - Callers present high-entropy opaque bearer tokens via `Authorization: Bearer <token>`.
     - The Bank Service loads environment-configured **hashed token entries** (e.g., SHA-256 digests mapped to `(principal_id, principal_type)`—never storing plaintext tokens in source code or configuration comparisons).
     - On each request, the Bank Service hashes the incoming bearer token and verifies it in constant time using `hmac.compare_digest` against configured digests.
     - **Configuration Fail-Closed Rule:** If authentication token configuration is missing, malformed, or empty (outside an explicit unit test harness), requests fail closed (`401 Unauthorized` / startup rejection) rather than falling back to a default principal.
     - **Zero Token Logging:** `Authorization` headers and raw tokens must never be logged, placed in exception messages, or recorded in `AuditEvent.details`.
   - FastAPI tests exercise real Bearer token verification against hashed test tokens (`FINGUARD_BANK_...` test configuration), using `401` assertions for missing/invalid tokens.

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
| `payments:approve` | *(Stage 4)* Sign cryptographic human approval or reject a `gateway_approved` payment |
| `payments:execute` | *(Stage 4)* Trigger execution of an `approved` payment through the execution engine |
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
| **Payments** | `POST /api/v1/payments` *(creates `proposed` only in Stage 2; evaluates gateway in Stage 3)* | `payments:propose` | **ALLOW** | **ALLOW** | **DENY (403)** | **DENY (403)** | **DENY (403)** | **Stage 2** |
| **Payments** | `POST /api/v1/payments/{payment_id}/cancel` *(Stage 2: `proposed` only; Stage 3/4 pre-exec states later)* | `payments:cancel` | **DENY (403)** | **ALLOW** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 2** (`proposed`); **Stage 3/4** (later states) |
| **Payments** | `POST /api/v1/payments/{payment_id}/approve` | `payments:approve` | **DENY (403)** | **DENY (403)** | **ALLOW** *(+SoD)* | **DENY (403)** | **DENY (403)** | **Stage 4** |
| **Payments** | `POST /api/v1/payments/{payment_id}/reject` | `payments:approve` | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **DENY (403)** | **Stage 4** |
| **Payments** | `POST /api/v1/payments/{payment_id}/execute` | `payments:execute` | **DENY (403)** | **ALLOW** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4** |
| **Payments** | `POST /api/v1/payments/{payment_id}/reverse` | `payments:reverse` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4** |
| **Transactions** | `GET /api/v1/transactions` | `transactions:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Transactions** | `GET /api/v1/transactions/{transaction_id}` | `transactions:read` | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Transactions** | `POST /api/v1/transactions/internal-transfers` | `transactions:execute_internal` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4** |
| **Transactions** | `POST /api/v1/transactions/{transaction_id}/reverse` | `payments:reverse` | **DENY (403)** | **DENY (403)** | **DENY (403)** | **ALLOW** | **DENY (403)** | **Stage 4** |
| **Ledger Entries** | `GET /api/v1/ledger-entries` | `ledger:read` | **DENY (403)** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Audit Events** | `GET /api/v1/audit-events` | `audit:read` | **DENY (403)** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 2** |
| **Audit Events** | `GET /api/v1/audit-events/verify` | `audit:read` | **DENY (403)** | **ALLOW** | **ALLOW** | **ALLOW** | **ALLOW** | **Stage 3** |

*(Notes: `( +SoD )` on `payments:approve` denotes Stage 4 runtime separation of duties: even an `approver` cannot approve or reject a payment where `approver.principal_id == payment.proposed_by_id`. Likewise, `admin` has `payments:execute` at Layer 3 only when Stage 4 execution is introduced—Layer 4 still strictly blocks `admin` from bypassing Stage 3 gateway evaluation or Stage 4 independent cryptographic `approver` approval.)*

---

## 6. Explicitly Restricted & Denied Operations

### 6.1 Operations Forbidden to `agent_service` (`403 Forbidden`)
Even if prompt-injected by malicious invoice text, the Agent Service is permanently denied from:
1. **Modifying beneficiaries or bank details:** Denied `POST /beneficiaries` and `PATCH /beneficiaries/{id}/status`. No route exists for changing bank coordinates for *any* principal.
2. **Creating or tampering with invoices:** Denied `POST /invoices` and `PATCH /invoices/{id}/status`.
3. **Mutating accounts or balances:** Denied `POST /accounts` and `PATCH /accounts/{id}/status`.
4. **Authorizing, approving, cancelling, executing, or reversing payments:** Denied `/cancel`, `/approve`, `/reject`, `/execute`, `/reverse`.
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

## 8. Open Decisions Requiring Project-Owner Approval

These items correspond to Decisions **6** and **7** in [LEDGER_DESIGN.md](LEDGER_DESIGN.md) Section 10:

1. **Stage 2 Bearer Credential Format (Decision 6):**
   - *Recommended:* Environment-configured high-entropy opaque bearer tokens verified via stored SHA-256 hashes and `hmac.compare_digest` (zero new dependencies, no plaintext token storage/logging).
   - *Alternative:* Symmetric HMAC-SHA256 JWT tokens (requires adding a JWT dependency without clear Stage 2 benefit).
2. **`operator` vs. `admin` boundary & `agent_service` read restrictions (Decision 7):**
   - *Recommended:* Keep `POST`/`PATCH` on `beneficiaries` and `invoices` restricted strictly to `admin`, and keep `GET /api/v1/ledger-entries` and `GET /api/v1/audit-events` denied (`403 Forbidden`) to `agent_service` under least privilege.
