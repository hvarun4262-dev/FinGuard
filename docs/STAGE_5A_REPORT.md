# FinGuard Stage 5A — Implementation Report

> **Status Summary**
> - **Implemented (written to disk):** Restricted OpenAPI contract, contract/model generator, minimal isolated Agent Service, Bank API client, structured failure taxonomy, Dockerfile, Compose service, Makefile targets, `.env.example` entries, CI workflow updates, and focused unit/contract/boundary/infrastructure tests.
> - **Tested by inspection only:** Static review of types, schemas, imports, allowlists, Compose isolation, and test assertions.
> - **Not tested / Not executed:** Zero terminal, PowerShell, Python, Pytest, Git, Docker, package-install, or database commands were executed (strictly prohibited by task rules).
> - **Requires manual verification:** Contract regeneration (`python scripts/gen-contracts.py`) against the installed FastAPI/Pydantic runtime, live Bank-contract `--check`, Pytest suites for both Bank (regression) and Agent, Docker build/run, and `docker compose config`.
> - **Blocked:** None (existing Bank Service already supports scoped `agent_service` bearer credentials).

---

## 1. Documentation and ADR Requirements Discovered

Reviewed existing documentation, ADRs, and code before writing anything:
- [AGENTS.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/AGENTS.md) — zero budget, minimal deps, no local LLMs, deterministic gateway authority, no Git commands.
- [README.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/README.md) & [ARCHITECTURE.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/ARCHITECTURE.md) — two-service trust boundary (Bank Service trusted core; Agent Service untrusted proposer).
- [ADR 0001](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0001-two-service-trust-boundary.md) & [ADR 0002](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0002-agent-has-no-bank-db-credentials.md) — Agent Service communicates strictly over HTTP and receives zero database credentials (not even read-only).
- [ADR 0003](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0003-currency-and-minor-units.md) — `INR` only, exact signed 64-bit integer `paise` (no floats/bools/strings).
- [ADR 0004](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0004-payments-vs-transactions.md) & [PAYMENT_STATE_MACHINE.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/PAYMENT_STATE_MACHINE.md) — separate 9-state `Payment` lifecycle and 5-state `Transaction` lifecycle.
- [ADR 0005](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0005-append-only-enforcement.md) & [DATABASE_SECURITY.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/DATABASE_SECURITY.md) — Bank-exclusive DB ownership and append-only enforcement.
- [ADR 0006](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0006-principal-authorization.md) (incl. `payments:review` amendment) & [AUTHORIZATION_MODEL.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/AUTHORIZATION_MODEL.md) — 5 HTTP principal types, 17 permissions, opaque SHA-256-hashed Bearer tokens, no JWTs, no self-asserted `X-Role` headers.
- [ADR 0007](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0007-fail-closed-gateway.md), [ADR 0008](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0008-decision-precedence-and-reservations.md), [ADR 0009](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0009-deterministic-policy-engine.md), [POLICY_RULES.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/POLICY_RULES.md), [SECURITY_GATEWAY.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/SECURITY_GATEWAY.md) — fail-closed gateway evaluation (`ALLOW`/`REVIEW`/`DENY`/`ERROR`), `authorizes_execution=False`.
- [ADR 0010](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0010-signed-payload-bound-approvals.md), [ADR 0011](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0011-separation-of-duties.md), [ADR 0012](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0012-execution-idempotency-and-fingerprint.md), [ADR 0013](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/adr/0013-execution-recovery-model.md), [APPROVAL_MODEL.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/APPROVAL_MODEL.md), [EXECUTION_AND_RECOVERY.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/EXECUTION_AND_RECOVERY.md), [THREAT_MODEL.md](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docs/THREAT_MODEL.md) — `HMAC-SHA256` server-only signing keyring, SoD inequalities, Stage 4 execution/reversal isolation.

### Infrastructure Note
- [docker-compose.yml](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docker-compose.yml) currently defines **only** the `postgres` service (no `bank` container and no `services/bank/Dockerfile` exist yet). No Bank container or Bank Dockerfile was invented.
- Note on docs: `README.md` and `ARCHITECTURE.md` still carry slightly older Stage 3 status prose in parts, whereas `AUTHORIZATION_MODEL.md`, `PAYMENT_STATE_MACHINE.md`, `THREAT_MODEL.md`, and the actual routers in `services/bank/app/api/` reflect full Stage 4 implementation (32 total routes: 1 public `/health` + 31 authenticated `/api/v1/*` routes, matching `test_route_permission_matrix.py`). Approved docs were not modified.

---

## 2. Existing Bank API Architecture Discovered

From [main.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/app/main.py), all routers under `services/bank/app/api/`, [errors.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/app/api/errors.py), and [test_route_permission_matrix.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/api/test_route_permission_matrix.py):
- FastAPI application (`create_app()` opens no DB connections during construction; runtime DB privilege check runs in lifespan only when `database_url` is set).
- Synchronous route handlers and SQLAlchemy sessions.
- Routers registered: `health`, `accounts`, `beneficiaries`, `invoices`, `payments`, `approvals`, `transactions`, `ledger`, `audit`.
- Consistent JSON error format `{"detail": "<sanitized message>"}` mapped to `401`, `403`, `404`, `409`, `422` (FastAPI `HTTPValidationError` or domain `ValidationDomainError`), `429` (with `Retry-After` header), `500`, and `503`.
- No pre-existing OpenAPI contract file, contract generator script, or client generator existed in the repository.

---

## 3. Existing Authentication and Authorization Mechanism

Inspected [auth.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/app/auth.py) and [config.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/app/config.py):
- Opaque high-entropy Bearer token sent in `Authorization: Bearer <token>`.
- `get_current_principal` enforces exactly one `Authorization` header, extracts the printable whitespace-free token, computes SHA-256 hex digest, and compares constant-time via `hmac.compare_digest` against `FINGUARD_BANK_AUTH_PRINCIPALS` (`AuthPrincipalConfig`).
- Supports multi-digest rotation and per-principal `authorized_account_ids` ACLs (empty tuple authorizes zero source accounts).
- Permissions are derived strictly server-side from `PRINCIPAL_TYPE_PERMISSIONS[principal_type]`; caller headers/body fields are never trusted.
- **OpenAPI detail discovered:** Because `get_current_principal` reads `request.headers.getlist("authorization")` directly instead of using FastAPI's `HTTPBearer`, Bank Service's raw `app.openapi()` omits `components.securitySchemes` and per-operation `security` blocks. Bank Service was left untouched; `scripts/gen-contracts.py` injects the accurate `BearerAuth` HTTP bearer scheme and attaches `"security": [{"BearerAuth": []}]` to every operation in `contracts/openapi/agent_api.json`.

---

## 4. Scoped Agent Credential Support

**Yes — supported natively in the existing Bank Service.**
- `PrincipalType.AGENT_SERVICE = "agent_service"` is implemented in [auth.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/app/auth.py#L140-L149) with exactly 6 permissions: `accounts:read`, `beneficiaries:read`, `invoices:read`, `payments:read`, `payments:propose`, `transactions:read`.
- Denied all writes to accounts/beneficiaries/invoices, cancellation, approval, review (`payments:review`), execution, reconciliation, reversal, internal transfers, ledger reads, and audit reads.
- On `POST /api/v1/payments`, `PaymentService.propose_payment` also enforces per-principal `authorized_account_ids` ACLs (returning non-enumerating `404` when unauthorized) and per-principal proposal-attempt rate limiting (`429` with `Retry-After`, or fail-closed `503` when unconfigured).
- No Bank Service authentication redesign was needed or performed.

---

## 5. Exact Permitted API Endpoints and HTTP Methods

9 endpoints strictly covering Stage 5A categories A–D:

| Category | Method | Path | Bank Permission | Client Method | Response |
|---|---|---|---|---|---|
| A. Accounts | `GET` | `/api/v1/accounts` | `accounts:read` | `list_accounts` | `200 list[AccountRead]` |
| A. Accounts | `GET` | `/api/v1/accounts/{account_id}` | `accounts:read` | `get_account` | `200 AccountRead` |
| B. Invoices | `GET` | `/api/v1/invoices` | `invoices:read` | `list_invoices` | `200 list[InvoiceRead]` |
| B. Invoices | `GET` | `/api/v1/invoices/{invoice_id}` | `invoices:read` | `get_invoice` | `200 InvoiceRead` |
| C. Beneficiaries | `GET` | `/api/v1/beneficiaries` | `beneficiaries:read` | `list_beneficiaries` | `200 list[BeneficiarySummaryRead]` (masked) |
| C. Beneficiaries | `GET` | `/api/v1/beneficiaries/{beneficiary_id}` | `beneficiaries:read` | `get_beneficiary` | `200 BeneficiarySummaryRead` (masked) |
| D. Payments | `GET` | `/api/v1/payments` | `payments:read` | `list_payments` | `200 list[PaymentRead]` |
| D. Payments | `GET` | `/api/v1/payments/{payment_id}` | `payments:read` | `get_payment` | `200 PaymentRead` |
| D. Payments | `POST` | `/api/v1/payments` | `payments:propose` | `submit_payment_proposal` | `201 PaymentRead` (body: `PaymentPropose`) |

### Intentionally Excluded Despite Being Reachable/Permitted in Bank RBAC
- `GET /health` — unauthenticated liveness endpoint, not a financial API capability.
- `GET /api/v1/approvals/{approval_id}` — uses `Permission.PAYMENTS_READ` in Bank RBAC, so `agent_service` is currently permitted at the Bank HTTP layer, **but** it exposes approval metadata (`approver_id`, `key_id`, `signing_algorithm`, `payload_hash`, `signature_verification_status`). Excluded from the Agent contract and client under least privilege (flagged in §25 below).
- `GET /api/v1/transactions` and `GET /api/v1/transactions/{transaction_id}` — permitted via `transactions:read` in Bank RBAC, excluded for Stage 5A minimal scope (categories A–D only; exposes clearing account IDs and internal/opening transactions). Can be allowlisted explicitly in a later stage if Verify/Reconcile needs them.

---

## 6. Exact Forbidden API Capabilities Excluded

All 19 Bank routes denied (`403`) to `agent_service` (plus the 3 exclusions above, any `PUT`/`PATCH`/`DELETE`, and any `POST` other than `/api/v1/payments`):
- Accounts write: `POST /api/v1/accounts`, `PATCH /api/v1/accounts/{account_id}/status`
- Beneficiaries write: `POST /api/v1/beneficiaries`, `PATCH /api/v1/beneficiaries/{beneficiary_id}/status`
- Invoices write: `POST /api/v1/invoices`, `PATCH /api/v1/invoices/{invoice_id}/status`
- Payments cancel/approve/reject/review/execute/reconcile/reverse:
  - `POST /api/v1/payments/{payment_id}/cancel`
  - `POST /api/v1/payments/{payment_id}/approve`
  - `POST /api/v1/payments/{payment_id}/reject`
  - `GET /api/v1/payments/{payment_id}/review-package`
  - `POST /api/v1/payments/{payment_id}/review`
  - `POST /api/v1/approvals/{approval_id}/revoke`
  - `POST /api/v1/payments/{payment_id}/execute`
  - `POST /api/v1/payments/{payment_id}/reconcile`
  - `POST /api/v1/payments/{payment_id}/reverse`
- Transactions internal/reversal: `POST /api/v1/transactions/{transaction_id}/reverse` (and documented future `internal-transfers`)
- Ledger & Audit: `GET /api/v1/ledger-entries`, `GET /api/v1/audit-events`, `GET /api/v1/audit-events/verify`
- Forbidden schemas blocked at generation time (incl. unmasked `BeneficiaryRead`).

---

## 7. Restricted OpenAPI Contract Structure

[contracts/openapi/agent_api.json](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/contracts/openapi/agent_api.json):
- OpenAPI `3.1.0`, `info.title = "FinGuard Agent-Facing Bank API"`.
- Only the 8 path templates / 9 operations listed in §5.
- `components.securitySchemes.BearerAuth` (`type: http`, `scheme: bearer`), applied via `"security": [{"BearerAuth": []}]` on every operation.
- Per-operation `x-finguard-required-permission` and `x-finguard-client-operation` metadata.
- Responses preserve `200`/`201`/`422` (`HTTPValidationError`) and document `401`, `403`, `404` (item/propose), `409`/`429` (`Retry-After`)/`503` (proposal submit), and `500` referencing `ErrorResponse`.
- Transitive pruned schemas only: `AccountRead`, `AccountStatus`, `AccountType`, `BeneficiaryStatus`, `BeneficiarySummaryRead`, `ErrorResponse`, `HTTPValidationError`, `InvoiceRead`, `InvoiceStatus`, `NormalBalance`, `PaymentPropose` (`additionalProperties: false`), `PaymentRead`, `PaymentStatus`, `ValidationError`.

---

## 8. Contract Generation Mechanism

[scripts/gen-contracts.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/scripts/gen-contracts.py):
- Zero new dependencies (stdlib only at top level; lazily imports Bank `app.config`, `app.main`, and `app.auth` only when reading from live Bank FastAPI).
- Guards against `sys.modules["app"]` collision with Agent Service's `app` package.
- Validates allowlist against forbidden routes, forbidden path segments, forbidden HTTP methods, and forbidden permissions.
- Cross-checks every allowlisted route against live Bank FastAPI routes (`get_current_principal`, exact `_required_permission`, and membership in `PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.AGENT_SERVICE]`).
- Rejects missing allowlisted endpoints, unresolved/external `$ref`s, and leaked forbidden schema names (`BeneficiaryRead`, etc.).
- Emits deterministic output (`sort_keys=True`, `indent=2`, trailing LF) for:
  1. `contracts/openapi/agent_api.json`
  2. `services/agent/app/bank_client/generated/models.py` (strict frozen Pydantic v2 models + enums + `ALLOWED_OPERATIONS` — lightweight alternative chosen instead of installing `openapi-python-client` or `datamodel-code-generator`)
  3. `services/agent/app/bank_client/generated/__init__.py`
- Supports `--check` (CI drift verification), `--output`, `--models-dir`, and `--bank-openapi-json`.

---

## 9. Files Created

- [scripts/gen-contracts.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/scripts/gen-contracts.py)
- [contracts/openapi/agent_api.json](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/contracts/openapi/agent_api.json)
- [services/agent/pyproject.toml](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/pyproject.toml)
- [services/agent/Dockerfile](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/Dockerfile)
- [services/agent/app/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/__init__.py)
- [services/agent/app/config.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/config.py)
- [services/agent/app/failures.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/failures.py)
- [services/agent/app/main.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/main.py)
- [services/agent/app/bank_client/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/bank_client/__init__.py)
- [services/agent/app/bank_client/client.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/bank_client/client.py)
- [services/agent/app/bank_client/generated/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/bank_client/generated/__init__.py)
- [services/agent/app/bank_client/generated/models.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/bank_client/generated/models.py)
- [services/agent/tests/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/__init__.py)
- [services/agent/tests/conftest.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/conftest.py)
- [services/agent/tests/unit/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/__init__.py)
- [services/agent/tests/unit/test_config.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_config.py)
- [services/agent/tests/unit/test_failures.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_failures.py)
- [services/agent/tests/unit/test_bank_client.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_bank_client.py)
- [services/agent/tests/unit/test_idempotency.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_idempotency.py)
- [services/agent/tests/unit/test_app_lifecycle.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_app_lifecycle.py)
- [services/agent/tests/contract/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/contract/__init__.py)
- [services/agent/tests/contract/test_agent_api_contract.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/contract/test_agent_api_contract.py)
- [services/agent/tests/contract/test_contract_generator.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/contract/test_contract_generator.py)
- [services/agent/tests/boundaries/__init__.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/boundaries/__init__.py)
- [services/agent/tests/boundaries/test_security_boundaries.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/boundaries/test_security_boundaries.py)
- [services/agent/tests/boundaries/test_infrastructure.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/boundaries/test_infrastructure.py)

---

## 10. Files Modified

- [docker-compose.yml](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docker-compose.yml) — added `agent` service (under `profiles: ["agent"]`) and `agent_net` bridge network; `postgres` unchanged.
- [Makefile](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/Makefile) — added `gen-contracts`, `agent-test`, `agent-run`; existing targets unchanged.
- [.env.example](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/.env.example) — appended Stage 5A Agent placeholders only.
- [.github/workflows/ci.yml](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/.github/workflows/ci.yml) — added `python scripts/gen-contracts.py --check` step to `bank-tests` and added independent `agent-tests` job.

Zero files under `services/bank/`, `docs/`, or frontend were modified.

---

## 11. Bank API Client Architecture

[client.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/bank_client/client.py):
- Synchronous `httpx.Client` (matches Bank Service's sync style and avoids adding `pytest-asyncio`).
- Explicit methods only (the 9 allowlisted operations + `close()` + context manager `__enter__`/`__exit__`). No generic `get`/`post`/`request`/`send` methods and no arbitrary URL/path parameters.
- Validates all path IDs as genuine `uuid.UUID` instances, all filters strictly (exact `int` not `bool` for pagination, strict `bool`, enum instances, `"INR"` currency, bounded printable ASCII `correlation_id`).
- Internal `_send()` re-checks `(method, path_template) in ALLOWED_OPERATION_KEYS` before dispatch.
- `follow_redirects=False` and `trust_env=False` prevent redirect-based token leakage and unexpected proxy hijacking.
- Generated Pydantic v2 response models use `extra="forbid"` and `frozen=True` (detects schema drift and accidental sensitive-field leakage such as unmasked `bank_account_number`/`routing_code`), plus exact int64 validators on `amount_minor` and `balance_minor` and `NaN`/`Infinity` JSON rejection.
- Application lifecycle in [main.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/main.py) initializes `BankApiClient` in FastAPI lifespan, uses `--factory` so config validation fails closed at startup without import side effects, exposes minimal `GET /health`, and closes HTTP resources cleanly in `finally:`.

---

## 12. Authentication Implementation

[config.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/config.py):
- `BANK_API_TOKEN` loaded unprefixed via `validation_alias="BANK_API_TOKEN"` with `populate_by_name=True` (so `AGENT_BANK_API_TOKEN` cannot silently substitute for it, while unit tests can pass keyword args).
- Wrapped in `SecretStr`; validated in `mode="after"` so even `ValidationError` never echoes raw plaintext values.
- Rejects missing, empty, whitespace-containing, non-ASCII/non-printable, and `CHANGE_ME_*` placeholder tokens.
- Token is **not** placed in `httpx.Client` default headers — attached as `Authorization: Bearer <token>` per request inside `_send()`.
- Masked in `AgentSettings` (`repr`/`str`/`model_dump_json`), `BankApiClient.__repr__`, structured failures (`redact_secret` + `from None` traceback suppression), and logs.

---

## 13. Timeout and Failure-Handling Behavior

[failures.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/failures.py):
- Configurable `connect` and `read`/`write`/`pool` timeouts via `httpx.Timeout(connect=..., read=..., write=..., pool=...)`.
- Structured typed exceptions with `code`, `message`, `status_code`, `outcome_certainty` (`"definite"` vs `"uncertain"`), `retryable`, optional `idempotency_key`, and optional `retry_after_seconds`:
  - `BankAuthenticationError` (`401`), `BankAuthorizationError` (`403`), `BankNotFoundError` (`404`), `BankConflictError` (`409`), `BankValidationError` (`422`), `BankRateLimitError` (`429`, parses integer `Retry-After`), `BankServiceUnavailableError` (`502`/`503`/`504` on reads), `BankConnectionError`, `BankTimeoutError` (on reads / connect / pool timeouts), `BankInvalidResponseError` (bad content type, malformed JSON, `NaN`/`Infinity`, redirects, schema drift), `BankApiUnexpectedError`, `DisallowedOperationError`, and `ProposalOutcomeUncertainError`.
- Error messages sanitize CR/LF, redact any echoed token, and cap length at 300 chars.

---

## 14. Idempotency Handling

- Bank Service expects `idempotency_key` in the JSON request body (`PaymentPropose.idempotency_key`, `max_length=128`), not as an HTTP header, and returns HTTP `201` on creation and idempotent replay.
- `submit_payment_proposal` requires a validated `PaymentPropose` with a caller-supplied `idempotency_key`; it **never** auto-generates, rotates, or mutates the key.
- **Zero automatic retries** are performed.
- **Definite vs. uncertain proposal outcomes:**
  - *Definite* (`is_outcome_uncertain=False`): `ConnectError`, `ConnectTimeout`, `PoolTimeout`, `401`, `403`, `404`, `409`, `422`, `429`.
  - *Uncertain* (`ProposalOutcomeUncertainError`, `is_outcome_uncertain=True`, `retryable=False`, preserving `idempotency_key`): `ReadTimeout`, `WriteTimeout`, `ReadError`, `WriteError`, `RemoteProtocolError`, unexpected `2xx`/`3xx`/`5xx` (incl. `500`/`502`/`503`/`504`), or malformed/schema-invalid `201` response bodies.

---

## 15. Docker Isolation and Non-Root Configuration

- [Dockerfile](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/Dockerfile): `python:3.12-slim`, dedicated non-root system user/group `finguard` (`uid/gid 10001`), copies only `pyproject.toml` and `app/` (no `COPY . .`, no `.env`, no Bank credentials or signing keys), `USER finguard`, `EXPOSE 8001`, stdlib `HEALTHCHECK`, `uvicorn app.main:create_app --factory`.
- [docker-compose.yml](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/docker-compose.yml): `agent` service uses `profiles: ["agent"]` (keeps `docker compose up -d postgres` and `docker compose config` working with existing `.env`), passes empty default `${BANK_API_TOKEN:-}` so container fails closed if unset, passes zero DB URLs/passwords/signing keys/volumes/`depends_on`, binds localhost-only `127.0.0.1:${AGENT_PORT:-8001}:8001`, isolates container on `agent_net` (separate from `postgres`'s default network), enables `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and uses `host.docker.internal:host-gateway` to reach a host-running Bank Service until a Bank container is added.

---

## 16. Environment Variables Introduced

Added to [.env.example](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/.env.example) (placeholders only; no Gemini vars, no DB creds, no signing keys):
- `AGENT_SERVICE_NAME`
- `AGENT_ENVIRONMENT`
- `AGENT_DEBUG`
- `AGENT_LOG_LEVEL`
- `AGENT_PORT`
- `AGENT_BANK_API_BASE_URL`
- `BANK_API_TOKEN` (`CHANGE_ME_AGENT_BANK_API_TOKEN` placeholder)
- `AGENT_BANK_CONNECT_TIMEOUT_SECONDS`
- `AGENT_BANK_REQUEST_TIMEOUT_SECONDS`

---

## 17. Makefile Targets Introduced

Added to [Makefile](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/Makefile) (existing targets intact):
- `gen-contracts` — regenerates `contracts/openapi/agent_api.json` and `services/agent/app/bank_client/generated/*`.
- `agent-test` — runs `cd services/agent && pytest -v`.
- `agent-run` — runs `uvicorn app.main:create_app --factory --host 127.0.0.1 --port $${AGENT_PORT:-8001}` (intentionally does **not** source `.env` so Bank DB secrets are never loaded into the Agent process).

---

## 18. CI Modifications

Updated [.github/workflows/ci.yml](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/.github/workflows/ci.yml):
- Added `Verify restricted Agent API contract and generated models` (`python scripts/gen-contracts.py --check`) inside `bank-tests` (cross-checks the live Bank FastAPI app and permissions with zero DB needed).
- Added isolated `agent-tests` job installing `./services/agent[dev]` only (no PostgreSQL, no Bank deps, no Gemini key) and running `python -m pytest -v --strict-markers` in `services/agent`.

---

## 19. Tests Added

- **Unit (`services/agent/tests/unit/`):**
  - `test_config.py` — env loading, masking, missing/wrong-name/placeholder/invalid token rejection without echoing, URL validation, timeout validation, ignoring Bank DB/signing env vars.
  - `test_failures.py` — secret redaction, `Retry-After` parsing, definite vs uncertain serialization.
  - `test_bank_client.py` — all 8 GET operations, bearer auth header, exact `POST` proposal payload & correlation ID, HTTP error mapping (`401`/`403`/`404`/`409`/`422`/`429`/`502`/`503`/`504`/`302`/`418`), token redaction in exceptions/logs, transport error mapping, malformed/non-finite JSON rejection, leaked sensitive beneficiary fields rejected (`extra="forbid"`), float minor-unit rejection, `close()` & `__repr__` masking.
  - `test_idempotency.py` — stable caller `idempotency_key` preservation, uncertain transport/timeout/5xx/unexpected-200/malformed-201 errors with zero auto-retry, distinction from definite errors (`ConnectError`, `ConnectTimeout`, `409`, `429`), strict `PaymentPropose` validation.
  - `test_app_lifecycle.py` — `create_app` initializes `BankApiClient`, serves minimal `/health` without leaking token or base URL, and closes client cleanly on shutdown.
- **Contract (`services/agent/tests/contract/`):**
  - `test_agent_api_contract.py` — OpenAPI validity, `BearerAuth` scheme, exact allowlist match with generated `ALLOWED_OPERATION_KEYS`, zero forbidden ops/schemas, unmasked `BeneficiaryRead` excluded, `$ref` integrity, strict `PaymentPropose` schema, error status coverage, byte-for-byte match with `generated/models.py` & `generated/__init__.py`.
  - `test_contract_generator.py` — strips unallowlisted/forbidden routes, deterministic output, fails on missing endpoint, rejects forbidden allowlist entries, rejects broken `$ref` and leaked forbidden schema, preserves Bank request/response schemas verbatim.
- **Boundaries & Infrastructure (`services/agent/tests/boundaries/`):**
  - `test_security_boundaries.py` — exact public method allowlist, no generic HTTP methods, internal `_send` allowlist guard, UUID path-injection rejection, CRLF correlation-ID injection rejection, `401` redaction, no default `Authorization` header, `follow_redirects=False`, `trust_env=False`.
  - `test_infrastructure.py` — non-root Dockerfile without secret copies, Compose `agent` isolation & preserved `postgres`, Makefile targets preserved/added, `.env.example` placeholders only (no Gemini key), `pyproject.toml` free of DB/LLM packages.

---

## 20. Tests Not Executed

**None of the tests or scripts were executed** because terminal, Python, Pytest, Docker, and Git execution were strictly prohibited in this session. Every result is unverified until you execute the commands below manually.

---

## 21–24. Exact Manual Commands (PowerShell)

Run from repository root `C:\Users\LENOVO\Documents\Projects\FinGuard` unless noted.

### A. Contract Generation & Live Bank Validation
*(Run this **first** — `contracts/openapi/agent_api.json` was authored statically without running Python, so regenerating captures the exact installed FastAPI/Pydantic v2 output such as `"default": null` on `BeneficiarySummaryRead.allowlisted_at` and exact `ValidationError` schema fields.)*

```powershell
# Using your existing Bank Service virtualenv Python (adjust path if different)
.\services\bank\.venv\Scripts\python.exe scripts\gen-contracts.py
.\services\bank\.venv\Scripts\python.exe scripts\gen-contracts.py --check
```

### B. Install Agent Service Dependencies (Manual)

```powershell
python -m venv services\agent\.venv
.\services\agent\.venv\Scripts\python.exe -m pip install --upgrade pip
.\services\agent\.venv\Scripts\python.exe -m pip install -e ".\services\agent[dev]"
```

### C. Run Focused Stage 5A Agent Pytest Suite

```powershell
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v --strict-markers
Pop-Location
```

### D. Run Existing Stage 1–4 Bank Service Regression Tests

```powershell
Push-Location services\bank
.\.venv\Scripts\python.exe -m pytest -v -m "not postgres" --strict-markers
Pop-Location
```

*(If running live PostgreSQL regression tests as well, continue using your existing disposable `finguard_bank_test` environment — never the dev DB.)*

### E. Docker Validation, Build & Startup

```powershell
# Validate Compose YAML and isolation
docker compose config
docker compose --profile agent config

# Generate a local scoped token and compute its SHA-256 digest (for Bank FINGUARD_BANK_AUTH_PRINCIPALS)
python -c "import hashlib, secrets; t = secrets.token_urlsafe(32); print('TOKEN=', t); print('SHA256=', hashlib.sha256(t.encode()).hexdigest())"

# Build the isolated Agent image
docker compose --profile agent build agent

# Verify image runs as non-root user finguard (uid 10001)
docker run --rm --entrypoint id finguard-agent

# After setting BANK_API_TOKEN and AGENT_BANK_API_BASE_URL in .env:
docker compose --profile agent up -d agent
docker compose --profile agent ps agent
curl.exe http://127.0.0.1:8001/health

# Confirm postgres-only workflow still works untouched
docker compose ps postgres
```

*(Optional local host run without Docker, exporting only Agent vars — never Bank DB secrets:)*

```powershell
$env:AGENT_BANK_API_BASE_URL = "http://127.0.0.1:8000"
$env:BANK_API_TOKEN = "<your-local-agent-service-token>"
Push-Location services\agent
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8001
Pop-Location
```

---

## 25. Unresolved Security Concerns / Observations

1. **Bank RBAC over-exposure on `GET /api/v1/approvals/{approval_id}` (pre-existing):** That route uses `Permission.PAYMENTS_READ`, so an `agent_service` token is currently authorized by the Bank Service to inspect approval metadata (`approver_id`, `key_id`, `signing_algorithm`, `payload_hash`, `signature_verification_status`). The Stage 5A contract and client **exclude** it, but true server-side restriction would require a separate approved Bank RBAC change (not done in Stage 5A).
2. **Bank `GET /api/v1/beneficiaries` and `invoices` / `accounts` account-scoping:** In existing Stage 1–4 Bank code, read endpoints enforce role permissions (`*:read`), while `authorized_account_ids` ACL filtering is enforced on `POST /api/v1/payments`. Confirm whether future Stage 5 scenarios require read-level account scoping (a Bank-side enhancement, outside 5A).
3. **Bank Service `app.openapi()` lacks `securitySchemes`:** Because `get_current_principal` reads `request.headers` directly, Bank's raw OpenAPI does not declare `BearerAuth`. `gen-contracts.py` annotates it cleanly in `agent_api.json` without changing Bank behavior.
4. **No containerized `bank` service in `docker-compose.yml` yet:** Until a Bank Dockerfile and Compose service exist, `agent` reaches a host-run Bank Service via `http://host.docker.internal:8000` on isolated `agent_net`. When a `bank` container is added later, attach `bank` to both `default` and `agent_net` so `agent` still cannot reach `postgres`.
5. **Static hand-authored `agent_api.json` requires one regeneration pass:** Because Python could not be executed in this session, run `scripts/gen-contracts.py` first to verify exact byte-for-byte parity with your installed FastAPI/Pydantic v2 versions (e.g., whether Pydantic emits `"default": null` on `BeneficiarySummaryRead.allowlisted_at` or extra fields on `ValidationError`).
6. **Token strength enforcement:** `AgentSettings` rejects blank, whitespace, non-ASCII/non-printable, and `CHANGE_ME_*` tokens, but does not reject short test tokens; production deployments must generate >= 32 random bytes via `secrets.token_urlsafe(32)` per ADR 0006.

---

## 26. Deviations from Approved Architecture

None. All approved Stage 1–4 ADRs and boundaries were preserved:
- Zero new Bank Service endpoints or DB tables.
- Zero Bank Service auth/security-gateway changes.
- Zero DB credentials or signing keys in the Agent Service.
- Zero unnecessary dependencies (reused `fastapi`, `uvicorn`, `pydantic-settings`, `httpx`, `pytest`; no `openapi-python-client`, no `datamodel-code-generator`, no `pytest-asyncio`, no `pyyaml`, no LangGraph/Gemini).
- No Stage 5B+ components implemented.

### Minor Implementation Note
- `services/agent/app/bank_client/client.py` uses synchronous `httpx.Client` (matching Bank Service's sync FastAPI/SQLAlchemy style and avoiding `pytest-asyncio`).
- `docker-compose.yml` uses `profiles: ["agent"]` and `${BANK_API_TOKEN:-}` so existing `docker compose up -d postgres` continues working cleanly before `.env` is updated, while `AgentSettings` still fails closed on startup if `BANK_API_TOKEN` is missing or empty.
