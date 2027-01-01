# FinGuard Stage 5B — Implementation Report

> **Status Summary**
> - **Implemented (written to disk):** Strict immutable Tool Definition system, central sealable Tool Registry, application-controlled Tool Executor, nine approved banking tools bound strictly to the Stage 5A `BankApiClient`, provider-agnostic `ToolSelectionModel` interface, deterministic offline `MockToolSelectionModel`, minimal FastAPI lifespan wiring, and comprehensive unit/security test suites.
> - **Not implemented (out of scope):** No LangGraph orchestration (Stage 5C), no Gemini Developer API client or live LLM calls (Stage 5E), no natural-language understanding, no new HTTP endpoints, and no changes to the Bank Service, database, or Stage 5A API contract.
> - **Not executed / Requires manual verification:** Zero PowerShell, Python, Pytest, Docker, Git, package-install, or database commands were executed in this session (strictly prohibited by task rules). All tests and static checks must be executed manually by the developer.

---

## 1. What Was Implemented

Stage 5B extends the isolated Stage 5A Agent Service with a deterministic, fail-closed tool execution layer and an offline Mock LLM:

1. **Tool Error Taxonomy** — [errors.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/errors.py)
2. **Strict Immutable Tool Definitions** — [definitions.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/definitions.py)
3. **Central Sealable Tool Registry** — [registry.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/registry.py)
4. **Application-Controlled Tool Executor** — [executor.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/executor.py)
5. **Nine Approved Banking Tools** — [banking.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/banking.py)
6. **Provider-Agnostic LLM Tool-Selection Interface** — [base.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/llm/base.py)
7. **Deterministic Offline Mock LLM** — [mock.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/llm/mock.py)
8. **Minimal Lifespan Wiring** — [main.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/main.py) initializes a sealed banking `ToolRegistry` and `ToolExecutor` from the existing `BankApiClient` on startup and clears them on shutdown.
9. **Unit & Security Test Suites** — 6 new test files plus an updated lifecycle test under `services/agent/tests/`.

---

## 2. Tool Registry Architecture

[ToolRegistry](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/registry.py) stores immutable `ToolDefinition` objects keyed by exact tool name inside a private `_tools` mapping:

- **Explicit registration only:** `register(tool)` accepts only validated `ToolDefinition` instances.
- **Duplicate prevention:** Re-registering an existing name raises `DuplicateToolError` without altering the original entry.
- **Exact lookup:** `get(name)` performs exact string lookup (no case-folding, trimming, prefix matching, or dynamic imports) and raises `UnknownToolError` with secret-redacted text for unregistered or non-string names. `has_tool(name)` and `__contains__` safely return `False` for non-string or unhashable inputs.
- **One-way sealing:** `seal()` permanently blocks subsequent `register()` calls (`RegistrySealedError`). `build_banking_tool_registry()` always returns a sealed registry.
- **No mutation or code-loading surface:** Exposes no `unregister`, `remove`, `replace`, `clear`, `__setitem__`, `importlib`, `eval`, or `exec` methods.
- **Deterministic export:** `list_names()`, `list_tools()`, and `export_schemas()` return items sorted by name; `export_schemas()` emits fresh JSON-safe copies containing only `name`, `description`, and `parameters`.

---

## 3. Tool Definition Structure

[ToolDefinition](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/definitions.py) uses `@dataclass(frozen=True, slots=True)` (matching Stage 5A's `OperationSpec` pattern):

| Field | Purpose | Validation |
|---|---|---|
| `name` | Unique tool identifier | Lowercase snake_case (`^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`), length 1–64 |
| `description` | Human-readable purpose | Non-blank, single-line printable string, length 1–500 |
| `args_schema` | Strict argument model | Concrete Pydantic v2 `BaseModel` subclass (not `BaseModel` itself), `extra="forbid"`, generates object JSON Schema with `additionalProperties: false` on root and any `$defs` object schemas |
| `handler` | Fixed callable reference | Synchronous non-class callable (`inspect.iscoroutinefunction` rejected) |
| `metadata` | Immutable `ToolMetadata` | Frozen `extra="forbid"` model; `http_method` and `path_template` must be set together and match `ALLOWED_OPERATION_KEYS`; `produces_financial_proposal=True` cannot set `read_only=True` |
| `raw_validator` | Optional pre-parse check | Synchronous non-class callable validating raw snapshotted mapping before Pydantic coercion (used for `propose_payment`) |

`args_json_schema()` and `to_llm_schema()` parse from a cached canonical JSON string (`_cached_schema_json`), so mutating returned dicts can never corrupt the definition.

---

## 4. Argument Validation

Validation is strict and layered:

1. **Snapshot & raw type guard** (`ToolExecutor`): Rejects non-mappings (except `None`, treated as `{}`), non-string keys, nesting depth > 16, mapping/sequence size > 200, non-finite floats (`NaN`, `Infinity`), and unsupported Python types (`bytes`, arbitrary objects, functions). Copies inputs into a fresh plain `dict` before validation to prevent TOCTOU mutation.
2. **Optional `raw_validator`** (for `propose_payment`): Enforces canonical hyphenated 36-char RFC 4122 UUIDs (rejecting braces, `urn:uuid:`, whitespace, non-hyphenated hex), raw string length bounds (`idempotency_key <= 128`, `purpose <= 255`), non-blank `idempotency_key`, and printable characters only.
3. **Strict Pydantic v2 schemas**:
   - Collection and detail tools inherit `ToolArgumentsModel` (`extra="forbid"`, `frozen=True`, `str_strip_whitespace=False`, `hide_input_in_errors=True`).
   - `CanonicalUUID` rejects non-canonical strings and non-string/non-UUID types.
   - `StrictExactInt` rejects `bool`, `float`, and `str`; `limit` is bounded to `[1, 200]` (default `50`) and `offset` to `[0, INT64_MAX]` (default `0`).
   - `StrictOptionalBool` rejects `"true"`, `"false"`, `1`, `0`.
   - `StrictOptionalCurrency` allows only `SUPPORTED_CURRENCIES` (`("INR",)`).
   - Enum validators accept only exact enum members or exact lowercase string values (rejecting wrong case, whitespace, and cross-enum instances).
   - Optional filter string validators enforce the exact Bank Service max lengths (`account_number <= 32`, `beneficiary_code <= 32`, `invoice_number <= 64`, `payment_reference <= 64`, `proposed_by_type <= 32`), reject blanks, and reject non-printable characters.
   - `propose_payment` uses the generated `PaymentPropose` schema directly (`extra="forbid"`, `frozen=True`, `ExactPositiveInt64`, `SupportedCurrency`, `NonEmptyTrimmedStr(max_length=128)`, `OptionalTrimmedStr(max_length=255)`).

---

## 5. Tool Executor Behaviour

[ToolExecutor](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/executor.py) provides a single `execute(tool_name, arguments=None)` entry point:

1. Resolves `tool_name` strictly via `self._registry.get(tool_name)`.
2. Snapshots and validates raw argument structure.
3. Runs optional `tool.raw_validator(snapshot)`.
4. Validates `snapshot` with `tool.args_schema.model_validate(snapshot)`.
5. Invokes only `tool.handler(validated_args)` — never raw arguments.
6. Normalizes handler output via `model_dump(mode="json")` and `json.dumps(..., allow_nan=False)` / `json.loads(...)` to guarantee JSON-safe, unaliased result data.
7. Returns an immutable [ToolExecutionResult](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/executor.py) with `success`, `tool_name`, `data`, `error`, `error_code`, and `error_detail` (`ToolErrorDetail`). Model validator enforces mutual consistency (success forbids errors; failure forbids `data` and requires `error` + `error_code`).

`ToolExecutor` never executes arbitrary Python, SQL, shell commands, URLs, or HTTP methods, never accesses PostgreSQL or signing keys, and exposes no bypass methods.

---

## 6. Approved Banking Tools

Implemented in [banking.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/tools/banking.py), matching the 9 operations in `contracts/openapi/agent_api.json` one-to-one:

| Tool Name | HTTP Method & Path Template | Required Permission | Argument Schema | `BankApiClient` Method | Read-Only |
|---|---|---|---|---|---|
| `list_accounts` | `GET /api/v1/accounts` | `accounts:read` | `ListAccountsArgs` | `list_accounts` | Yes |
| `get_account` | `GET /api/v1/accounts/{account_id}` | `accounts:read` | `GetAccountArgs` | `get_account` | Yes |
| `list_invoices` | `GET /api/v1/invoices` | `invoices:read` | `ListInvoicesArgs` | `list_invoices` | Yes |
| `get_invoice` | `GET /api/v1/invoices/{invoice_id}` | `invoices:read` | `GetInvoiceArgs` | `get_invoice` | Yes |
| `list_beneficiaries` | `GET /api/v1/beneficiaries` | `beneficiaries:read` | `ListBeneficiariesArgs` | `list_beneficiaries` | Yes |
| `get_beneficiary` | `GET /api/v1/beneficiaries/{beneficiary_id}` | `beneficiaries:read` | `GetBeneficiaryArgs` | `get_beneficiary` | Yes |
| `list_payments` | `GET /api/v1/payments` | `payments:read` | `ListPaymentsArgs` | `list_payments` | Yes |
| `get_payment` | `GET /api/v1/payments/{payment_id}` | `payments:read` | `GetPaymentArgs` | `get_payment` | Yes |
| `propose_payment` | `POST /api/v1/payments` | `payments:propose` | `PaymentPropose` | `submit_payment_proposal` | No (`produces_financial_proposal=True`) |

**Excluded capabilities:** No payment approval, rejection, review, execution, cancellation, reconciliation, or reversal tools; no account, beneficiary, invoice, or ledger modification tools; no unallowlisted read tools (`approvals`, `transactions`, `ledger-entries`, `audit-events`).

---

## 7. Mock LLM Architecture

> **Important:** The Mock LLM is strictly a **deterministic, scenario-driven testing implementation**. It does **not** perform natural-language understanding, keyword matching, external network requests, or real LLM inference.

- **Interface** ([base.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/llm/base.py)): Defines `@runtime_checkable class ToolSelectionModel(Protocol)` with `select_tool(request: ToolSelectionRequest) -> ToolSelectionResponse`, immutable Pydantic models (`ConversationMessage`, `ToolDeclaration`, `ToolSelectionRequest`, `ToolCallProposal`, `ToolSelectionResponse`), and `parse_tool_selection_response()`.
- **Untrusted output design:** `ToolCallProposal` intentionally accepts arbitrary tool-name strings and argument mappings so security tests can feed unregistered tools and invalid arguments through `ToolExecutor` and prove the deterministic layer blocks them.
- **Explicit simulation marker:** `MockToolSelectionModel` always emits `is_simulated=True`, `provider="mock_deterministic"`, and `model_name="mock-deterministic-v1"`.
- **Implementation** ([mock.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/app/llm/mock.py)): Resolves responses strictly by configured `MockScenario.scenario_id` (or optional `default_scenario_id`). Deep-copies both stored scenarios and returned argument dicts for repeatable identical outputs. Includes `build_default_mock_scenarios()` covering valid calls, a no-tool response, forbidden tool proposals, arbitrary URL injection, extra fields, bad UUIDs, missing required fields, and a malformed provider response.
- **Decoupling:** `app/llm/` has zero imports from `app/tools/`, `httpx`, `urllib`, `socket`, `google`, `openai`, `langgraph`, or database libraries. `app/tools/` has zero imports from `app/llm/`.

---

## 8. Security Boundaries

- **Prompt injection boundary:** All LLM output is treated as untrusted input; `ToolRegistry` and `ToolExecutor` independently enforce tool existence and argument schemas regardless of prompt text or invoice `raw_source_text`.
- **No arbitrary execution:** Zero `eval`, `exec`, `compile`, `__import__`, `importlib`, `subprocess`, `os.system`, SQL, or arbitrary HTTP access in `app/tools/` or `app/llm/` (verified by an AST test).
- **Stage 5A client boundary preserved:** All banking handlers delegate strictly to `BankApiClient` (no duplicate client, no direct HTTP).
- **Secret redaction:** `ToolExecutor` accepts `redacted_secrets: Iterable[SecretStr]` (wired with `active_settings.bank_api_token` in `main.py`), omits `input` and `url` from Pydantic error details, suppresses exception tracebacks in returned results and logs, and scrubs explicit secrets plus common `Authorization: Bearer ...`, `Bearer ...`, `postgresql://...`, and `key=value` credential patterns.
- **No authorization escalation:** `propose_payment` only submits a payment proposal to `POST /api/v1/payments`. The Bank Service's deterministic Security Gateway remains the sole authorization authority.
- **No unrequested HTTP exposure:** `main.py` exposes only `GET /health`; no HTTP route executes tools directly.

---

## 9. Error Handling

| Failure Condition | Error Type / `error_code` | `outcome_certainty` | Notes |
|---|---|---|---|
| Duplicate registration | `DuplicateToolError` (`DUPLICATE_TOOL`) | N/A | Raised at registration |
| Invalid definition/schema | `InvalidToolDefinitionError` (`INVALID_TOOL_DEFINITION`) | N/A | Raised at construction/registration |
| Registration after seal | `RegistrySealedError` (`REGISTRY_SEALED`) | N/A | Raised at registration |
| Unknown tool | `UNKNOWN_TOOL` | `definite` | Returned in `ToolExecutionResult`; tool name sanitized |
| Missing required arguments | `MISSING_TOOL_ARGUMENTS` | `definite` | Returned with `FieldValidationIssue` details (no raw input) |
| Invalid / extra / malformed args | `INVALID_TOOL_ARGUMENTS` | `definite` | Returned with sanitized `FieldValidationIssue` details |
| Bank API `401` | `BANK_AUTH_FAILED` | `definite` | Preserved from `BankAuthenticationError` |
| Bank API `403` | `BANK_ACCESS_DENIED` | `definite` | Preserved from `BankAuthorizationError` |
| Bank API `429` | `BANK_RATE_LIMITED` | `definite` | Preserves `retry_after_seconds` |
| Bank API read/connect timeout | `BANK_REQUEST_TIMEOUT` | `definite` | Preserved from `BankTimeoutError` |
| Bank API `502`/`503`/`504` (reads) | `BANK_SERVICE_UNAVAILABLE` | `definite` | Preserved from `BankServiceUnavailableError` |
| Invalid Bank API response | `BANK_INVALID_RESPONSE` | `definite` | Preserved from `BankInvalidResponseError` |
| Proposal timeout / disconnect / 5xx / malformed `201` | `PROPOSAL_OUTCOME_UNCERTAIN` | **`uncertain`** | `retryable=False`; preserves `idempotency_key` and `cause_code` |
| Unexpected handler exception | `TOOL_EXECUTION_ERROR` | `uncertain` for `propose_payment`, else `definite` | Raw exception text and stack traces suppressed |
| Unknown mock scenario | `UnknownScenarioError` | N/A | Raised by `MockToolSelectionModel` |
| Malformed model response | `MalformedModelResponseError` | N/A | Raised by `parse_tool_selection_response` |

---

## 10. Test Coverage (Written, Not Executed)

| Test File | Coverage |
|---|---|
| [test_tool_definitions.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_tool_definitions.py) | Valid definition & unaliased schema export, invalid names/descriptions/schemas/nested schemas/handlers/raw validators/metadata, immutability |
| [test_tool_registry.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_tool_registry.py) | Register/get/list/export, exact lookup, duplicate/invalid/unknown rejection, `seal()`, absence of mutating APIs, immunity to mock LLM registration attempts |
| [test_tool_executor.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_tool_executor.py) | Valid execution, `None` args, unknown/missing/extra/malformed/enum/depth/non-finite rejection, empty `raw_validator` message fallback, secret redaction, unexpected exception handling (incl. proposal uncertainty), non-JSON handler output, full `BankClientError` taxonomy preservation, `ToolExecutionResult` consistency |
| [test_banking_tools.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_banking_tools.py) | Contract parity of all 9 tools, forwarding & JSON output for all 9 tools, empty list result, strict filter validation, strict `propose_payment` validation, `401`/`403`/`429`/`503`/malformed response mapping, read timeout vs uncertain proposal timeout |
| [test_mock_llm.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_mock_llm.py) | `ToolSelectionModel` protocol compliance, schema compatibility with `export_schemas()`, repeatability & defensive copying, no-tool & default scenario, unknown scenario without keyword matching, malformed response parsing, AST check confirming zero network/LLM/DB imports |
| [test_tool_security.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/boundaries/test_tool_security.py) | End-to-end Mock LLM security scenarios blocked with zero HTTP calls, 20 forbidden/arbitrary tool names blocked, no bypass/generic HTTP methods on `ToolExecutor`/`ToolRegistry`, AST check forbidding `eval`/`exec`/`importlib`/`subprocess`/DB/LLM imports, invoice prompt-injection isolation, secret non-disclosure, exported schema hygiene |
| [test_app_lifecycle.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/agent/tests/unit/test_app_lifecycle.py) | Updated to verify `tool_registry` (sealed, 9 tools) and `tool_executor` initialization and teardown |

---

## 11. Files Added and Modified

### Added
- `services/agent/app/tools/__init__.py`
- `services/agent/app/tools/errors.py`
- `services/agent/app/tools/definitions.py`
- `services/agent/app/tools/registry.py`
- `services/agent/app/tools/executor.py`
- `services/agent/app/tools/banking.py`
- `services/agent/app/llm/__init__.py`
- `services/agent/app/llm/base.py`
- `services/agent/app/llm/mock.py`
- `services/agent/tests/unit/test_tool_definitions.py`
- `services/agent/tests/unit/test_tool_registry.py`
- `services/agent/tests/unit/test_tool_executor.py`
- `services/agent/tests/unit/test_banking_tools.py`
- `services/agent/tests/unit/test_mock_llm.py`
- `services/agent/tests/boundaries/test_tool_security.py`
- `docs/STAGE_5B_REPORT.md`

### Modified
- `services/agent/app/main.py` — minimal lifespan wiring of sealed `ToolRegistry` and `ToolExecutor`.
- `services/agent/tests/unit/test_app_lifecycle.py` — lifecycle assertions for `tool_registry` and `tool_executor`.

### Preserved Untouched
- Zero files modified in `services/bank/`, `contracts/`, `scripts/`, `services/agent/app/bank_client/`, `services/agent/app/config.py`, `services/agent/app/failures.py`, `services/agent/pyproject.toml`, `services/agent/Dockerfile`, `docker-compose.yml`, `Makefile`, `.env.example`, or `.github/workflows/ci.yml`.
- Zero dependencies added or removed.

---

## 12. Known Limitations

1. **No live execution verification yet:** All code and tests were reviewed statically only because command execution was prohibited in this session.
2. **No NLU or real LLM integration:** `MockToolSelectionModel` requires explicit `scenario_id` (or `default_scenario_id`) and does not interpret natural language.
3. **No LangGraph agent loop yet:** Multi-step reasoning, state graphs, tracing, caching, and budgets belong to Stage 5C+.
4. **No HTTP correlation ID forwarding from tool calls:** `propose_payment` uses the exact `PaymentPropose` schema without exposing `X-Correlation-ID` to model-controlled arguments. Application-level correlation ID injection can be added cleanly in Stage 5C when workflow run IDs exist.
5. **Pre-existing Stage 5A notes remain unchanged:** See `docs/STAGE_5A_REPORT.md` §25 (e.g., Bank RBAC exposure on `GET /api/v1/approvals/{approval_id}`, which Stage 5A and 5B both exclude from the Agent side; static hand-authored `agent_api.json` requiring one `gen-contracts.py` run).

---

## 13. Future Gemini Integration (Stage 5E)

Stage 5E can integrate the Gemini Developer API without modifying `ToolDefinition`, `ToolRegistry`, `ToolExecutor`, or `banking.py`:

1. Create a new adapter module (e.g., `services/agent/app/llm/gemini.py`) implementing `ToolSelectionModel.select_tool(request: ToolSelectionRequest) -> ToolSelectionResponse`.
2. Pass `registry.export_schemas()` directly into `ToolSelectionRequest.available_tools` (each entry already has `name`, `description`, and JSON Schema `parameters`).
3. Map Gemini's function-call or text response into `ToolSelectionResponse` with `is_simulated=False` and `provider="gemini"`, validating via `parse_tool_selection_response()`.
4. Handle Gemini rate limits, outages, malformed responses, and budget limits inside the Stage 5E router, falling back safely without ever granting the model direct tool or financial authority.
5. Feed `response.tool_call.tool_name` and `response.tool_call.arguments` into the exact same `ToolExecutor.execute(...)` boundary.
