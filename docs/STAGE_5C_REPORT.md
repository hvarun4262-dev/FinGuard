# FinGuard Stage 5C — LangGraph Workflow Implementation Report

> **Status Summary**
> - **Implemented (written to disk):** Stateless LangGraph `StateGraph` orchestrating Nodes A–F, strongly typed workflow state and Pydantic v2 models, deterministic proposal-intent and pre-proposal evidence checks, bounded planning/execution loops, FastAPI integration (`POST /api/v1/workflow/run`), optional workflow-limit settings, `langgraph>=0.2.0` dependency declaration in `services/agent/pyproject.toml`, and deterministic Mock LLM unit/security/API test suites.
> - **Not implemented (out of scope):** No durable checkpoint persistence, no human-approval checkpoint/resume infrastructure, no full execution tracing/observability, no Gemini production integration, no model routing, no caching, no token-budget management, no Bank Service API changes, no frontend changes, and no payment state machine changes.
> - **Not executed / Requires manual verification:** Zero PowerShell, Python, Pytest, Git, Docker, database, migration, or package-install commands were executed in this session (strictly prohibited by task instructions). All validation must be performed manually from VS Code terminals.

---

## 1. Stage 5C Objectives

Stage 5C connects the existing Stage 5A and Stage 5B Agent Service components inside a deterministic, bounded LangGraph workflow that coordinates:

1. User request validation and safe initialization (Node A).
2. Structured planning via the existing `ToolSelectionModel` interface and validation against the existing sealed `ToolRegistry` (Node B).
3. Controlled read-only tool execution through the existing `ToolExecutor` (Node C).
4. Deterministic result evaluation, conflict/incompleteness detection, iteration bounding, and proposal precondition checks (Node D).
5. Explicit, validated payment proposal submission strictly via `ToolExecutor` with duplicate-proposal blocking and accurate outcome reporting (Node E).
6. Structured, secret-redacted response generation that distinguishes retrieval, submission, review-pending, rejection, and failure without ever describing a pending proposal as approved or executed (Node F).

---

## 2. Workflow Architecture

The workflow lives in a new focused package under `services/agent/app/workflow/`:

| File | Responsibility |
|---|---|
| `services/agent/app/workflow/models.py` | Strict frozen Pydantic v2 models (`WorkflowLimits`, `WorkflowRequest`, `WorkflowError`, `PlannedAction`, `ToolCallRecord`, `EvaluationDecision`, `ProposalOutcome`, `WorkflowResponse`) and status literals. |
| `services/agent/app/workflow/state.py` | Strongly typed `AgentWorkflowState(TypedDict, total=False)` containing only graph-execution data (zero tokens, DB credentials, signing keys, or HTTP client handles). |
| `services/agent/app/workflow/intent.py` | Deterministic `has_explicit_proposal_intent()`, `compute_proposal_fingerprint()`, `find_incomplete_entity_fields()`, `detect_entity_conflict()`, and `validate_proposal_against_collected_data()`. |
| `services/agent/app/workflow/nodes.py` | `WorkflowNodes` implementing Nodes A–F, secret redaction, untrusted tool-data framing, Registry-based argument pre-validation, entity conflict tracking, and deterministic summary generation. |
| `services/agent/app/workflow/graph.py` | `build_agent_workflow_graph()` assembling and compiling the stateless LangGraph `StateGraph` (no checkpointer), conditional routers, and the `AgentWorkflow` runner wrapper. |
| `services/agent/app/workflow/__init__.py` | Public package exports. |

API integration is added minimally in `services/agent/app/main.py` via `POST /api/v1/workflow/run` while preserving `GET /health` identically (no configuration endpoint existed previously, and none was added so settings/secrets remain unexposed). No `/tools/execute` or unrestricted tool endpoint is exposed.

---

## 3. Graph Nodes and Transitions

```mermaid
flowchart TD
    START(["START"]) --> A["process_request (Node A)"]
    A -->|"valid"| B["plan (Node B)"]
    A -->|"invalid"| F["generate_response (Node F)"]

    B -->|"execute_read_tool"| C["execute_tool (Node C)"]
    B -->|"propose_payment"| D["evaluate_results (Node D)"]
    B -->|"final_message"| D
    B -->|"blocked / error / max_iterations"| F

    C -->|"success"| D
    C -->|"failure / max_tool_calls"| F

    D -->|"need_more_info"| B
    D -->|"ready_for_proposal"| E["handle_proposal (Node E)"]
    D -->|"sufficient / insufficient_info / proposal_blocked / max_iterations / error"| F

    E --> F
    F --> END(["END"])
```

### Node Responsibilities

- **Node A — `process_request`:** Accepts `WorkflowRequest`, mapping, or raw input; rejects non-objects, unexpected keys, non-string/empty/whitespace-only/null-byte/oversized requests, invalid `request_id`, invalid `scenario_id`/`scenario_plan`, or specifying both `scenario_id` and `scenario_plan`. Computes `explicit_proposal_intent` strictly from `user_request`. Logs only metadata (`request_id`, length, intent flag), never raw request text.
- **Node B — `plan`:** Enforces `iteration_count < max_iterations`; exports tool schemas from `ToolRegistry.export_schemas()`; builds `ConversationMessage` history with an untrusted-data system policy and `UNTRUSTED_TOOL_DATA_BEGIN`/`END` wrappers; calls `ToolSelectionModel.select_tool(...)`; validates responses via `parse_tool_selection_response(...)` if not already a `ToolSelectionResponse`; checks exact tool existence in `ToolRegistry`; rejects non-read-only non-proposal tools; validates raw snapshot, `raw_validator`, and `args_schema`; and blocks repeated `propose_payment` planning immediately if `proposal_attempted` is already `True` or the fingerprint was seen.
- **Node C — `execute_tool`:** Accepts only validated `read_only=True` tool calls (non-read-only/proposal tools are rejected with `DISALLOWED_OPERATION` so proposals must always traverse Nodes D and E). Enforces `tool_call_count < max_tool_calls`, executes exclusively via `ToolExecutor.execute(...)`, records `ToolCallRecord`, merges entities into `collected_*` buckets while checking required fields and type-strict conflicts across repeated reads, and routes failures directly to Node F without auto-retry.
- **Node D — `evaluate_results`:** Deterministically evaluates whether:
  - A pending `propose_payment` plan passes duplicate checks, explicit user-intent verification, tool registration check, `tool_call_count` limit, and `validate_proposal_against_collected_data()` (all three records retrieved and complete, zero conflicts, invoice `open` with matching beneficiary/amount/currency, beneficiary `active` and `is_allowlisted=True` with matching currency, account `active` with matching currency).
  - A `final_message` or completed read step satisfies the request or lacks information for an explicit proposal request.
  - Additional steps are required (`scenario_plan` remaining or open-ended protocol model mode with no `scenario_id`/`scenario_plan`), bounded strictly by `max_iterations` and `max_tool_calls`.
- **Node E — `handle_proposal`:** Re-verifies every precondition (defense in depth), marks `proposal_attempted=True` and stores the canonical SHA-256 fingerprint *before* dispatch so no failure or timeout can trigger a repeat attempt, executes `propose_payment` strictly via `ToolExecutor.execute(...)`, preserves uncertainty metadata (`PROPOSAL_OUTCOME_UNCERTAIN`, `idempotency_key`, `cause_code`), and maps `PaymentRead.status` accurately:
  - `proposed` → `status="submitted"` (`response_category="proposal_submitted"`).
  - `pending_review` / `gateway_approved` → `status="awaiting_review"` (`response_category="proposal_awaiting_review"`).
  - `rejected` / `cancelled` / `failed` → `status="rejected"` (`response_category="proposal_rejected"`).
  - `approved` / `executed` / `reversed` → `status="existing_record_returned"` (factual replay reporting only; never claims the workflow approved or executed a payment).
  - Missing/unrecognized bank status → fails closed as `status="uncertain"`.
- **Node F — `generate_response`:** Produces a secret-redacted `WorkflowResponse` with a deterministic `summary` (never trusting `assistant_message` to assert approval/execution), `response_category`, `tools_used`, `retrieved_information`, `proposal_outcome`, `missing_information`, `inconsistencies`, `errors`, `requires_human_action`, and model provenance (`is_simulated`, `provider`).

---

## 4. Workflow State Structure

`AgentWorkflowState` (`TypedDict(total=False)`) holds:

- **Request metadata:** `request_id`, `raw_input`, `user_request`, `scenario_id`, `scenario_plan`, `request_valid`, `explicit_proposal_intent`.
- **Bounded-execution counters:** `iteration_count`, `tool_call_count`, `max_iterations`, `max_tool_calls`.
- **Planning & tool records:** `current_plan`, `pending_proposal_plan`, `plan_history`, `tool_results`.
- **Collected banking entities:** `collected_accounts`, `collected_invoices`, `collected_beneficiaries`, `collected_payments`, `entity_conflicts`.
- **Evaluation & proposal guards:** `evaluation`, `proposal_attempted`, `proposal_fingerprints`, `proposal_outcome`.
- **Provenance, errors & output:** `is_simulated`, `provider`, `last_assistant_message`, `errors`, `status`, `final_response`.

Strictly excluded from state: Bank API bearer tokens, database credentials/URLs, approval signing keys, and `BankApiClient`/`httpx` objects.

---

## 5. Reuse of Stage 5B Components

- **LLM abstraction & Mock LLM:** `WorkflowNodes` accepts any `ToolSelectionModel` (`app.llm.base`), builds `ToolSelectionRequest` with `ConversationMessage` and `ToolDeclaration`, and validates outputs using `parse_tool_selection_response`. `app.main.create_app()` defaults to `MockToolSelectionModel(build_default_mock_scenarios(), default_scenario_id="no_tool_response")` and allows injecting any `ToolSelectionModel` (ready for future Stage 5E Gemini without modifying workflow nodes).
- **Tool Registry:** Schemas exported via `ToolRegistry.export_schemas()`, lookups via `ToolRegistry.get()` / `ToolRegistry.has_tool()`, and pre-validation reuses each `ToolDefinition`'s `raw_validator` and `args_schema`.
- **Tool Executor:** Every read tool call (Node C) and every `propose_payment` call (Node E) goes exclusively through `ToolExecutor.execute()`. Neither `tool.handler` nor `BankApiClient` methods are invoked directly from `app/workflow/`.
- **Bank API Client & Contract:** Untouched from Stage 5A; reached strictly via Stage 5B banking tool handlers.
- **Structured errors:** Preserves `BankClientError` / `ToolErrorDetail` codes, `status_code`, `outcome_certainty`, `retryable`, `idempotency_key`, `retry_after_seconds`, `cause_code`, and `FieldValidationIssue`.

Zero files were modified under `services/bank/`, `contracts/`, `scripts/`, `services/agent/app/bank_client/`, `services/agent/app/tools/`, `services/agent/app/llm/`, or `services/agent/app/failures.py`.

---

## 6. Tool Execution Lifecycle

1. Model returns a `ToolCallProposal` inside `ToolSelectionResponse`.
2. Node B validates the tool name in the sealed `ToolRegistry` and validates raw structure, `raw_validator`, and `args_schema`.
3. Read-only calls route to Node C; `propose_payment` calls route to Node D then Node E.
4. Node C / Node E checks execution caps and calls `ToolExecutor.execute(tool_name, arguments)`.
5. `ToolExecutor` re-validates registry membership, snapshots arguments, runs `raw_validator` and `args_schema`, invokes the bound `BankApiClient` method, normalizes JSON output, and returns `ToolExecutionResult`.
6. Success updates state (`collected_*` for reads, `ProposalOutcome` for proposals); failure converts `ToolErrorDetail` into `WorkflowError` and terminates cleanly at Node F without automatic retry.

---

## 7. Error Handling

| Failure Condition | Code / Stage | HTTP Status (`POST /api/v1/workflow/run`) | Behavior |
|---|---|---|---|
| Empty, whitespace, null-byte, oversized, or malformed input | `INVALID_REQUEST` (`request_processing`) | `422` | Terminates at Node F; zero LLM/HTTP calls |
| Extra/wrong-type JSON body fields | FastAPI `RequestValidationError` | `422` | Rejected with `hide_input_in_errors=True` |
| Unregistered or forbidden tool name | `UNKNOWN_TOOL` (`planning` / `result_evaluation` / `proposal_handling`) | `200` | Blocked before execution; zero HTTP calls |
| Missing/invalid tool arguments | `MISSING_TOOL_ARGUMENTS` / `INVALID_TOOL_ARGUMENTS` (`planning`) | `200` | Blocked before execution; sanitized `FieldValidationIssue` details |
| Malformed model output | `MALFORMED_MODEL_RESPONSE` (`planning`) | `200` | Controlled failure |
| Unknown mock scenario | `UNKNOWN_MOCK_SCENARIO` (`planning`) | `200` | Controlled failure |
| Unexpected model exception | `MODEL_ADAPTER_ERROR` (`planning`) | `200` | Raw exception suppressed |
| Proposal without explicit user intent | `PROPOSAL_INTENT_REQUIRED` (`result_evaluation` / `proposal_handling`) | `200` | Blocked (`status="proposal_blocked"`); zero POST calls |
| Missing invoice/beneficiary/account records | `MISSING_PROPOSAL_INFORMATION` (`result_evaluation` / `proposal_handling`) | `200` | Blocked (`status="insufficient_information"`); zero POST calls |
| Inconsistent/ineligible records or read conflict | `PROPOSAL_DATA_INCONSISTENT` (`result_evaluation` / `proposal_handling`) | `200` | Blocked (`status="proposal_blocked"`); zero POST calls |
| Repeat proposal in one run | `DUPLICATE_PROPOSAL_BLOCKED` (`planning` / `result_evaluation` / `proposal_handling`) | `200` | Blocked; never dispatches twice |
| Iteration or tool-call cap hit | `MAX_ITERATIONS_REACHED` / `MAX_TOOL_CALLS_REACHED` | `200` | Safe stop with `requires_human_action=True` |
| Bank API `401` / `403` / connect error / `502`/`503`/`504` / invalid response | `BANK_AUTH_FAILED` / `BANK_ACCESS_DENIED` / `BANK_CONNECTION_FAILED` / `BANK_SERVICE_UNAVAILABLE` / `BANK_INVALID_RESPONSE` | `502` | Secret-redacted failure; no auto-retry |
| Bank API `429` | `BANK_RATE_LIMITED` | `429` (forwards `Retry-After`) | Secret-redacted failure; no auto-retry |
| Bank API read timeout | `BANK_REQUEST_TIMEOUT` | `504` | Definite failure; no auto-retry |
| Proposal timeout / disconnect / `5xx` / malformed `201` / unknown status | `PROPOSAL_OUTCOME_UNCERTAIN` | `502` | `outcome_certainty="uncertain"`, preserves `idempotency_key` & `cause_code`, warns not to retry with a new key |
| Bank API `404` / `409` / `422` | `BANK_RESOURCE_NOT_FOUND` / `BANK_CONFLICT` / `BANK_VALIDATION_ERROR` | `200` | Definite failure; never reported as success |
| Workflow not initialized | FastAPI lifespan guard | `503` | Safe JSON detail |
| Unhandled endpoint exception | FastAPI catch-all | `500` | Logs only `error_type`; no stack trace or secrets |

---

## 8. Security Boundaries

- **No financial authorization authority:** No approve, reject, review, execute, cancel, reconcile, reverse, beneficiary-write, account-write, invoice-write, or ledger tools exist in the workflow or registry.
- **Deterministic Bank Service remains authoritative:** Agent-side pre-proposal checks are defense-in-depth hygiene only; the Bank Service's Security Gateway enforces allowlists, cooling-off, limits, reservations, velocity, idempotency, and audit chains.
- **Prompt-injection isolation:** User text, invoice descriptions, `raw_source_text`, beneficiary names, and tool results are framed as untrusted data inside `UNTRUSTED_TOOL_DATA_BEGIN`/`END`, never influence `explicit_proposal_intent`, cannot register or expand tools (sealed `ToolRegistry`), and cannot control the deterministic `WorkflowResponse.summary`.
- **No arbitrary execution:** An AST security test verifies `services/agent/app/workflow/` contains zero `eval`, `exec`, `__import__`, `compile`, `os.system`, `os.popen`, direct `.handler(...)` / `.submit_payment_proposal(...)` calls, HTTP clients, SQL/DB libraries, `subprocess`, `importlib`, `langchain`, `google`, or `openai` imports.
- **Secret redaction:** Explicit `SecretStr` values (`BANK_API_TOKEN`) plus Bearer/PostgreSQL/credential regexes are scrubbed from errors, retrieved strings, `summary`, `assistant_message`, and `proposal_outcome.bank_response`. Logs record metadata only.
- **Duplicate-proposal defense:** `handle_proposal` always terminates directly at `generate_response`, marks `proposal_attempted=True` before invoking `ToolExecutor`, and enforces canonical SHA-256 fingerprint checks across Nodes B, D, and E.

---

## 9. Testing Coverage (Written, Not Executed)

| File | Coverage |
|---|---|
| `services/agent/tests/unit/test_workflow_intent.py` | Explicit proposal intent (positive + read-only/negated/question cases), evidence validation (valid, missing, inconsistent/non-allowlisted/non-open/frozen), type-strict conflict detection, incomplete record detection, fingerprint determinism. |
| `services/agent/tests/unit/test_workflow_graph.py` | Request validation (empty, whitespace, oversized, null-byte, malformed, extra keys, bad `request_id`, conflicting `scenario_id`/`scenario_plan`), single & multi-step read workflows, open-ended `ToolSelectionModel` protocol loop + untrusted-data framing check, unknown tool/invalid args/missing args/malformed model/unknown scenario/raw dict/adapter exception failures, `max_iterations` and `max_tool_calls` bounds, `401`/`403`/`429`/`503`/timeout/`TOOL_EXECUTION_ERROR`, proposal lifecycle (`proposed`, `pending_review`, `gateway_approved`, `rejected`, replay `executed`), incomplete/mismatched/conflicting-read proposal blocking, definite `409` vs uncertain timeout on `propose_payment`. |
| `services/agent/tests/boundaries/test_workflow_security.py` | Prompt injection in user input and invoice text, arbitrary HTTP/SQL/registry-bypass/exec tool rejection, repeated proposal blocking (both `scenario_plan` and direct node invocation with `proposal_attempted=True`), secret non-disclosure in response and logs, AST static check confirming zero bypass/DB/HTTP/exec imports or calls in `app/workflow/`. |
| `services/agent/tests/unit/test_workflow_api.py` | `POST /api/v1/workflow/run` read-only `200`, empty `422`, extra-field `422`, `/api/v1/tools/execute` absent (`404`), `429` (`Retry-After`), `504`, `502` without token leak, `503` when lifespan inactive. |
| `services/agent/tests/unit/test_app_lifecycle.py` (updated) | Verifies `llm_model` and `workflow` initialization and teardown alongside existing Stage 5A/5B state assertions. |
| `services/agent/tests/boundaries/test_infrastructure.py` (updated) | Allows `langgraph>=` in `services/agent/pyproject.toml` while continuing to forbid `sqlalchemy`, `psycopg`, `alembic`, `langchain`, `google-genai`, and `google-generativeai`. |

---

## 10. Known Limitations

1. **No executed verification yet:** Commands were strictly prohibited in this session; no tests, imports, or LangGraph runtime checks have been executed.
2. **LangGraph package installation required manually if not yet installed:** `services/agent/pyproject.toml` now declares `"langgraph>=0.2.0"`. It was not installed by this session; verify or install manually before running tests.
3. **Rule-based intent matching for Stage 5C:** `has_explicit_proposal_intent()` uses conservative regex patterns (failing closed on ambiguous, negated, or question-style requests). False negatives safely prevent unintended proposal creation; real NLU belongs to Stage 5E (optional Gemini), still bounded by deterministic Bank and workflow checks.
4. **No NLU in `MockToolSelectionModel`:** Multi-step mock runs require `scenario_plan` (or a scripted `ToolSelectionModel` implementation); `default_scenario_id="no_tool_response"` handles unspecified requests safely without keyword matching.
5. **No durable checkpointing, human-approval resume, tracing, caching, token budgets, or Gemini integration:** Deferred to later stages.
6. **Pre-existing Stage 5A/5B notes unchanged:** See `docs/STAGE_5A_REPORT.md` §25 and `docs/STAGE_5B_REPORT.md` §12 (e.g., `X-Correlation-ID` propagation from `request_id` to `BankApiClient.submit_payment_proposal` is not yet wired through `ToolExecutor` to preserve Stage 5B's `PaymentPropose` schema unchanged).

---

## 11. Manual Execution Instructions (PowerShell)

Run from repository root `C:\Users\LENOVO\Documents\Projects\FinGuard`:

```powershell
# 1. Check whether langgraph is already installed in services/agent/.venv
.\services\agent\.venv\Scripts\python.exe -c "import langgraph; print(getattr(langgraph, '__version__', 'installed'))"

# 2. If missing, install updated Agent Service dependencies (includes langgraph>=0.2.0)
.\services\agent\.venv\Scripts\python.exe -m pip install -e ".\services\agent[dev]"

# 3. Run the complete Agent Service test suite (Stage 5A, 5B, and 5C)
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v --strict-markers
Pop-Location

# 4. Run only the new Stage 5C workflow tests (optional focused run)
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v tests/unit/test_workflow_intent.py tests/unit/test_workflow_graph.py tests/unit/test_workflow_api.py tests/boundaries/test_workflow_security.py
Pop-Location

# 5. Optional: run the Bank Service non-PostgreSQL regression suite & contract check
.\services\bank\.venv\Scripts\python.exe scripts\gen-contracts.py --check
Push-Location services\bank
.\.venv\Scripts\python.exe -m pytest -v -m "not postgres" --strict-markers
Pop-Location

# 6. Optional: run the Agent Service locally (only Agent env vars; never load Bank DB secrets)
$env:AGENT_BANK_API_BASE_URL = "http://127.0.0.1:8000"
$env:BANK_API_TOKEN = "<your-local-agent-service-token>"
Push-Location services\agent
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8001
Pop-Location
```

### Example manual smoke request (when running locally)

```powershell
curl.exe -X POST http://127.0.0.1:8001/api/v1/workflow/run `
  -H "Content-Type: application/json" `
  -d '{"user_request": "List my accounts.", "scenario_id": "list_accounts"}'
```
