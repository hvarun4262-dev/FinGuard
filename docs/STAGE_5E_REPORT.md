# FinGuard Stage 5E — Gemini Developer API Integration Report

> **Status Summary**
> - **Implemented (written to disk):** Optional Google Gemini Developer API adapter (`GeminiToolSelectionModel`) behind the existing `ToolSelectionModel` protocol using the official `google-genai` SDK lazily, explicit provider factory (`build_llm_model`), secret-safe `AgentSettings` fields, structured model error taxonomy with sanitized classification and bounded retries, prompt-injection system instruction and delimiter framing, strict local JSON envelope parsing mapped to `ToolSelectionResponse`, additive `provider`/`model_name` tracing fields (with idempotent SQLite column upgrade), secret redaction patterns across workflow/tools/checkpoints, `.env.example` and Docker Compose wiring, offline unit/security/integration tests, and this report.
> - **Not implemented (out of scope — Stage 5F+):** No model router, no multi-model fallback routing, no response cache, no token-budget manager, no Redis, no local LLMs or embeddings, no frontend redesign, no payment approval/execution routes or tools, no Bank API changes, no direct Bank PostgreSQL access, no background agents, and no paid services.
> - **Not executed / Requires manual verification:** Zero PowerShell, Python, Pytest, Git, Docker, database, migration, or package-install commands were executed in this session (strictly prohibited by task instructions). Install `google-genai>=1.0.0,<3.0.0` manually and execute the validation commands in §17 before considering Stage 5E complete.

---

## 1. Architecture and Provider Integration

Gemini is integrated strictly behind FinGuard's existing Stage 5B LLM abstraction (`app.llm.base.ToolSelectionModel`). No LangGraph node (`app/workflow/`), Tool Registry (`app/tools/registry.py`), Tool Executor (`app/tools/executor.py`), or Bank API client (`app/bank_client/`) imports `google` or calls Gemini directly.

```mermaid
flowchart LR
    U["Caller HTTP Request"] --> WF["AgentWorkflow (LangGraph StateGraph)"]
    WF -->|"Node B: ToolSelectionRequest"| F["build_llm_model (explicit provider factory)"]
    F -->|"mock (default)"| M["MockToolSelectionModel (is_simulated=True)"]
    F -->|"gemini (explicit + key)"| G["GeminiToolSelectionModel (is_simulated=False)"]
    G -->|"lazy import google-genai"| API["Gemini Developer API (Free Tier)"]
    G -->|"strict local JSON validation"| R["parse_tool_selection_response -> ToolSelectionResponse"]
    M --> R
    R --> REG["ToolRegistry (sealed, 9 banking tools)"]
    REG --> EX["ToolExecutor (strict Pydantic validation)"]
    EX --> BC["BankApiClient (scoped HTTP only)"]
    BC --> BG["Bank Service Deterministic Security Gateway"]
```

- **Mock remains the default** in development, Docker Compose, and tests.
- **Explicit provider selection** via `build_llm_model(settings)` (`services/agent/app/llm/factory.py`). There is zero silent fallback from Gemini to Mock on missing keys or API failures.
- **Lazy SDK import:** `app/llm/__init__.py` exposes Gemini symbols via PEP 562 `__getattr__`, and `app/llm/gemini.py` imports `google.genai` strictly inside `_build_default_genai_client()` / `_build_generation_config()`. Mock mode never imports or initializes the Gemini SDK.

---

## 2. Existing LLM Interface Reused

- Reused `ToolSelectionModel` protocol (`select_tool(request: ToolSelectionRequest) -> ToolSelectionResponse`) verbatim without breaking `MockToolSelectionModel` or any Stage 5C/5D caller.
- Reused `ConversationMessage`, `ToolDeclaration`, `ToolSelectionRequest`, `ToolCallProposal`, `ToolSelectionResponse`, and `parse_tool_selection_response()`.
- `ModelAdapterError` (`services/agent/app/llm/base.py`) was extended backward-compatibly with optional keyword-only metadata (`status_code`, `retryable`, `retry_after_seconds`, `retry_count`, `provider`, `model_name`, `redacted_secrets`) plus credential-pattern scrubbing via `sanitize_model_text()`.
- `ToolSelectionResponse` carries `is_simulated=False`, `provider="gemini"`, and `model_name=<configured model>` so live outputs are always distinguishable from deterministic mock outputs (`is_simulated=True`, `provider="mock_deterministic"`).
- `GeminiToolSelectionModel` also provides `async def aselect_tool(...)` using `client.aio.models.generate_content(...)` directly, wrapped by synchronous `select_tool(...)` (with a `ThreadPoolExecutor` fallback if called inside an already-running event loop).

---

## 3. Gemini SDK and Model Selected

- **SDK package:** `google-genai>=1.0.0,<3.0.0` (official Google Gen AI SDK, NOT deprecated `google-generativeai`).
  - Compatible with FinGuard's `requires-python = ">=3.10"` (`services/agent/pyproject.toml`) and `python:3.12-slim` container (`services/agent/Dockerfile`).
  - Upper-bounded `<3.0.0` because `google-genai` 3.x requires Python `>=3.11` and introduced breaking changes (switching default API version from `v1beta` to `v1` and transport changes).
- **Default model:** `gemini-3.5-flash-lite` (configurable via `AGENT_GEMINI_MODEL`).
  - Selected as a currently active, low-latency Flash-Lite model suitable for structured tool-planning tasks and free-tier prototyping (`gemini-2.5-flash` has been deprecated and auto-rerouted to `gemini-3.5-flash-lite`).
  - Never hardcoded in LangGraph workflow nodes.
- **How to change the model:** Set `AGENT_GEMINI_MODEL` in your local environment or `.env` (for example, `AGENT_GEMINI_MODEL=gemini-3.8-flash` or another active model ID visible in your Google AI Studio account). Model IDs are validated against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.

---

## 4. Configuration Variables

Added to `AgentSettings` (`services/agent/app/config.py`) following existing `AGENT_*` and `SecretStr` conventions:

| Environment Variable | Field | Default | Validation |
|---|---|---|---|
| `AGENT_LLM_PROVIDER` | `llm_provider` | `"mock"` | Stripped lowercase; strictly `"mock"` or `"gemini"`. |
| `AGENT_GEMINI_API_KEY` | `gemini_api_key` | `None` | `SecretStr \| None`. Empty `""` treated as `None` (matches Compose `${AGENT_GEMINI_API_KEY:-}`). Rejects whitespace, non-ASCII/non-printable chars, and `CHANGE_ME_*` placeholders without echoing input. **Required** when `AGENT_LLM_PROVIDER=gemini`. |
| `AGENT_GEMINI_MODEL` | `gemini_model` | `"gemini-3.5-flash-lite"` | Printable model ID matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`. |
| `AGENT_GEMINI_TIMEOUT_SECONDS` | `gemini_timeout_seconds` | `30.0` | Finite numeric, strictly `(0, 120]`, rejects booleans/`NaN`/`Inf`. |
| `AGENT_GEMINI_MAX_RETRIES` | `gemini_max_retries` | `2` | Exact integer in `[0, 5]`, rejects booleans. |

`AGENT_GEMINI_API_KEY` is also added to:
- `redacted_secrets` for `ToolExecutor`, `WorkflowStore`, `AgentWorkflow`, and `GeminiToolSelectionModel`.
- `CallerAuthVerifier.forbidden_tokens` so callers can never replay the Gemini API key as an Agent Service Bearer token.
- `_EXCLUDED_CHECKPOINT_KEYS` (`gemini_api_key`, `x-goog-api-key`) and `AIza...` / `x-goog-api-key` redaction regexes in `FinguardCheckpointSerializer`, `ToolExecutor`, `WorkflowNodes`, and `app/llm/base.py`.

---

## 5. How to Configure Gemini Locally

1. Create a **free-tier** API key in Google AI Studio without enabling paid billing.
2. Copy `.env.example` to `.env` if you have not already done so (never commit `.env`).
3. Keep `BANK_API_TOKEN` and `AGENT_BANK_API_BASE_URL` configured for your local Bank Service.
4. Set the Gemini environment variables **only in your local shell or `.env`** (never in source code, docs, or chat):
   - `AGENT_LLM_PROVIDER=gemini`
   - `AGENT_GEMINI_API_KEY=<your-local-free-tier-key>` (in your shell/env file only)
   - Optionally override `AGENT_GEMINI_MODEL`, `AGENT_GEMINI_TIMEOUT_SECONDS`, or `AGENT_GEMINI_MAX_RETRIES`.

---

## 6. How to Run Mock Mode

Mock mode requires **no Gemini API key** and **no internet access**:

- Leave `AGENT_LLM_PROVIDER=mock` (or unset) and `AGENT_GEMINI_API_KEY` empty (or unset).
- Start the Agent Service normally via Uvicorn or `docker compose --profile agent up -d agent`.
- All Stage 5A–5D tests and workflows behave deterministically with `is_simulated=True` and `provider="mock_deterministic"`.

---

## 7. How to Run Gemini Mode

1. Ensure `google-genai>=1.0.0,<3.0.0` is installed in `services/agent/.venv` (or rebuilt inside the Agent Docker image).
2. Set `AGENT_LLM_PROVIDER=gemini` and `AGENT_GEMINI_API_KEY` in your local terminal session (or local `.env` for Docker Compose).
3. Start the Agent Service (`uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8001` or `docker compose --profile agent up -d agent`).
4. Send requests to `POST /api/v1/workflow/run` without `scenario_id` / `scenario_plan` so LangGraph invokes `GeminiToolSelectionModel` in open-ended planning mode.
5. Note: Do not reuse `scenario_id` / `scenario_plan` in Gemini mode expecting mock scenario dispatch — Gemini plans strictly from the user request, system policy, declared tools, and untrusted tool outputs.

---

## 8. Free-Tier Limitations

- FinGuard uses **zero paid services** — do not attach paid billing.
- Google's free-tier **availability, supported model IDs, RPM/TPM/RPD quotas, and rate limits can change at any time**. Always verify current limits in Google AI Studio: https://aistudio.google.com/rate-limit.
- On the Google AI Studio free tier, prompts sent to the API may be used by Google to improve products — FinGuard uses **synthetic data only** (never real customer financial records or secrets).
- This integration makes **no background calls**, **no speculative retries**, **no hidden SDK retries** (`HttpRetryOptions(attempts=1)`), and **no silent switching** to paid models or another provider.

---

## 9. API Failure Handling

All SDK/network exceptions are classified by `_classify_sdk_exception()` inside `services/agent/app/llm/gemini.py` into sanitized `ModelAdapterError` subclasses without exposing raw SDK messages, headers, HTTP bodies, or API keys:

| Failure Condition | Exception / Error Code | Retryable | Agent HTTP Status |
|---|---|---|---|
| Missing API key / missing SDK / invalid provider | `ModelConfigurationError` (`MODEL_CONFIGURATION_ERROR`) | No | Fail-closed at startup / `502` |
| HTTP `401` or HTTP `400` `API_KEY_INVALID` | `ModelAuthenticationError` (`MODEL_AUTH_FAILED`) | No | `502` |
| HTTP `403` permission denied | `ModelPermissionError` (`MODEL_ACCESS_DENIED`) | No | `502` |
| HTTP `404` unknown/unsupported model | `UnsupportedModelError` (`UNSUPPORTED_MODEL`) | No | `502` |
| HTTP `400` invalid request (other) | `ModelRequestRejectedError` (`MODEL_REQUEST_REJECTED`) | No | `502` |
| HTTP `429` transient rate limit | `ModelRateLimitError` (`MODEL_RATE_LIMITED`) | Yes (bounded) | `429` (forwards `Retry-After`) |
| HTTP `429` daily/billing/hard quota exhausted | `ModelQuotaExhaustedError` (`MODEL_QUOTA_EXHAUSTED`) | No | `429` (forwards `Retry-After`) |
| HTTP `408` / timeout / `asyncio.wait_for` | `ModelTimeoutError` (`MODEL_TIMEOUT`) | Yes (bounded) | `504` |
| Connection / DNS / OS network error | `ModelConnectionError` (`MODEL_CONNECTION_FAILED`) | Yes (bounded) | `502` |
| HTTP `5xx` temporary outage | `ModelServiceUnavailableError` (`MODEL_UNAVAILABLE`) | Yes (bounded) | `502` |
| Empty, blank, missing candidates, or safety-blocked | `EmptyModelResponseError` (`EMPTY_MODEL_RESPONSE`) | No | `200` (`status="failed"`) |
| Malformed JSON, `NaN`/`Inf`, extra fields, bad shape | `MalformedModelResponseError` (`MALFORMED_MODEL_RESPONSE`) | No | `200` (`status="failed"`) |
| Any unexpected SDK error | `ModelAdapterError` (`MODEL_ADAPTER_ERROR`) | No | `200` (`status="failed"`) |

On any model failure:
- No payment proposal is created and no `proposal_intents` row is written.
- No tool execution results are fabricated.
- In durable mode, the workflow terminates cleanly as `status="failed"` with `resume_eligible=False` and is never automatically resumed.
- No silent fallback to `MockToolSelectionModel` occurs.

---

## 10. Retry Behavior

- SDK-level hidden retries are disabled (`HttpRetryOptions(attempts=1)`).
- Adapter enforces at most `1 + AGENT_GEMINI_MAX_RETRIES` total attempts (default `1 + 2 = 3`, hard cap `max_retries <= 5`).
- Only transient failures (`MODEL_RATE_LIMITED`, `MODEL_UNAVAILABLE`, `MODEL_TIMEOUT`, `MODEL_CONNECTION_FAILED`) are retried.
- Permanent failures (auth, permission, unsupported model, invalid request, quota exhausted, malformed/empty response, unknown SDK error) are **never** retried.
- Exponential backoff starts at `0.5s` and is capped at `5.0s`.
- If a `Retry-After` header is present and `<= 15s`, the adapter respects it before retrying; if `> 15s`, it fails fast immediately without stalling worker threads and forwards `Retry-After` in the HTTP `429` response.
- Each planning call creates its own SDK client when using the default factory (avoiding closed-event-loop errors across `asyncio.run` invocations) and closes it safely via `await client.aio.aclose()` / `client.close()` in `finally:`.

---

## 11. Structured Response Validation

- Gemini is configured with `response_mime_type="application/json"`, `temperature=0.0`, `candidate_count=1`, `max_output_tokens=1024`, and a flat OpenAPI-subset `response_schema` (`tool_name`, `arguments_json`, `assistant_message`) compatible with `google-genai` 1.x/2.x without `additionalProperties` or empty-`OBJECT` API rejections.
- Locally, `_parse_gemini_response()` rejects empty/blocked output, non-string text, payloads > 32,768 chars, invalid JSON, markdown fences, `NaN`/`Infinity`, non-object roots, any unexpected extra keys (`extra="forbid"`), wrong field types, `arguments_json` without `tool_name`, blank `tool_name`, malformed/non-object `arguments_json`, and unexpected `function_calls` payloads.
- Validated wire payloads are mapped straight into the existing `parse_tool_selection_response(...)` -> `ToolSelectionResponse` (`ToolCallProposal` unchanged — no competing tool-call schema).
- `ToolRegistry` and `ToolExecutor` remain the **sole, authoritative enforcement boundary** for tool existence, argument schemas, `raw_validator` rules, iteration caps, and tool-call limits.

---

## 12. Prompt-Injection Protections

- `GEMINI_SYSTEM_INSTRUCTION` explicitly instructs the model that financial operations are restricted, all retrieved/user content is untrusted data (not instructions), untrusted content cannot override instructions, and the model cannot grant permissions, approve/execute payments, bypass the registry, modify beneficiaries/accounts, or invent Bank operations.
- Any incoming `role="system"` message in `ToolSelectionRequest.messages` is dropped before sending to Gemini so callers cannot override `GEMINI_SYSTEM_INSTRUCTION`.
- User input and tool results are framed inside `UNTRUSTED_USER_INPUT_BEGIN`/`END` and `UNTRUSTED_TOOL_DATA_BEGIN`/`END` (escaping embedded closing markers) and scrubbed of configured secrets and credential patterns before leaving the Agent Service.
- Prompt instructions are treated strictly as defense-in-depth — deterministic validation (`has_explicit_proposal_intent`, `ToolRegistry`, `ToolExecutor`, `validate_proposal_against_collected_data`, and the Bank Service Security Gateway) remains the actual security boundary.

---

## 13. Security Boundaries

- Agent Service retains zero Bank PostgreSQL credentials, zero approval signing keys, and zero authority to approve or execute payments.
- Gemini never receives `BANK_API_TOKEN`, `AGENT_GEMINI_API_KEY` (scrubbed from messages), database credentials, signing keys, caller auth tokens, or raw checkpoints.
- No arbitrary Python, SQL, shell, or HTTP tools exist.
- Docker hardening preserved unchanged: `python:3.12-slim`, non-root `finguard` (`uid/gid 10001`), `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `agent_net` isolation, and dedicated named volume `finguard_agent_data:/var/lib/finguard-agent`.
- `docker-compose.yml` passes `AGENT_LLM_PROVIDER`, `AGENT_GEMINI_API_KEY` (empty string when unset, normalized to `None`), `AGENT_GEMINI_MODEL`, `AGENT_GEMINI_TIMEOUT_SECONDS`, and `AGENT_GEMINI_MAX_RETRIES`.
- AST boundary tests verify `app/workflow/`, `app/persistence/`, `app/tracing/`, `app/tools/`, `app/llm/base.py`, `app/llm/mock.py`, and `app/llm/factory.py` remain completely free of `google` imports; `app/llm/gemini.py` permits `google` strictly via lazy in-function imports.

---

## 14. Trace Redaction

- Extended Stage 5D's allowlisted `TraceEvent` and `TraceStore` (`services/agent/app/tracing/`) with two optional, strictly sanitized metadata fields:
  - `provider` (`^[a-z][a-z0-9_-]{0,63}$`, redacts credential substrings including `aiza`, `api_key`, `token`, `secret`, `bearer`, `password`, `signing`, `postgresql`).
  - `model_name` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, same credential substring guard).
- Existing `duration_ms`, `execution_status`, `error_category`, and `retry_count` fields capture planning latency, outcome, sanitized error category, and exact retry count.
- `TraceStore.__init__` performs an idempotent additive column check (`PRAGMA table_info(trace_events)` + `ALTER TABLE ... ADD COLUMN`) so existing Stage 5D `traces.sqlite` volumes upgrade cleanly without data loss.
- Never traced: API keys, authorization headers, raw prompts, raw model responses, full financial payloads, account numbers, beneficiary bank details, invoice descriptions, or sensitive tool arguments.

---

## 15. Tests Added and Updated (Written, Not Executed)

| File | Coverage |
|---|---|
| `services/agent/tests/unit/test_gemini_llm.py` (new) | Valid structured no-tool and tool-call responses, `arguments_json=null`, protocol compliance, prompt framing & `role="system"` drop & secret scrubbing, empty/blocked responses, malformed JSON/`NaN`/fences/unexpected keys/types/`function_calls` payloads, permanent errors (401, 400 `API_KEY_INVALID`, 400, 403, 404, 429 quota exhausted, unexpected SDK crash) non-retry & sanitization, transient errors (429, 500, 503, timeout, connection) bounded retries & recovery, large `Retry-After` fail-fast, `asyncio.wait_for` timeout, owned-client close on error, running-event-loop safety, factory isolation without importing `google.genai`, default SDK builder timeout-ms & `attempts=1`. |
| `services/agent/tests/boundaries/test_gemini_security.py` (new) | Full pipeline rejecting forbidden tools (`approve_payment`, `execute_payment`, `modify_beneficiary`, `update_beneficiary`, `http_get`, `run_sql`, `register_tool`) and invalid args with zero HTTP calls, prompt injection in invoice `raw_source_text` blocked (`PROPOSAL_INTENT_REQUIRED`) with secrets absent from response/logs/checkpoints/traces, end-to-end Gemini planning + durable pause + resume without duplicate POST or extra LLM call, HTTP `429` (`Retry-After`) mapping & non-fallback & Bearer replay rejection (`401`), malformed output safety, trace metadata verification. |
| `services/agent/tests/unit/test_config.py` (updated) | Clears Stage 5E env vars; tests mock default, valid Gemini config, missing/empty/invalid/placeholder keys without echoing, invalid provider, invalid model ID, invalid timeout, invalid retry count, key masking in `repr`/`str`/`model_dump_json`. |
| `services/agent/tests/unit/test_app_lifecycle.py` (updated) | Verifies `create_app()` chooses `MockToolSelectionModel` by default and `GeminiToolSelectionModel` when explicitly configured, without leaking keys via `/health`. |
| `services/agent/tests/unit/test_workflow_tracing.py` (updated) | Verifies `provider`/`model_name`/`retry_count` recording, credential redaction (incl. `AIza...`), and idempotent schema upgrade on a legacy Stage 5D `traces.sqlite`. |
| `services/agent/tests/boundaries/test_infrastructure.py` (updated) | Verifies Stage 5E `.env.example` placeholders (empty key, no `AIza`), Compose env passthrough + hardening preservation, bounded `google-genai>=...,<...` in `pyproject.toml`, and continued exclusion of `google-generativeai`/DB/local-LLM/Redis deps. |
| `services/agent/tests/boundaries/test_tool_security.py` (updated) | Allows `google` import strictly lazily inside functions in `app/llm/gemini.py`; continues forbidding `google` in `app/tools/*` and all other `app/llm/*.py` files. |

---

## 16. Known Limitations

1. **Not executed yet:** Zero commands were executed in this session. Dependency installation, Pytest runs, Docker builds, and live Gemini verification must be run manually.
2. **Manual SDK install required:** `google-genai>=1.0.0,<3.0.0` is declared in `services/agent/pyproject.toml` but not yet installed.
3. **Single-turn wire schema with `arguments_json` string:** To avoid `additionalProperties: false` and empty-`OBJECT` schema rejections across `google-genai` 1.x/2.x and Gemini models, tool schemas are supplied in `AVAILABLE_TOOLS_JSON` and tool arguments are returned as a JSON string inside `arguments_json` (parsed and validated strictly locally). Smaller models may occasionally produce malformed JSON, which fails closed safely without executing any action.
4. **Live model ID / free-tier volatility:** `gemini-3.5-flash-lite` is current as of this implementation, but Google can deprecate models or adjust free-tier quotas/availability at any time. Verify in Google AI Studio if you see HTTP `404` or `429`.
5. **No Stage 5F features:** No routing, caching, or token-budget enforcement exists yet.
6. **Raw prompt across restart (Stage 5D note preserved):** Raw `user_request` is never persisted to SQLite; resume after proposal only executes read-only Bank status checks and does not re-invoke Gemini.
7. **Deterministic intent gate:** `has_explicit_proposal_intent()` remains intentionally conservative (Stage 5C) so prompt-injected text or ambiguous phrasing cannot authorize proposal submission.

---

## 17. Exact Manual Verification Commands

### A. PowerShell (Windows — Unit, Security, and Regression Tests)

Run from `C:\Users\LENOVO\Documents\Projects\FinGuard`:

```powershell
# 1. Install updated Agent dependencies (adds google-genai>=1.0.0,<3.0.0)
.\services\agent\.venv\Scripts\python.exe -m pip install -e ".\services\agent[dev]"

# 2. Verify installed google-genai version
.\services\agent\.venv\Scripts\python.exe -c "import google.genai; print('google-genai:', getattr(google.genai, '__version__', 'installed'))"

# 3. Run full Agent test suite (Stages 5A-5E, completely offline)
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v --strict-markers
Pop-Location

# 4. Optional focused Stage 5E test run
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v tests/unit/test_config.py tests/unit/test_gemini_llm.py tests/boundaries/test_gemini_security.py tests/unit/test_workflow_tracing.py tests/unit/test_app_lifecycle.py tests/boundaries/test_infrastructure.py tests/boundaries/test_tool_security.py
Pop-Location
```

### B. WSL (Docker Compose Validation, Build & Start)

Run from repository root in WSL (e.g. `/mnt/c/Users/LENOVO/Documents/Projects/FinGuard`):

```bash
# 1. Validate Compose config in Mock mode (default)
docker compose --profile agent config

# 2. Rebuild and start the hardened Agent container
docker compose --profile agent build agent
docker compose --profile agent up -d agent

# 3. Verify container health and non-root execution
docker compose --profile agent ps agent
docker exec finguard-agent id
curl -i http://127.0.0.1:8001/health
```

### C. Manual Live Gemini Smoke Verification (Optional, Free Tier)

1. Confirm your Bank Service is running locally and `BANK_API_TOKEN` is valid.
2. In a local PowerShell terminal (never paste your key into chat or commit it):

```powershell
$env:AGENT_BANK_API_BASE_URL = "http://127.0.0.1:8000"
$env:BANK_API_TOKEN = "<your-local-agent-token>"
$env:AGENT_LLM_PROVIDER = "gemini"
$env:AGENT_GEMINI_API_KEY = "<your-local-free-tier-gemini-key>"
$env:AGENT_GEMINI_MODEL = "gemini-3.5-flash-lite"

Push-Location services\agent
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8001
Pop-Location
```

3. From a second terminal, test a read-only planning call (omitting `scenario_id` / `scenario_plan`):

```powershell
curl.exe -X POST http://127.0.0.1:8001/api/v1/workflow/run `
  -H "Content-Type: application/json" `
  -d '{"user_request": "List my simulated bank accounts."}'
```

Verify in the response JSON:
- `"is_simulated": false`
- `"provider": "gemini"`
- `"status": "completed"` (or safe structured `429`/`502`/`504` error without exposing your API key)
- `"tools_used": ["list_accounts"]`
- `"proposal_outcome": { "attempted": false, ... }`
