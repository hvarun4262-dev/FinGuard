# FinGuard — Stage 5F Report: Model Router, Response Cache, and Token Budget Management

> [!IMPORTANT]
> **Implementation vs. Testing Status:** All Stage 5F source files, configuration updates, tests, and this report have been written to the repository. **No PowerShell, Python, Pytest, Git, Docker, database, migration, or package-installation commands were executed by the assistant.** All verification steps below must be run manually by the developer. Do not treat Stage 5F as tested or complete until manual execution passes.

---

## 1. Stage 5F Objectives

Stage 5F extends the isolated FinGuard Agent Service with three lightweight, zero-dependency, fail-closed components placed behind the existing `ToolSelectionModel` protocol:

1. **Deterministic Model Router** (`ModelRouter`) — configuration-driven selection between the existing Mock and optional Gemini providers, with automatic fallback disabled fail-closed.
2. **Bounded Response Cache** (`ResponseCache`) — thread-safe, TTL-enforcing, LRU in-memory cache (`OrderedDict` + `threading.Lock`) strictly limited to explicitly eligible, static, non-financial, non-secret planning requests.
3. **Token Budget Manager** (`TokenBudgetManager`) — deterministic per-request token limits, per-workflow token limits, and max model-call limits using a lightweight conservative estimator, provider-reported usage metadata when available, and durable SQLite accounting surviving pause/resume and container restarts.

No paid services, Redis, Memcached, external databases, vector stores, embedding models, local LLMs, heavy tokenizers, or new Python dependencies were introduced. The deterministic Bank Service Security Gateway remains the sole authority for financial authorization.

---

## 2. Existing Architecture Reused

Stage 5F preserves Stages 5A–5E without rewriting LangGraph, `ToolRegistry`, `ToolExecutor`, `BankApiClient`, or Bank Service:

| Stage | Reused Component | How Stage 5F Integrates |
|---|---|---|
| 5A | `BankApiClient` & restricted Bank API contract | Untouched. No new endpoints, credentials, or PostgreSQL access. |
| 5B | `ToolSelectionModel` protocol, `ToolSelectionRequest`, `ToolSelectionResponse`, `parse_tool_selection_response()`, `ModelAdapterError`, `ToolRegistry`, `ToolExecutor` | `ModelRouter` implements `ToolSelectionModel`. New errors (`ModelBudgetExceededError`, `ModelBudgetStateError`) subclass `ModelAdapterError`. `ProviderTokenUsage` lives in `app/llm/base.py`. All proposed tool calls continue through `ToolRegistry` → `ToolExecutor` → `BankApiClient`. |
| 5C | `AgentWorkflow` & `WorkflowNodes.plan()` | `plan()` calls `select_tool_for_workflow(...)` when exposed by the model (falling back to `select_tool(...)` for direct/legacy models). `AgentWorkflowState` adds an optional `budget_snapshot` mirror dict. |
| 5D | `WorkflowStore` (`checkpoints.sqlite`), `TraceStore` (`traces.sqlite`), caller ownership isolation, retention cleanup | Adds `workflow_budgets` and `budget_ledger` tables with `FOREIGN KEY (workflow_id) REFERENCES workflows(workflow_id) ON DELETE CASCADE` inside `WorkflowStore` (reusing the same SQLite DB and `BEGIN IMMEDIATE` locking). Extends `TraceEvent` and `TraceStore` with 6 nullable metadata fields and idempotent `ALTER TABLE` migration. |
| 5E | `GeminiToolSelectionModel`, `MockToolSelectionModel`, `build_llm_model()`, `AgentSettings` | `build_llm_model(settings)` continues to return the concrete provider model for Stage 5E compatibility. `build_routed_llm_model(settings, workflow_store=...)` wraps the provider in `ModelRouter`. `GeminiToolSelectionModel` exposes thread-local `last_token_usage` extracted from `usage_metadata` before response parsing. |

---

## 3. Model Router Design

**Files:** `services/agent/app/llm/router.py`, `services/agent/app/llm/factory.py`

```mermaid
flowchart TD
    WF["LangGraph Workflow (Node B: plan)"] --> MR["ModelRouter (ToolSelectionModel)"]
    MR --> CE["evaluate_cache_eligibility()"]
    CE -->|eligible| RC["ResponseCache (OrderedDict + Lock + TTL)"]
    RC -->|hit: 0 tokens, no provider call| WF
    CE -->|bypass| BM["TokenBudgetManager"]
    RC -->|miss or cache_error| BM
    BM -->|atomic reserve via WorkflowStore| DB[("Agent SQLite: workflow_budgets & budget_ledger")]
    BM -->|allowed| PR["Selected Provider (Mock or Gemini)"]
    BM -->|rejected: MODEL_BUDGET_EXCEEDED / INVALID| FAIL["Safe Workflow Failure (HTTP 429 / 503)"]
    PR --> VAL["parse_tool_selection_response()"]
    VAL --> SET["TokenBudgetManager.settle() (reported or conservative)"]
    SET --> DB
    VAL -->|only if eligible & is_response_cacheable()| RC
    VAL --> TR["ToolRegistry"]
    TR --> TE["ToolExecutor"]
    TE --> BC["BankApiClient (scoped BANK_API_TOKEN)"]
    BC --> BG["Bank Service Security Gateway (Sole Auth Authority)"]
```

### Key Properties
- **Deterministic resolution:** Only `"mock"` and `"gemini"` are permitted provider keys. `AgentSettings.effective_llm_provider` resolves `llm_primary_provider` when set, otherwise `llm_provider` (default `"mock"`).
- **Mock default & lazy Gemini import:** In Mock mode, `app.llm.gemini` and `google-genai` are never imported or initialized.
- **Fail-closed fallback policy:** `fallback_enabled=True` is rejected with `ModelConfigurationError` / `ValidationError` across `AgentSettings`, `build_llm_model()`, `build_routed_llm_model()`, and `ModelRouter`. Because FinGuard has no second live non-mock provider, falling back from Gemini to Mock would disguise outages as valid model output.
- **No silent switching:** Errors from Gemini (`ModelServiceUnavailableError`, `ModelAuthenticationError`, `ModelRateLimitError`, etc.) propagate directly to `plan()` and are never routed to Mock.
- **Request execution order:**
  1. Validate `ToolSelectionRequest` type.
  2. Resolve configured primary provider and model labels deterministically.
  3. Evaluate fail-closed cache eligibility.
  4. On eligible request, compute SHA-256 key and check `ResponseCache` (on hit: return freshly validated copy, consume zero provider tokens, skip provider call; on cache error: log sanitized warning, record `cache_status="error"` / `cache_bypass_reason="cache_error"`, and continue uncached).
  5. On miss or bypass, estimate input tokens and reserve budget atomically (`TokenBudgetManager.reserve()`) before calling the provider.
  6. Invoke the selected provider and validate response via `parse_tool_selection_response()`.
  7. Settle budget idempotently (`provider_reported` if reliable metadata exists, otherwise `estimated_conservative`; ambiguous exceptions set `ambiguous=True` so conservative charge is kept and never refunded).
  8. Store response in cache only when `cache_eligible` is `True` and `is_response_cacheable()` passes.
- **Stage 5E compatibility in FastAPI:** `create_app()` stores the router in `app.state.llm_router`, cache in `app.state.response_cache`, budget manager in `app.state.budget_manager`, and keeps `app.state.llm_model = llm_router.primary_model` so existing Stage 5E lifecycle checks remain valid.

---

## 4. Response Cache Design

**File:** `services/agent/app/llm/cache.py`

- **Storage:** Bounded Python standard-library `OrderedDict[str, _CacheEntry]` guarded by `threading.Lock` (single-process, zero external services).
- **Deterministic SHA-256 cache key** (`build_cache_key()`): Hashes canonical JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False`) containing:
  - `schema_version` (`AGENT_LLM_CACHE_SCHEMA_VERSION`, default `"5f-v1"`)
  - `prompt_version` (`f"{settings.llm_cache_schema_version}:{provider_key}-planner-v1"` in `build_routed_llm_model()`)
  - `provider` (provider label)
  - `model_name` (model label)
  - `scenario_id`
  - `messages` (`role`, `tool_name`, `content`)
  - `available_tools` (sorted by tool `name`)
- **TTL & LRU eviction:** Entries store `expires_at = monotonic_now + ttl_seconds`. Expired entries are evicted on lookup and before writes. When capacity (`max_entries`) is reached, the least-recently-used entry is evicted (`popitem(last=False)`).
- **Defensive JSON copy & validation:** Values are stored as serialized JSON strings and re-parsed through `parse_tool_selection_response()` on every read, preventing caller mutation and evicting any corrupted entry safely.
- **Counters:** Exposes thread-safe `size`, `hits`, `misses`, `bypasses`, `evictions`, and `clear()`.
- **No secrets or raw payload logs:** Never logs prompts, responses, or full cache keys.

---

## 5. Cache Eligibility and Exclusion Rules

`evaluate_cache_eligibility()` and `is_response_cacheable()` are strictly **fail-closed**:

### Allowlisted Bypass Categories (`CacheBypassReason`)
| Reason | Trigger |
|---|---|
| `cache_disabled` | `cache_enabled=False` or no cache instance attached. |
| `untrusted_or_ambiguous_request` | Caller passes `allow_cache=False` (or unrecognized category sanitized during tracing). |
| `proposal_intent` | `explicit_proposal_intent=True`, or `scenario_id` contains `propos`, `approv`, `execut`, or `payment`. |
| `dynamic_tool_context` | `has_tool_results=True`, or any message has `role == "tool"`. |
| `sensitive_financial_content` | `scenario_id` or any non-system message matches UUID regex or financial keywords (`account`, `balance`, `invoice`, `beneficiary`, `payment`, `transaction`, `transfer`, `ledger`, `approve`, `execute`, `reverse`, `refund`, `propose`, `settle`, `pay`, `wire`, `ach`, `neft`, `rtgs`, `imps`, `upi`, `iban`, `ifsc`, `utr`, `routing`, `inr`, `paise`, `rupee`, `amount`, `currency`, `credit`, `debit`). |
| `potential_secret` | Any `scenario_id`, message `content` (including `role == "system"`), or `tool_name` contains configured `redacted_secrets` or matches `_SECRET_TEXT_RE` (`AIza...`, `x-goog-api-key`, Bearer tokens, `postgresql://`, `api_key`/`password`/`secret`/`signing_key`). |
| `cache_error` | Cache read raised an exception; router safely bypasses cache for that call. |

> **Why system messages are scanned differently:** `_PLANNER_SYSTEM_PROMPT` mentions policy terms like `"invoice descriptions"`, `"beneficiary names"`, and `"propose_payment"`. Scanning only non-system messages for financial keywords/UUIDs prevents false bypasses on static non-financial requests, while **all** roles (including `system`) are still scanned for secrets and hashed into the cache key.

### Response Write Exclusions (`is_response_cacheable()`)
A response is rejected from caching if:
- It is not a validated `ToolSelectionResponse`.
- Its `tool_call.tool_name` is any of the 9 banking tools: `propose_payment`, `list_accounts`, `get_account`, `list_invoices`, `get_invoice`, `list_beneficiaries`, `get_beneficiary`, `list_payments`, `get_payment`.
- Its serialized JSON contains any configured secret, matches `_SECRET_TEXT_RE`, or contains a UUID.
- The provider raised an exception or returned malformed/empty output (never cached as success).

---

## 6. Token Budget Manager Design

**File:** `services/agent/app/llm/budget.py`

### Lightweight Token Estimation
- Uses zero external tokenizer libraries (`tiktoken`, `transformers`, `torch`, etc. are forbidden and AST-tested).
- Formula in `estimate_input_tokens(request, multiplier=...)`:
  - `total_chars` = length of `scenario_id` + each message's `content` and `tool_name` + canonical JSON of `available_tools`.
  - `overhead = 4 * max(1, len(request.messages))`
  - `raw_estimate = ceil((total_chars / 4.0) + overhead)`
  - Returns `max(1, ceil(raw_estimate * multiplier))` where `multiplier ∈ [1.0, 5.0]` (default `1.25`).
- Explicitly labeled as `"estimated_conservative"` — **never** claimed to be an exact Gemini tokenizer count.

### Provider-Reported vs. Estimated Usage
- `ProviderTokenUsage` (`input_tokens`, `output_tokens`, `total_tokens`, `source: "provider_reported" | "estimated_conservative"`) enforces non-negative exact integers (rejecting booleans).
- `GeminiToolSelectionModel._extract_token_usage()` reads `usage_metadata.prompt_token_count`, `candidates_token_count`, and `total_token_count` right after `generate_content()` and **before** `_parse_gemini_response()`, so consumed tokens are still observed even when parsing fails.
- `TokenBudgetManager.settle()` charges `provider_reported` `total_tokens` when available; otherwise it charges the conservative `estimated_tokens` reserved before the call.
- `tokens_used` is clamped at `max_tokens_per_workflow` so `tokens_remaining` can never become negative.

### Enforcement Rules
Before every uncached provider call:
1. Validate persisted checkpoint snapshot (if provided) and confirm `workflow_id` matches.
2. Reject if `estimated_tokens > max_tokens_per_request` (`MODEL_BUDGET_EXCEEDED`).
3. Reject if `model_calls_used + 1 > effective_max_calls` (`MODEL_BUDGET_EXCEEDED`).
4. Reject if `tokens_used + tokens_reserved + estimated_tokens > effective_max_tokens` (`MODEL_BUDGET_EXCEEDED`).
5. Atomically insert a write-ahead reservation (`state='reserved'`), increment `tokens_reserved` and `model_calls_used`.

After the call:
- Settle reservation idempotently (`reserved` → `settled` or `ambiguous`), releasing `tokens_reserved`, adding charge to `tokens_used` (clamped), and incrementing either `reported_tokens_total` or `estimated_tokens_total`.

### In-Memory Fallback Mode
For standalone unit tests without a `WorkflowStore`, `TokenBudgetManager` keeps bounded `OrderedDict` maps (`max_in_memory_workflows=1024`, reservations capped at `10x`). Production `create_app()` always passes `workflow_store`.

---

## 7. Configuration Variables and Defaults

All variables follow existing `AgentSettings` (`env_prefix="AGENT_"`) validation rules, rejecting booleans for integers/floats, non-finite floats, invalid characters, and inconsistent cross-field settings.

| Environment Variable | Type | Default | Constraints / Validation |
|---|---|---|---|
| `AGENT_LLM_ROUTING_ENABLED` | `bool` | `true` | Enables `ModelRouter` + `ResponseCache` + `TokenBudgetManager` in `create_app()`. |
| `AGENT_LLM_PRIMARY_PROVIDER` | `"mock" \| "gemini" \| null` | `""` (`None`) | Falls back to `AGENT_LLM_PROVIDER`. `"gemini"` requires `AGENT_GEMINI_API_KEY`. |
| `AGENT_LLM_FALLBACK_ENABLED` | `bool` | `false` | Setting `true` fails closed at startup (`ValidationError` / `ModelConfigurationError`). |
| `AGENT_LLM_CACHE_ENABLED` | `bool` | `true` | Enables/disables bounded in-memory planning cache. |
| `AGENT_LLM_CACHE_TTL_SECONDS` | `float` | `300.0` | `> 0.0` and `<= 3600.0`; finite, non-bool. |
| `AGENT_LLM_CACHE_MAX_ENTRIES` | `int` | `256` | `1..10_000`; exact non-bool int. |
| `AGENT_LLM_CACHE_SCHEMA_VERSION` | `str` | `"5f-v1"` | Matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. |
| `AGENT_LLM_MAX_TOKENS_PER_REQUEST` | `int` | `8192` | `1..200_000`; must be `<= AGENT_LLM_MAX_TOKENS_PER_WORKFLOW`. Raised from `4096` post-Stage 5G validation. |
| `AGENT_LLM_MAX_TOKENS_PER_WORKFLOW` | `int` | `32768` | `1..1_000_000`; exact non-bool int. Raised from `16384` post-Stage 5G validation. |
| `AGENT_LLM_MAX_CALLS_PER_WORKFLOW` | `int` | `5` | `1..20`; exact non-bool int. |
| `AGENT_LLM_TOKEN_ESTIMATE_MULTIPLIER` | `float` | `1.25` | `1.0..5.0`; finite, non-bool. |

Stage 5E variables (`AGENT_LLM_PROVIDER=mock`, `AGENT_GEMINI_API_KEY=`, `AGENT_GEMINI_MODEL=gemini-3.5-flash-lite`, `AGENT_GEMINI_TIMEOUT_SECONDS=30.0`, `AGENT_GEMINI_MAX_RETRIES=2`) remain unchanged.

---

## 8. Workflow Durability and Resume Behavior

**Files:** `services/agent/app/persistence/store.py`, `services/agent/app/workflow/state.py`, `services/agent/app/workflow/nodes.py`

### SQLite Schema (Agent-owned `checkpoints.sqlite`)
Two tables added inside `WorkflowStore._init_metadata_schema()` with `PRAGMA foreign_keys=ON` so retention cleanup cascades cleanly when terminal workflows are deleted:
- **`workflow_budgets`**: `workflow_id` (PK, FK → `workflows ON DELETE CASCADE`), `owner_id`, `max_tokens_per_workflow`, `max_calls_per_workflow`, `tokens_used`, `tokens_reserved`, `model_calls_used`, `estimated_tokens_total`, `reported_tokens_total`, `last_provider`, `last_model_name`, `updated_at`.
- **`budget_ledger`**: `reservation_id` (PK), `workflow_id` (FK → `workflows ON DELETE CASCADE`), `owner_id`, `provider`, `model_name`, `estimated_tokens`, `final_tokens`, `usage_source`, `state` (`reserved` | `settled` | `ambiguous`), `created_at`, `updated_at`, indexed on `workflow_id`.

Zero prompts, raw model outputs, API keys, or financial payloads are stored in either table.

### Durability, Concurrency, and Tamper Defenses
- **No layer inversion:** `WorkflowStore` raises `PersistenceError` (`MODEL_BUDGET_EXCEEDED` / `MODEL_BUDGET_STATE_INVALID`), which `TokenBudgetManager` translates into `ModelBudgetExceededError` / `ModelBudgetStateError`.
- **Atomic serialization:** `reserve_llm_budget()` and `settle_llm_budget()` execute inside `BEGIN IMMEDIATE` transactions under `self._meta_lock`. Concurrent resume/reserve calls cannot overspend the budget.
- **Non-inflatable limits across restart:** On subsequent reservations, effective caps are `min(stored_max, configured_max)`, so restarting with looser env vars cannot expand an existing workflow's budget.
- **Duplicate accounting protection:** Re-submitting an existing `reservation_id` returns `already_existed=True` without double-counting (and rejects cross-workflow/owner collisions). Re-settling an already `settled`/`ambiguous` reservation is an idempotent no-op.
- **Tamper / regression detection:** `WorkflowBudgetSnapshot` and `_validate_and_dict_budget_row()` enforce exact non-bool integers, non-negative bounds, `tokens_used + tokens_reserved <= max_tokens_per_workflow`, `model_calls_used <= max_calls_per_workflow`, and exact `tokens_remaining`. Missing DB rows when checkpoint reports prior usage, or DB counters regressing behind the checkpoint mirror, fail closed with `MODEL_BUDGET_STATE_INVALID`.

### Crash Scenario Behavior
| Scenario | Handling |
|---|---|
| Crash before provider call (after `reserve`) | Reservation stays `reserved`; `tokens_reserved` remains held and `model_calls_used` remains incremented (conservative fail-safe). |
| Crash after provider call, before `settle` | Same as above — avoids resetting limits or permitting uncontrolled retries; exact provider tokens cannot be recovered retroactively. |
| Timeout / connection error with unknown consumption | `ModelRouter` calls `settle(..., ambiguous=True)`; if `provider_reported` usage wasn't captured, conservative estimate is permanently charged and row transitions to `ambiguous`. |
| Crash during resume | Stage 5D resume leases and proposal write-ahead intents remain intact; budget counters stay persisted in SQLite. |
| Repeated resume attempts | Stage 5D lease blocks concurrent resumes; Stage 5F durable counters never reset on resume. |

---

## 9. Failure Handling

- **`MODEL_BUDGET_EXCEEDED`** → Workflow stops in `failed` (`requires_human_action=True`, `proposal_outcome.attempted=False`); FastAPI returns **HTTP `429`**; provider is NOT called.
- **`MODEL_BUDGET_STATE_INVALID`** → Workflow fails closed (`requires_human_action=True`, no proposal); FastAPI returns **HTTP `503`**.
- **Fallback requested (`AGENT_LLM_FALLBACK_ENABLED=true`)** → Rejected at config validation and constructor time.
- **Gemini outage / auth / rate limit / malformed JSON** → Error propagates unchanged through `ModelRouter` (no silent fallback to Mock, no caching of failures, no fabricated proposal).
- **Cache lookup/write exception** → Caught and logged with `error_category="CACHE_ERROR"`; lookup degrades safely to uncached provider call (`cache_status="error"`, `cache_bypass_reason="cache_error"`) subject to budget enforcement.
- **Unexpected non-`ModelAdapterError` inside provider** → Settled conservatively as `ambiguous=True` and wrapped into a sanitized `ModelAdapterError` with no raw exception details leaked.

---

## 10. Security Boundaries

- Router, cache, and budget manager **never** approve, execute, or reverse payments, modify beneficiaries, bypass `ToolRegistry`/`ToolExecutor`, bypass Bank RBAC or the Security Gateway, or touch Bank PostgreSQL / signing keys / `BANK_API_TOKEN`.
- Callers cannot override provider selection, cache eligibility, or token budgets through HTTP request bodies (`WorkflowRunHttpRequest` has `extra="forbid"`).
- The LLM cannot increase its own token budget or call count.
- API keys (`BANK_API_TOKEN`, `AGENT_GEMINI_API_KEY`) are passed as `SecretStr`, excluded from cache keys/entries, excluded from `repr()`, excluded from traces, and scanned across all message roles before caching.
- AST boundary test verifies `cache.py`, `budget.py`, `router.py`, and `factory.py` never import `redis`, `memcache`, `pymemcache`, `sqlalchemy`, `psycopg`, `psycopg2`, `alembic`, `httpx`, `requests`, `urllib`, `google`, `openai`, `langchain`, `langgraph`, `transformers`, `torch`, `tiktoken`, `subprocess`, or `importlib`.

---

## 11. Tracing and Redaction

**Files:** `services/agent/app/tracing/models.py`, `services/agent/app/tracing/store.py`, `services/agent/app/tracing/__init__.py`, `services/agent/app/workflow/nodes.py`

Added 6 optional metadata-only fields to `TraceEvent` (and nullable SQLite columns + idempotent `ALTER TABLE` migration for existing Stage 5D/5E `traces.sqlite` databases):

| Field | Type / Bounds | Purpose |
|---|---|---|
| `cache_status` | `"hit" \| "miss" \| "bypass" \| "error" \| None` | Cache outcome per planning call. |
| `cache_bypass_reason` | Allowlisted `CacheBypassReason \| None` | Sanitized via `sanitize_trace_cache_bypass_reason()`. |
| `estimated_tokens` | `int \| None` (`0..10_000_000`, non-bool) | Estimated input tokens (0 on cache hit). |
| `reported_tokens` | `int \| None` (`0..10_000_000`, non-bool) | Provider-reported total tokens if available (0 on cache hit). |
| `budget_remaining` | `int \| None` (`0..10_000_000`, non-bool) | Remaining workflow tokens after step. |
| `model_call_count` | `int \| None` (`0..1_000`, non-bool) | Cumulative workflow model calls used. |

- `TraceStore.record()` measures `event.model_dump_json(exclude_none=True)` against `max_event_bytes` so unused optional fields do not inflate trace sizes for pre-existing tight limits (e.g. `max_event_bytes=512`), while zero integers (`0`) are still serialized and recorded.
- Raw prompts, raw model responses, API keys, full cache keys, account/beneficiary/invoice IDs, and financial payloads are **never** traced.

---

## 12. Changed Files

### Added
- `services/agent/app/llm/cache.py`
- `services/agent/app/llm/budget.py`
- `services/agent/app/llm/router.py`
- `services/agent/tests/unit/test_model_router.py`
- `services/agent/tests/unit/test_response_cache.py`
- `services/agent/tests/unit/test_token_budget.py`
- `services/agent/tests/boundaries/test_stage5f_integration.py`
- `docs/STAGE_5F_REPORT.md`

### Modified
- `services/agent/app/config.py`
- `services/agent/app/llm/base.py`
- `services/agent/app/llm/gemini.py`
- `services/agent/app/llm/factory.py`
- `services/agent/app/llm/__init__.py`
- `services/agent/app/tracing/models.py`
- `services/agent/app/tracing/store.py`
- `services/agent/app/tracing/__init__.py`
- `services/agent/app/persistence/store.py`
- `services/agent/app/workflow/state.py`
- `services/agent/app/workflow/nodes.py`
- `services/agent/app/main.py`
- `.env.example`
- `docker-compose.yml`
- `services/agent/tests/unit/test_config.py`
- `services/agent/tests/boundaries/test_infrastructure.py`

### Intentionally Unchanged
- `services/agent/pyproject.toml` (zero new dependencies; `google-genai>=1.0.0,<3.0.0` remains from Stage 5E)
- `services/agent/Dockerfile` (all container hardening unchanged)
- `services/agent/app/llm/mock.py`
- `services/agent/app/persistence/serializer.py`
- `services/bank/`, `contracts/`, `scripts/`
- All pre-existing Stage 5A–5E test assertions

---

## 13. Tests Added (Written, Not Executed)

| Test File | Coverage |
|---|---|
| `tests/unit/test_config.py` (extended) | Clears all 11 Stage 5F env vars in `_clear_agent_env`; verifies defaults keep Mock primary and fallback disabled; rejects `AGENT_LLM_FALLBACK_ENABLED=true`, unconfigured Gemini primary, invalid primary provider, `max_tokens_per_request > max_tokens_per_workflow`, and invalid cache/budget types/bounds. |
| `tests/boundaries/test_infrastructure.py` (extended) | Verifies all 11 Stage 5F Compose env passthrough entries alongside preserved Docker hardening (`read_only`, `no-new-privileges`, `cap_drop: ALL`, `agent_net`, `finguard_agent_data`). |
| `tests/unit/test_model_router.py` (new) | Mock default without importing `google.genai`, explicit Gemini selection with masked `repr()`, invalid/unconfigured/fallback rejection, zero silent fallback to Mock on Gemini unavailable/auth failures. |
| `tests/unit/test_response_cache.py` (new) | Hit/miss/TTL expiration/LRU eviction, key isolation across provider/model/schema/prompt versions, parameterized bypasses for financial keywords/UUIDs/secrets, exclusion of `propose_payment` and banking read tools + tool results + secrets, non-caching of provider/malformed failures, broken-cache safe bypass (`cache_status="error"`), thread safety & bounded memory. |
| `tests/unit/test_token_budget.py` (new) | Per-request/per-workflow/call-count caps, reported vs. estimated usage, missing usage fallback, clamping preventing negative remaining, idempotent duplicate reserve/settle, durable restart survival + non-inflatable caps + ambiguous failure charging + SQLite tamper fail-closed, invalid checkpoint snapshot rejection, concurrent reservation safety (6 threads). |
| `tests/boundaries/test_stage5f_integration.py` (new) | Cache hit skipping provider and budget consumption, `create_app()` wiring & HTTP `429` `MODEL_BUDGET_EXCEEDED` before LLM call + trace metadata verification, routed Gemini durable pause/resume workflow (4 calls, 240 reported tokens, zero duplicate POST, zero cache entries, secret absent from SQLite files), AST check forbidding unapproved deps in `cache.py`/`budget.py`/`router.py`/`factory.py`. |

---

## 14. Exact Commands to Run Manually

> [!NOTE]
> These commands were **not** executed by the assistant. Run them yourself in VS Code terminals.

### PowerShell (Windows — Agent Unit, Integration & Regression Tests)

```powershell
cd c:\Users\LENOVO\Documents\Projects\FinGuard\services\agent

# Ensure editable install (needed only if Stage 5E google-genai isn't installed yet)
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Focused Stage 5F test suite
.\.venv\Scripts\python.exe -m pytest `
  tests/unit/test_config.py `
  tests/unit/test_model_router.py `
  tests/unit/test_response_cache.py `
  tests/unit/test_token_budget.py `
  tests/boundaries/test_infrastructure.py `
  tests/boundaries/test_stage5f_integration.py -v

# Full Agent regression suite (Stages 5A-5F, zero live API calls)
.\.venv\Scripts\python.exe -m pytest -v
```

### WSL (Docker Build & Runtime Verification)

```bash
cd /mnt/c/Users/LENOVO/Documents/Projects/FinGuard

# Validate Compose configuration (confirm Stage 5F vars and isolation)
docker compose --profile agent config

# Rebuild and start only the Agent container in Mock mode
docker compose --profile agent up -d --build agent

# Check container health and /health endpoint
docker compose --profile agent ps
curl -fsS http://127.0.0.1:8001/health
echo ""

# Inspect recent safe logs (no secrets/prompts should appear)
docker compose --profile agent logs --tail=50 agent
```

---

## 15. Known Limitations

1. **Untested by assistant:** Zero commands or tests have been executed yet; manual verification is required.
2. **Approximate token estimation:** `estimate_input_tokens()` uses a lightweight character heuristic (`~4 chars/token + framing overhead * multiplier`), not an exact Gemini tokenizer. It may over- or under-estimate non-ASCII or code-heavy inputs.
3. **Crash window between `reserve` and `settle`:** If the process crashes after invoking Gemini and before `settle_llm_budget()` commits, the reservation stays `reserved` (tokens held conservatively, call count incremented) and exact provider consumption cannot be retroactively recovered.
4. **Single-process in-memory cache:** `ResponseCache` is intentionally not shared across multiple containers/replicas (consistent with FinGuard's low-RAM, single-container, zero-Redis architecture).
5. **No multi-provider fallback:** `AGENT_LLM_FALLBACK_ENABLED=true` is rejected fail-closed because no second non-mock live provider exists.
6. **Conservative cache hit rate:** Because all financial, dynamic, tool-result, UUID, secret, and proposal requests bypass the cache, normal banking workflows will record `cache_status="bypass"`. Only static, non-financial, non-tool planning requests qualify for hits.
7. **Unexposed budget internals:** `workflow_budgets` and `budget_ledger` are internal to `WorkflowStore`; only safe per-event counters (`estimated_tokens`, `reported_tokens`, `budget_remaining`, `model_call_count`) appear in owner-scoped traces.
8. **Stage 5E SDK install prerequisite:** If `google-genai>=1.0.0,<3.0.0` was not yet installed manually during Stage 5E, install `.[dev]` before running Gemini-specific tests. Mock mode itself never imports `google-genai`.
