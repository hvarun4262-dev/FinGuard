# Stage 5G Report — Security and End-to-End Integration Verification

> **Execution status:** Stage 5G tests have been executed by the project developer and the reported test runs passed. The focused Stage 5G run reported **82 passed, 1,220 deselected**; the broad regression run reported **1,220 passed, 82 deselected**. Additional project test runs reported **156 passed** and **509 passed**. Restricted Agent API contract verification was also reported successful. These are developer-provided terminal results, not executions performed by this documentation update. No live Gemini API test is implied by these offline test results.

---

## 1. Stage 5G Objective

Stage 5G adds the final security and end-to-end integration verification layer for the Stage 5 Agent Service (`5A`–`5F`), confirming without redesigning existing services that:

1. The Agent remains strictly within its 9-operation restricted banking contract and cannot approve, reject, review, execute, reconcile, reverse, cancel, or modify beneficiaries, accounts, invoices, transactions, or ledger records.
2. The deterministic Bank Service Security Gateway remains the sole authority for financial authorization.
3. Malicious, malformed, or prompt-injected model outputs and retrieved banking records fail closed before reaching the Bank API client.
4. Durable workflow pause/resume, restart recovery, ownership checks, lease controls, and duplicate-proposal prevention hold across full FastAPI `create_app()` lifecycles.
5. Stage 5F Model Router, bounded Response Cache, and durable Token Budget Manager controls fail closed and cannot be bypassed via resume or tampering.
6. Execution traces, persisted checkpoints, HTTP error bodies, and application logs exclude secrets, raw prompts, raw model JSON, sensitive financial fields, and full cache keys.
7. Docker, Compose, and package-level isolation keep the Agent separated from Bank PostgreSQL and signing keys.

All tests are deterministic, offline, synthetic-data-only, require zero new dependencies, and preserve all existing Stage 5A–5F passing tests untouched.

---

## 2. Existing Test Coverage Reviewed

The following existing documentation, contracts, production modules, and tests were inspected prior to writing Stage 5G tests:

- **Reports & design specs:** `docs/STAGE_5A_REPORT.md` through `docs/STAGE_5F_REPORT.md`, `docs/PAYMENT_STATE_MACHINE.md`, `docs/LEDGER_DESIGN.md` (partial read up to byte limit), `contracts/openapi/agent_api.json` (all 1,829 lines).
- **Agent source:** `config.py`, `main.py`, `auth.py`, `bank_client/client.py`, `bank_client/generated/__init__.py`, `tools/banking.py`, `tools/registry.py`, `tools/executor.py`, `llm/{base,mock,gemini,cache,budget,router,factory}.py`, `persistence/{store,errors}.py`, `tracing/{models,store}.py`, `workflow/{models,nodes,graph}.py`.
- **Agent tests:** `conftest.py`, `boundaries/test_security_boundaries.py`, `boundaries/test_workflow_security.py`, `boundaries/test_infrastructure.py`, `boundaries/test_stage5f_integration.py`, `unit/test_workflow_api.py`, `unit/test_pause_resume.py`, `unit/test_workflow_durability.py`, `unit/test_workflow_graph.py`, `unit/test_workflow_tracing.py`, `unit/test_model_router.py`, `unit/test_response_cache.py`, `unit/test_token_budget.py`, `unit/test_config.py`, `unit/test_gemini_llm.py` (partial), `unit/test_banking_tools.py` (partial), `contract/test_agent_api_contract.py`.
- **Bank Service & CI/infra:** `services/bank/pyproject.toml`, `services/bank/app/main.py`, `services/bank/app/auth.py`, `services/bank/app/api/payments.py`, `services/bank/app/api/approvals.py`, `services/bank/tests/conftest.py`, `services/bank/tests/api/test_route_permission_matrix.py`, `docker-compose.yml`, `services/agent/Dockerfile`, `.env.example`, `.github/workflows/ci.yml`.

Previously verified baseline reported by the developer (prior to Stage 5G additions):

- Focused workflow API tests: **3 passed**
- Complete Agent suite: **431 passed**
- Restricted Agent API contract and generated client models: **verified**
- Agent Docker container: **healthy**, `/health` returned **HTTP 200**

---

## 3. Coverage Gaps Identified

| Area | Already Covered (5A–5F) | Gap Filled by Stage 5G |
| --- | --- | --- |
| Contract vs ToolRegistry parity (Task B) | `BankApiClient` method allowlist; OpenAPI contract drift test | Single test cross-checking all 9 `ToolRegistry` entries `(http_method, path_template, required_permission)` directly against `contracts/openapi/agent_api.json`, confirming excluded Bank routes are absent from contract and return `404` on the Agent FastAPI surface |
| Malicious args & injection (Task C) | Invoice `raw_source_text` injection; 13 forbidden tool names | Beneficiary (`legal_name`/`display_name`), account (`owner_name`), and payment (`purpose`) injection with `UNTRUSTED_TOOL_DATA_BEGIN`/`END` verification; 10 additional forbidden banking operations; wrong types (`bool`/`float`/`str`/`int`), missing/unexpected keys, `math.nan`, depth-20 nesting, malformed `arguments` string/list, extra response fields, and SQL-like query-param containment |
| Full HTTP end-to-end lifecycle across restart (Tasks D & E) | Direct `AgentWorkflow.resume()` tests (bypassing FastAPI HTTP layer) | Full `TestClient(create_app())` lifecycle across app close and recreation on persistent `data_dir` covering `pending_review`, `gateway_approved -> approved -> executed`, and `rejected`, plus HTTP `409`/`410`/`404`, active/expired leases, ambiguous `POST` reconciliation (`ReadTimeout`, `500`, malformed `201`), and resume Bank status-check failures (`429`/`503`/`ReadTimeout`) releasing the lease |
| Router / cache / budget security (Task F) | Unit tests for router/cache/budget; single `create_app()` over-budget test | Budget persistence across `create_app()` restart; exhausted budget cannot be bypassed by resume or `workflow_id` reuse; tampered `workflow_budgets` fails closed (HTTP `503` on `MODEL_BUDGET_STATE_INVALID`); ambiguous routed Gemini failure keeps conservative charge (`state='ambiguous'`, no refund, no cache, no silent Mock fallback); corrupted cache entry eviction & cache-lookup error fallback; cache key absent from traces/logs; `build_routed_llm_model()` defense-in-depth |
| Trace & log redaction (Task G) | Per-component redaction tests | Unified `caplog` + `traces.sqlite` + `checkpoints.sqlite` + HTTP body verification across success/pause/resume, Bank `401`/`429`/`503`/timeout/invalid-JSON, Gemini timeout/quota/auth/malformed, `MODEL_BUDGET_EXCEEDED`, `MODEL_BUDGET_STATE_INVALID`, and cache hit/error |
| Infrastructure & package isolation (Task H) | Dockerfile/Compose core checks; `app/workflow` & `app/llm` AST scans | `postgres` off `agent_net`; `tmpfs: /tmp`; `cap_drop: ALL`; exact single `EXPOSE 8001`; no `services/bank` or `5432` in Dockerfile; forbidden env vars absent; whole-package AST scan across **all** `services/agent/app/**/*.py` files (including lazy-only `google` import check in `gemini.py`) |
| Failure & resilience (Task I) | `BankApiClient` unit error tests | HTTP-level Bank `503`, `ConnectError`, malformed JSON, leaked `bank_account_number` on `BeneficiarySummaryRead`, `401`; `record_proposal_intent` `CheckpointStorageError` blocking `POST` fail-closed; closed `TraceStore` staying fail-soft without breaking proposal/budget persistence |

---

## 4. New Test Files and Test Scenarios

### Implemented and executed (developer-reported passing results)

1. `services/agent/tests/boundaries/test_stage5g_security_boundaries.py`
   - `test_tool_registry_matches_restricted_openapi_contract_exactly`
   - `test_additional_forbidden_operations_rejected_before_bank_http` (10 parametrized forbidden tools)
   - `test_wrong_types_missing_unexpected_and_injection_args_blocked_before_http` (16 parametrized cases)
   - `test_malformed_model_tool_call_payloads_fail_closed_before_http` (3 parametrized malformed envelopes)
   - `test_sql_like_filter_string_stays_inert_query_param_on_restricted_base_url`
   - `test_prompt_injection_in_beneficiary_account_and_payment_records_stays_inert` (3 parametrized entity targets)
   - `test_stage5g_infrastructure_and_whole_package_isolation`

2. `services/agent/tests/integration/__init__.py`
   - Package marker for integration tests.

3. `services/agent/tests/integration/test_stage5g_end_to_end.py`
   - `test_end_to_end_http_lifecycle_across_app_restart` (`pending_review_only`, `approved_and_executed`, `rejected_by_human`)
   - `test_http_lifecycle_rejects_duplicate_leased_expired_cancelled_and_terminal_resumes`
   - `test_ambiguous_proposal_outcomes_reconcile_without_duplicate_post_across_restart` (`read_timeout`, `http_500`, `malformed_201`)
   - `test_resume_bank_status_check_failure_keeps_paused_releases_lease_and_recovers` (`rate_limit_429`, `unavailable_503`, `timeout`)
   - `test_bank_unavailable_connection_and_invalid_responses_map_safely` (`503`, `ConnectError`, malformed JSON, leaked `bank_account_number`, `401`)
   - `test_checkpoint_intent_failure_blocks_post_and_trace_failure_stays_fail_soft`

4. `services/agent/tests/boundaries/test_stage5g_llm_budget_redaction.py`
   - `test_budget_persists_across_restart_and_exhaustion_cannot_be_bypassed_by_resume`
   - `test_tampered_persisted_budget_state_fails_closed_with_503`
   - `test_ambiguous_routed_gemini_failures_keep_conservative_charge_without_fallback` (`MODEL_TIMEOUT`, `MALFORMED_MODEL_RESPONSE`)
   - `test_corrupted_cache_entry_evicted_safely_and_cache_keys_absent_from_traces`
   - `test_build_routed_llm_model_fails_closed_on_fallback_or_missing_gemini_key`
   - `test_unified_trace_and_log_redaction_across_success_and_failure_paths`

### Executed — developer-reported results

- Focused Stage 5G selection: **82 passed, 1,220 deselected**.
- Broad regression selection: **1,220 passed, 82 deselected**.
- Additional reported test runs: **156 passed** and **509 passed**.
- Restricted Agent API contract verification: **successful**.

The focused and broad results are recorded as provided in the project's terminal logs. These results were not independently rerun while editing this report.

### Remaining manual checks

- Re-run the commands below locally whenever code changes, and retain the terminal output with the commit/CI record.
- Run the optional WSL Docker health and live network-isolation checks if the running container state needs re-verification.

---

## 5. Security Boundaries Verified (Design)

- Sealed `ToolRegistry` contains exactly 9 tools (8 read-only + `propose_payment`), matching `contracts/openapi/agent_api.json` and `ALLOWED_OPERATION_KEYS` 1-to-1.
- Agent FastAPI service exposes only health and workflow tracking/trace routes; excluded approval, execution, rejection, cancellation, reversal, beneficiary-mutation, ledger, audit, and raw tool-execution routes return `404`.
- All invalid tool names, wrong types, non-finite numbers, deep nesting, missing/extra fields, URL/SQL injection strings in UUID fields, and malformed model outputs are rejected before any HTTP call reaches `BankApiClient`.
- Untrusted text inside beneficiary, account, and payment responses is wrapped between `UNTRUSTED_TOOL_DATA_BEGIN` and `UNTRUSTED_TOOL_DATA_END` and cannot bypass `PROPOSAL_INTENT_REQUIRED`.
- Read-only SQL-like filter strings remain inert URL query parameters sent exclusively to the configured restricted `bank_api_base_url` host and path.

---

## 6. End-to-End Workflow Verification Design

Because `services/agent` and `services/bank` both use top-level package name `app` and CI runs them in separate virtualenvs (`.github/workflows/ci.yml` installs only `./services/agent[dev]` without `sqlalchemy`/`psycopg` in `agent-tests`, and only `./services/bank[dev]` without `langgraph`/`google-genai` in `bank-tests`), importing `services/bank/app` inside `services/agent/tests/` would collide on `sys.modules["app"]` and break CI isolation.

Accordingly, `test_stage5g_end_to_end.py` exercises the **complete real Agent stack** via `TestClient(create_app(...))` (monkeypatching only `app.llm.factory.build_default_mock_scenarios` so the real `ModelRouter`, `ResponseCache`, `TokenBudgetManager`, `WorkflowStore`, `TraceStore`, `ToolRegistry`, `ToolExecutor`, and `BankApiClient` all wire up unchanged) against a faithful stateful `_SimulatedBankBackend` (`httpx.MockTransport`):

- Enforces Bearer token authentication (`401` on missing/wrong token).
- Exposes strictly the 9 contract routes (`403` on any unexpected/forbidden route).
- Enforces idempotency on `POST /api/v1/payments` and starts new proposals at `pending_review`.
- Enforces valid `PaymentStatus` transitions from `docs/PAYMENT_STATE_MACHINE.md` strictly via external test-harness methods (`advance_payment`), never exposed to Agent HTTP.
- Verifies factual summaries for `pending_review`, `executed`, and `rejected` outcomes (never claiming unverified approval or execution).

Live Bank-side route RBAC enforcement across all 31 Bank routes × 5 principals (including audited `403` denials for `agent_service`) remains verified by `services/bank/tests/api/test_route_permission_matrix.py`.

---

## 7. Checkpoint and Resume Verification

- Full FastAPI app close and recreation (`app1` -> `app2`) over the same temporary `data_dir` verifies durable persistence of LangGraph checkpoints, `proposal_intents`, and `workflow_budgets`.
- Verifies HTTP `409` for duplicate `workflow_id` (`WORKFLOW_ALREADY_EXISTS`), active unexpired lease (`WORKFLOW_CONCURRENT_RESUME`), cancelled workflow (`INVALID_STATUS_TRANSITION`), and completed terminal workflow (`INVALID_STATUS_TRANSITION`).
- Verifies HTTP `410` for expired workflow (`WORKFLOW_EXPIRED`) and HTTP `404` for cross-owner (`bob` accessing `alice`'s workflow).
- Verifies expired lease recovery permits safe resume without duplicate `POST`.
- Verifies ambiguous `POST /api/v1/payments` faults (`ReadTimeout`, `500`, malformed `201`) pause as `proposal_outcome_uncertain`, survive app restart, and reconcile strictly read-only via `GET /api/v1/payments` with `post_count == 1`.
- Verifies Bank status-check errors during resume (`429`, `503`, `ReadTimeout`) map to `429`/`502`/`504`, keep `awaiting_human_review` with `pause_reason="bank_status_check_failed"`, release `active_run_id`/`lease_expires_at`, and allow subsequent clean resume.

---

## 8. Model Router, Cache, and Token Budget Verification

- Budget call/token counts persist across `create_app()` restart and cannot be reset by reusing `workflow_id` (`409`) or resuming.
- Tampered `workflow_budgets` rows (`tokens_used = 999999`) raise `MODEL_BUDGET_STATE_INVALID`, fail closed in `TokenBudgetManager.reserve()`, and map to HTTP `503` in FastAPI.
- Ambiguous routed Gemini failures (`ModelTimeoutError`, `MalformedModelResponseError`) retain conservative charges (`budget_ledger.state == "ambiguous"`, `usage_source == "estimated_conservative"`, `tokens_reserved == 0`), never refund, never cache, and never invoke a co-registered Mock provider (`mock_guard.calls == 0`).
- Tampered cache entries (extra schema field or corrupt JSON) are evicted safely on read and fall back to a fresh provider call; cache lookup exceptions degrade to `cache_status="error"` / `cache_bypass_reason="cache_error"`; SHA-256 cache keys never appear in traces or logs.
- `build_routed_llm_model()` rejects `llm_fallback_enabled=True` and missing Gemini API key even if `AgentSettings` validation is bypassed, and never imports `google.genai` in Mock mode.

---

## 9. Trace and Log Redaction Verification

`test_unified_trace_and_log_redaction_across_success_and_failure_paths` scans HTTP responses, `GET /api/v1/workflows/{id}/traces`, raw `traces.sqlite` bytes, raw `checkpoints.sqlite` bytes, and `caplog` (`DEBUG` level) across:

- Success + pause + resume with sensitive `account_number`, `balance_minor`, `raw_source_text`, and `user_request`.
- Gemini `ModelTimeoutError`, `ModelQuotaExhaustedError`, `ModelAuthenticationError`, `MalformedModelResponseError` (fed raw model JSON payload), and `ModelBudgetStateError`.
- Bank `401`, `429`, `503`, `ReadTimeout`, and malformed JSON responses echoing synthetic credentials.
- `MODEL_BUDGET_EXCEEDED` via HTTP (`429`).

Verifies absence of `BANK_API_TOKEN`, synthetic Gemini API key, caller Bearer token, PostgreSQL URL with password, `signing_key`, `password`, raw user prompt, raw model JSON, `account_number`, `balance_minor`, and `raw_source_text` in traces and logs (and absence of secret/prompt/raw-JSON sentinels from checkpoints and error bodies).

---

## 10. Docker and Service Isolation Verification

`test_stage5g_infrastructure_and_whole_package_isolation` extends Stage 5A/5E/5F checks to verify:

- `postgres` is NOT attached to `agent_net`; `agent` IS attached to `agent_net`.
- `agent` sets `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `read_only: true`, and binds only `127.0.0.1:${AGENT_PORT:-8001}:8001`.
- Forbidden secrets (`FINGUARD_BANK_AUTH_PRINCIPALS`, `AGENT_APPROVAL_SIGNING`, `BANK_DATABASE_URL`) are absent from `agent`.
- `services/agent/Dockerfile` contains exactly one `EXPOSE` directive (`EXPOSE 8001`) and does not reference `5432` or `services/bank`.
- Whole-package AST scan across every `services/agent/app/**/*.py` file confirms zero Bank DB/cache/local-LLM imports (`sqlalchemy`, `psycopg`, `psycopg2`, `alembic`, `redis`, `memcache`, `pymemcache`, `torch`, `transformers`, `ollama`, `tiktoken`, `openai`, `langchain`), zero `eval`/`exec`/`__import__` calls, and zero `google` imports outside lazy function-scoped imports inside `services/agent/app/llm/gemini.py`.

---

## 11. Production-Code Changes

**None.** No production files under `services/agent/app/`, `services/bank/`, or `contracts/` were modified, and no existing tests were changed.

Two non-blocking observations were documented during review (intentionally not altered to avoid unrequested behavior changes):

1. **Pre-existing Stage 5A observation (`docs/STAGE_5A_REPORT.md`):** Bank RBAC still grants `agent_service` `PAYMENTS_READ` access to `GET /api/v1/approvals/{approval_id}`, even though `contracts/openapi/agent_api.json`, `BankApiClient`, `ToolRegistry`, and the Agent FastAPI service exclude that route.
2. **Checkpoint intent failure HTTP envelope (`services/agent/app/main.py` lines 102–126 & `nodes.py` lines 2426–2441):** When `workflow_store.record_proposal_intent` raises `CheckpointStorageError` inside `handle_proposal`, the workflow fails closed (`status="failed"`, `proposal_outcome.attempted=False`, `errors[0].code="CHECKPOINT_STORAGE_ERROR"`, zero Bank `POST`), wrapped in HTTP `200` (whereas top-level `CheckpointStorageError` raised directly by `create_workflow` or `acquire_resume_lease` maps to HTTP `503`).

---

## 12. Known Limitations

- No live Gemini Developer API calls are performed in Stage 5G tests (all Gemini tests remain deterministic and offline).
- Agent-side end-to-end tests use a stateful `httpx.MockTransport` simulator rather than importing `services/bank/app` in-process, due to the shared top-level `app` package name and separate CI virtualenvs.
- Non-deterministic LLM behavior under real prompt injection is not empirically benchmarked here (that belongs to evaluation harnesses using repeated trials).
- `test_stage5g_infrastructure_and_whole_package_isolation` validates Compose and Dockerfile statically; it does not run live container network probes (which require manual WSL Docker verification).
- The reported offline test suites have passed. Live Gemini-provider behavior and live Docker network probes remain outside the offline test results and should be checked separately when those capabilities are exercised.

---

## 13. Exact Commands for Manual Verification

### PowerShell — Focused Stage 5G Tests

```powershell
services\agent\.venv\Scripts\python.exe -m pytest `
  services\agent\tests\boundaries\test_stage5g_security_boundaries.py `
  services\agent\tests\integration\test_stage5g_end_to_end.py `
  services\agent\tests\boundaries\test_stage5g_llm_budget_redaction.py `
  -v
```

### PowerShell — Full Agent Regression Suite (Stages 5A–5G)

```powershell
services\agent\.venv\Scripts\python.exe -m pytest services\agent\tests -v
```

### PowerShell — Restricted Contract Drift Check

```powershell
python scripts\gen-contracts.py --check
```

### PowerShell — Bank Route Permission Matrix (Separate Virtualenv)

```powershell
services\bank\.venv\Scripts\python.exe -m pytest services\bank\tests\api\test_route_permission_matrix.py -v
```

### WSL — Optional Docker Isolation & Health Sanity Check

```bash
docker compose --profile agent config --services
docker compose --profile agent ps
curl -fsS http://127.0.0.1:8001/health
docker inspect finguard-agent --format 'User={{.Config.User}} ReadOnly={{.HostConfig.ReadonlyRootfs}} CapDrop={{.HostConfig.CapDrop}} SecurityOpt={{.HostConfig.SecurityOpt}} Networks={{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
docker inspect finguard-bank-postgres --format 'Networks={{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}'
```

---

## 14. Verification Results and Remaining Acceptance Checks

- Developer-reported focused Stage 5G selection: **82 passed, 1,220 deselected**.
- Developer-reported broad regression selection: **1,220 passed, 82 deselected**.
- Additional reported test runs: **156 passed** and **509 passed**.
- Restricted Agent API contract verification: **successful**.
- The reported test runs establish passing offline test coverage; they do not establish that a live Gemini API request succeeded.
- Docker static configuration assertions are covered by tests. Live container health and network separation should be rechecked with the WSL commands above when needed.

These results were supplied in the project conversation's terminal output and were not rerun as part of this documentation-only commit.
