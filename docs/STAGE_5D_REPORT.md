# FinGuard Stage 5D — Durable Checkpoints, Pause/Resume & Execution Tracing Report

> **Status Summary**
> - **Implemented (written to disk):** Agent-owned SQLite durable checkpointing using LangGraph's official `SqliteSaver` (`langgraph-checkpoint-sqlite>=2.0.0`), strict minimizing non-pickle JSON checkpoint serializer, explicit workflow lifecycle/transition table, atomic CAS resume leases, write-ahead proposal intent tracking for Scenarios A–D crash/timeout recovery, LangGraph `interrupt()`/`Command(resume=...)` pause/resume nodes, opaque SHA-256 Bearer caller authentication with non-enumerating ownership isolation, separate SQLite metadata-only `TraceStore` with strict allowlist redaction, configurable retention/expiry cleanup, hardened Docker named-volume persistence, Stage 5D test suites, and documentation.
> - **Not implemented (out of scope):** No Gemini production integration, no model routing, no caching, no token-budget management, no frontend redesign, no payment approval/execution functionality, no Bank PostgreSQL access from the Agent Service, no new Bank endpoints, no Redis, and no heavy observability infrastructure or background daemon workers.
> - **Not executed / Requires manual verification:** Zero PowerShell, Python, Pytest, Git, Docker, database, migration, or package-install commands were executed in this session (strictly prohibited by task rules). Install/verify `langgraph>=0.2.31` and `langgraph-checkpoint-sqlite>=2.0.0` manually and run the validation commands in §16.

---

## 1. Stage 5D Objectives

1. **Durable LangGraph checkpoints** surviving normal Agent Service restarts without connecting to the Bank Service PostgreSQL database.
2. **Safe workflow pause and resume** using LangGraph's supported `interrupt()` / `Command(resume=...)` mechanisms while keeping human approval strictly inside the Bank Service.
3. **Financial side-effect & idempotency safety** so restarts, timeouts, crashes, and concurrent resumes never duplicate payment proposals.
4. **Structured, redacted execution tracing** capturing lifecycle, node, tool, duration, and error metadata without recording secrets, prompts, account numbers, or raw Bank payloads.
5. **Bounded retention & expiry** preventing unbounded checkpoint/trace disk growth without deleting active or leased workflows.

---

## 2. Checkpoint Architecture

All persistence lives outside `app/workflow/` inside a dedicated `services/agent/app/persistence/` package (keeping `app/workflow/` free of `sqlite3` imports and preserving Stage 5C AST security boundaries):

| File | Responsibility |
|---|---|
| `services/agent/app/persistence/errors.py` | Structured persistence errors (`CheckpointStorageError`, `CorruptCheckpointError`, `WorkflowNotFoundError`, `WorkflowAlreadyExistsError`, `WorkflowExpiredError`, `InvalidStatusTransitionError`, `ConcurrentResumeError`). |
| `services/agent/app/persistence/lifecycle.py` | Explicit lifecycle sets (`ACTIVE_NON_TERMINAL_STATUSES`, `RESUMABLE_STATUSES`, `TERMINAL_STATUSES`), `VALID_LIFECYCLE_TRANSITIONS`, `is_valid_transition()`, `require_valid_transition()`, and `validate_workflow_id()`. |
| `services/agent/app/persistence/serializer.py` | `FinguardCheckpointSerializer`: strict minimizing JSON serializer (zero `pickle`), explicit Pydantic model allowlist, sensitive-field stripping, secret regex scrubbing, and `langgraph.*` internal object delegation to `JsonPlusSerializer`. |
| `services/agent/app/persistence/store.py` | `WorkflowStore`: wraps official `langgraph.checkpoint.sqlite.SqliteSaver`, manages `workflows` metadata + `proposal_intents` tables, atomic `BEGIN IMMEDIATE` CAS resume leases, ownership checks, expiry enforcement, and safe retention cleanup. |

Trace storage is physically separated into `traces.sqlite` (`services/agent/app/tracing/`), so trace errors or pruning can never corrupt or lock `checkpoints.sqlite`.

---

## 3. Why SQLite (`langgraph-checkpoint-sqlite`) Was Selected

- **Strict trust-boundary isolation (ADR 0001 / ADR 0002):** Agent Service receives zero Bank PostgreSQL credentials or network reachability.
- **Official LangGraph backend:** `langgraph-checkpoint-sqlite` (`from langgraph.checkpoint.sqlite import SqliteSaver`) is the official SQLite checkpointer package split out from core `langgraph` since `0.2.0`.
- **Lightweight & zero-budget:** No extra database server, no Redis, no paid services, minimal RAM footprint.
- **Durability & safety:** File-backed connections use `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout`, separate connections for `SqliteSaver` vs metadata CAS transactions (avoiding transaction interleaving), and best-effort POSIX `0o700` directory / `0o600` file permissions.

---

## 4. How Checkpoint Persistence Works

1. `WorkflowStore` initializes two SQLite connections to `checkpoints.sqlite` (one dedicated to `SqliteSaver`, one with `isolation_level=None` for explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` metadata transactions; `:memory:` shares one connection in test mode).
2. `FinguardCheckpointSerializer` encodes state with `json.dumps(..., allow_nan=False)`:
   - Allows only primitives, lists, tagged tuples (`__fg_tuple__`), string-keyed dicts, and 9 explicitly allowlisted Pydantic models (`FieldValidationIssue`, `ToolErrorDetail`, `ToolExecutionResult`, `PlannedAction`, `ToolCallRecord`, `EvaluationDecision`, `ProposalOutcome`, `WorkflowError`, `WorkflowResponse`).
   - Strips sensitive/unneeded keys before writing: `raw_input`, `user_request`, `raw_source_text`, `description`, `account_number`, `bank_account_number`, `routing_code`, `authorization`, `bank_api_token`, `password`, `signing_key`, `secret`, `bank_response`, and `WorkflowResponse.retrieved_information`.
   - Redacts explicit `BANK_API_TOKEN` values and common Bearer/PostgreSQL/credential patterns.
   - Delegates only `langgraph.*` internal objects (e.g., `Interrupt`) to `JsonPlusSerializer`; hard-rejects `pickle` on both dump and load.
3. During durable runs, Node A stores the validated `user_request` only in a transient in-memory map keyed by `run_id` (cleared in `finally:`) and writes `raw_input=None, user_request=""` to graph state so raw user prompts never touch SQLite.

---

## 5. Workflow Lifecycle and State Transitions

Statuses preserve Stage 5C compatibility while adding full Stage 5D lifecycle control:

- **Active / Non-terminal:** `created`, `initialized`, `running`, `paused`, `awaiting_human_review`.
- **Resumable:** `paused`, `awaiting_human_review` (only when `resume_eligible=True` and not expired).
- **Terminal (no outgoing transitions; resume rejected with `409`):** `completed`, `failed`, `cancelled`, `expired`, `insufficient_information`, `proposal_blocked`, `max_iterations_reached`, `invalid_request`.

Reusing an existing `workflow_id` on `POST /api/v1/workflow/run` is always rejected with HTTP `409` (`WORKFLOW_ALREADY_EXISTS`). Expired active workflows transition atomically to `expired` (`resume_eligible=False`) and reject resume with HTTP `410` (`WORKFLOW_EXPIRED`).

```mermaid
flowchart TD
    START(["START"]) --> A["process_request (Node A)"]
    A -->|"valid"| B["plan (Node B)"]
    A -->|"invalid"| F["generate_response (Node F)"]

    B -->|"execute_read_tool"| C["execute_tool (Node C)"]
    B -->|"propose_payment / final_message"| D["evaluate_results (Node D)"]
    B -->|"blocked / error / max_iterations"| F

    C -->|"success"| D
    C -->|"failure / max_tool_calls"| F

    D -->|"need_more_info"| B
    D -->|"paused_for_decision"| G["await_human_review (Node G: interrupt)"]
    D -->|"ready_for_proposal"| E["handle_proposal (Node E: write-ahead intent + ToolExecutor)"]
    D -->|"sufficient / insufficient / blocked / limit / error"| F

    E -->|"awaiting_human_review / uncertain (durable mode)"| G
    E -->|"terminal or stateless mode"| F

    G -->|"Command(resume): proposal_state == none"| E
    G -->|"Command(resume): proposal_state != none"| H["check_payment_status (Node H: read-only)"]

    H -->|"still pending / bank error / uncertain"| G
    H -->|"approved / executed / reversed / rejected"| F

    F --> END(["END"])
```

---

## 6. Pause and Resume Implementation

- **Stateless Stage 5C compatibility:** When `AgentWorkflow` is instantiated without `workflow_store` (as in Stage 5C unit tests), `handle_proposal` transitions directly to `generate_response -> END`.
- **Durable Stage 5D mode:** `create_app()` attaches `WorkflowStore` and `TraceStore` with `pause_on_review=True`:
  - Submitting a proposal returning `proposed`, `pending_review`, or `gateway_approved` saves durable metadata + checkpoint and pauses at `await_human_review` via LangGraph `interrupt()` (`status="awaiting_human_review"`, `resume_eligible=True`).
  - Ambiguous proposal outcomes (`PROPOSAL_OUTCOME_UNCERTAIN` from timeout, disconnect, `5xx`, or malformed `201`) pause safely with `status="paused"`, `pause_reason="proposal_outcome_uncertain"`, `resume_eligible=True`.
  - Requests with `pause_before_proposal=True` pause at `await_human_review` before `handle_proposal` runs (`pause_reason="human_decision_required"`).
- **Side-effect-free pause boundary:** `await_human_review` contains zero Bank API calls; it only calls `interrupt(...)` with sanitized metadata (`workflow_id`, `reason`, `proposal_state`, `payment_id`, `bank_status`).
- **On resume (`POST /api/v1/workflows/{workflow_id}/resume`):**
  1. Validates strict body (`WorkflowResumeRequest`, `extra="forbid"`, optional `note` only — cannot override `owner_id`, `status`, `approved`, or checkpoint data).
  2. Authenticates caller and verifies workflow ownership (non-enumerating `404`).
  3. Acquires in-process lock + SQLite `BEGIN IMMEDIATE` CAS lease (prevents concurrent resume races, returns `409`).
  4. Rejects expired (`410`) or terminal (`409`) workflows.
  5. Verifies checkpoint integrity (`CorruptCheckpointError` transitions to `failed`, `resume_eligible=False`, HTTP `503`).
  6. Executes `Command(resume=...)` into `check_payment_status` (or directly enters read-only `check_payment_status` during Scenario D crash recovery if `dispatching`/`uncertain` lacked a parked interrupt).
  7. Persists updated metadata, emits trace events, and releases locks cleanly in `finally:`.

---

## 7. Human Approval Boundary

Human approval remains exclusively inside the Bank Service approval workflow:
- Zero approve, reject, review, execute, cancel-payment, reverse, beneficiary-write, or account-write tools exist.
- Zero approval/execution/raw-checkpoint HTTP endpoints exist on the Agent Service.
- When `get_payment` returns `pending_review` or `gateway_approved`, the workflow remains paused (`awaiting_human_review`).
- When `get_payment` returns `approved`, `executed`, or `reversed`, the workflow reports `bank_approved` / `bank_executed` / `bank_reversed` and explicitly states it verified the status read-only and did **not** approve or execute the payment.
- `POST /api/v1/workflows/{workflow_id}/cancel` cancels only the Agent's workflow tracking record, never a Bank payment.

---

## 8. Idempotency and Duplicate-Operation Prevention (Scenarios A–D)

- **Write-ahead durable intent (`proposal_intents` table):** Before calling `ToolExecutor.execute("propose_payment", ...)`, Node E commits a `proposal_intents` row (`state='dispatching'`) with `UNIQUE` constraints on `idempotency_key`, `workflow_id`, and `proposal_fingerprint`. If durable persistence fails, the Bank `POST` is **not** dispatched.
- **Scenario A (proposal already created):** Resume calls only read-only `get_payment(payment_id)` via `ToolExecutor`. Prior read tools (`get_invoice`, `get_beneficiary`, `get_account`) and `propose_payment` are never repeated.
- **Scenario B (definite failure before reaching Bank Service):** Marks `proposal_state='definite_failure'`, preserves failure outcome, performs zero automatic retries.
- **Scenario C (network timeout / 5xx / malformed `201`):** Marks `proposal_state='uncertain'`, pauses with `idempotency_key` preserved, never blindly re-POSTs. On resume, reconciles read-only via `list_payments(invoice_id=..., beneficiary_id=..., source_account_id=..., limit=200)` matching exact `idempotency_key`. If inconclusive (or hitting 200-row page cap), stays safely paused as `uncertain`.
- **Scenario D (crash after Bank commits proposal, before checkpoint interrupt saved):** Durable `proposal_state='dispatching'` survives restart even if no interrupt checkpoint exists. Resume enters read-only `list_payments` reconciliation using the durable `WorkflowRecord` fields rather than re-running `handle_proposal`.
- **Concurrency:** In-process per-workflow lock + SQLite `BEGIN IMMEDIATE` optimistic version CAS lease prevents simultaneous resume requests from executing the same workflow twice.

---

## 9. Trace Architecture

Implemented in `services/agent/app/tracing/`:
- `TraceEvent` (strict frozen Pydantic v2 model, `extra="forbid"`) allows only: `event_id`, `workflow_id`, `run_id`, `timestamp` (UTC ISO-8601), `node_name`, `event_type`, `tool_name`, `execution_status`, `duration_ms`, `error_category`, `retry_count`.
- Event types: `workflow_started`, `planning_completed`, `tool_execution_started`, `tool_execution_succeeded`, `tool_execution_failed`, `checkpoint_saved`, `workflow_paused`, `workflow_resumed`, `bank_status_retrieved`, `workflow_completed`, `workflow_failed`, `workflow_cancelled`, `workflow_expired`.
- `TraceStore` writes to dedicated `traces.sqlite` (`WAL`, `max_event_bytes`, `retention_hours`, `max_events`) and emits structured metadata logs via `app.tracing`.
- **Fail-soft:** Trace write failures log only `error_category`/`error_type`, increment `write_failure_count`, and never break financial workflow correctness.

---

## 10. Sensitive-Data Redaction

- **Structural allowlist first (not regex-only):** `TraceEvent` has no prompt, message, arguments, headers, response body, account number, or raw exception fields.
- `tool_name` is sanitized to clean snake_case or `"redacted_tool"` if credential substrings (`bearer`, `token`, `password`, `secret`, `signing`, `postgresql`) appear.
- `error_category` allows uppercase code identifiers only (`^[A-Z][A-Z0-9_]{0,63}$`).
- `FinguardCheckpointSerializer` strips forbidden keys (`raw_input`, `user_request`, `raw_source_text`, `description`, `account_number`, `bank_account_number`, `routing_code`, `authorization`, `bank_api_token`, `password`, `signing_key`, `secret`, `bank_response`, `retrieved_information`) and applies explicit `SecretStr` + credential regex redaction.

---

## 11. Retention and Cleanup

- Defaults in `AgentSettings` (all configurable via `AGENT_*` env vars):
  - `AGENT_WORKFLOW_TTL_HOURS=72` (idle active workflows expire after 3 days and become non-resumable).
  - `AGENT_CHECKPOINT_RETENTION_HOURS=168` (terminal workflows pruned after 7 days).
  - `AGENT_MAX_CHECKPOINT_RECORDS=10000` (oldest terminal rows pruned if exceeded).
  - `AGENT_TRACE_RETENTION_HOURS=336` (trace events pruned after 14 days).
  - `AGENT_MAX_TRACE_EVENTS=50000` (oldest trace rows pruned if exceeded).
  - `AGENT_MAX_TRACE_EVENT_BYTES=2048`.
- **Safety:** `WorkflowStore.run_retention_cleanup()` never deletes active (`created`/`initialized`/`running`/`paused`/`awaiting_human_review`) or leased workflows. Prunes matching LangGraph `checkpoints` and `writes` rows for deleted terminal `thread_id`s only (allowlisted table names). Runs lightly during FastAPI startup (no background worker threads).

---

## 12. Failure Handling

- Corrupt SQLite file, bad checkpoint JSON, disallowed `__fg_model__`, pickle tags, or missing checkpoint → `CorruptCheckpointError` (HTTP `503`; marks workflow `failed`/`resume_eligible=False`).
- Unwritable/unavailable checkpoint directory → `CheckpointStorageError` (HTTP `503`; blocks `propose_payment` dispatch fail-closed if write-ahead intent cannot persist).
- Missing/cross-owner workflow ID → non-enumerating `WorkflowNotFoundError` (HTTP `404`).
- Expired workflow → `WorkflowExpiredError` (HTTP `410`).
- Reused `workflow_id`, terminal resume, or active lease → HTTP `409`.
- Bank API unreachable / `401` / `403` / `5xx` during resume → keeps workflow safely `awaiting_human_review` (`pause_reason="bank_status_check_failed"`, `resume_eligible=True`), returns HTTP `502` / `504` / `429` without losing state or fabricating approval.
- Trace storage failure / oversized event → dropped/logged safely without compromising workflow correctness.

---

## 13. Security Guarantees & Caller Authentication

- `services/agent/app/auth.py` implements opaque SHA-256-hashed Bearer caller authentication (`AGENT_CALLER_AUTH_PRINCIPALS`) with constant-time `hmac.compare_digest`, mirroring Bank Service ADR 0006.
- Rejects `BANK_API_TOKEN` if replayed as a caller token, ignores `X-Owner`/`X-Role` headers, forbids `owner_id`/`approved`/`status` in request bodies, and fails closed at startup in non-dev/test environments if `AGENT_CALLER_AUTH_PRINCIPALS` is empty.
- For Stage 5C dev/test compatibility, unconfigured `AGENT_CALLER_AUTH_PRINCIPALS` in `development`/`test` environments falls back to fixed server-side `owner_id="local-dev-default"` (still rejecting unexpected `Authorization` headers with `401`).
- **Docker hardening preserved:** `Dockerfile` creates `/var/lib/finguard-agent` owned by non-root `finguard:finguard` (`uid/gid 10001`, mode `0700`); `docker-compose.yml` mounts dedicated named volume `finguard_agent_data:/var/lib/finguard-agent` (never the Bank Postgres volume) while keeping `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and `agent_net` isolation.
- AST boundary tests verify `app/persistence/` and `app/tracing/` contain zero Bank DB (`sqlalchemy`, `psycopg`, `alembic`), `pickle`, HTTP client, `subprocess`, `importlib`, LLM SDK, or `eval`/`exec` code.

---

## 14. Test Coverage (Written, Not Executed)

| Test File | Coverage |
|---|---|
| `services/agent/tests/unit/test_workflow_durability.py` | Restart survival with brand-new store/workflow instances, raw prompt/token/invoice-text/account-number exclusion on disk, multi-workflow isolation, ID reuse rejection, missing/corrupt/unwritable/bad-blob checkpoints, serializer pickle/unknown-tag rejection & secret scrubbing, retention expiry/pruning preserving active workflows. |
| `services/agent/tests/unit/test_pause_resume.py` | Pause & resume across restart for `pending_review`, `approved`, and `rejected` without repeating read tools or `propose_payment`, terminal resume rejection, Scenario C timeout reconciliation & Scenario D crash recovery with zero duplicate POSTs, concurrent resume CAS race protection, expiry & cancel enforcement, `pause_before_proposal` flow. |
| `services/agent/tests/unit/test_workflow_tracing.py` | Lifecycle/node/tool/checkpoint events recorded with valid UTC timestamps, zero leakage of tokens/prompts/account numbers in SQLite and logs, sanitization of hostile tool/node/error strings, `max_event_bytes` drop, retention pruning, fail-soft closed store behavior. |
| `services/agent/tests/boundaries/test_workflow_auth.py` | Production startup fail-closed without caller auth, `401` on missing/wrong/`BANK_API_TOKEN`/spoofed-header requests, `422` on injected `owner_id`/`approved`, non-enumerating `404` for Bob accessing Alice's status/traces/resume/cancel, absence of `/approve`/`/execute`/`/checkpoints` endpoints, AST package boundary test for `app/persistence/` and `app/tracing/`. |
| `services/agent/tests/boundaries/test_infrastructure.py` (updated) | Checks `/var/lib/finguard-agent` `chmod 0700`, `finguard_agent_data` volume, `read_only: true`, Stage 5D `.env.example` vars, and `langgraph-checkpoint-sqlite>=` in `pyproject.toml`. |
| `services/agent/tests/unit/test_app_lifecycle.py` (updated) | Verifies `caller_auth`, `workflow_store`, and `trace_store` startup and clean teardown. |

---

## 15. Configuration Settings Added

All settings in `AgentSettings` have safe defaults (zero secrets or Gemini keys):
- `AGENT_DATA_DIR` (Docker default `/var/lib/finguard-agent`; local non-test default `.finguard_agent_data`; test env default `:memory:` when unset)
- `AGENT_CHECKPOINT_DB_PATH` / `AGENT_TRACE_DB_PATH` (optional explicit file overrides)
- `AGENT_WORKFLOW_TTL_HOURS=72`
- `AGENT_CHECKPOINT_RETENTION_HOURS=168`
- `AGENT_TRACE_RETENTION_HOURS=336`
- `AGENT_MAX_TRACE_EVENT_BYTES=2048`
- `AGENT_RESUME_LEASE_SECONDS=60`
- `AGENT_SQLITE_BUSY_TIMEOUT_SECONDS=5.0`
- `AGENT_MAX_CHECKPOINT_RECORDS=10000`
- `AGENT_MAX_TRACE_EVENTS=50000`
- `AGENT_CALLER_AUTH_PRINCIPALS=` (JSON array of `{principal_id, token_sha256_digests}`; required outside dev/test)

---

## 16. Manual Execution Instructions (PowerShell)

Run from repository root `C:\Users\LENOVO\Documents\Projects\FinGuard`:

```powershell
# 1. Verify installed langgraph & langgraph-checkpoint-sqlite versions
.\services\agent\.venv\Scripts\python.exe -c "import langgraph, langgraph.checkpoint.sqlite; print('langgraph:', getattr(langgraph, '__version__', 'installed'))"

# 2. Install/update dependencies if langgraph-checkpoint-sqlite is missing or langgraph < 0.2.31
.\services\agent\.venv\Scripts\python.exe -m pip install -e ".\services\agent[dev]"

# 3. Run the full Agent Service regression suite (Stages 5A-5D)
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v --strict-markers
Pop-Location

# 4. Optional focused Stage 5D run
Push-Location services\agent
.\.venv\Scripts\python.exe -m pytest -v tests/unit/test_workflow_durability.py tests/unit/test_pause_resume.py tests/unit/test_workflow_tracing.py tests/boundaries/test_workflow_auth.py
Pop-Location

# 5. Validate Docker Compose & Agent image build (hardening + named volume)
docker compose config
docker compose --profile agent config
docker compose --profile agent build agent

# 6. Optional Bank contract check & regression suite
.\services\bank\.venv\Scripts\python.exe scripts\gen-contracts.py --check
Push-Location services\bank
.\.venv\Scripts\python.exe -m pytest -v -m "not postgres" --strict-markers
Pop-Location
```

---

## 17. Known Limitations

1. **No executed verification yet:** Zero commands were executed in this session; runtime compatibility with the exact installed `langgraph` and `langgraph-checkpoint-sqlite` versions must be verified manually.
2. **Manual package installation needed if absent:** `langgraph-checkpoint-sqlite>=2.0.0` (and `langgraph>=0.2.31`) was declared in `services/agent/pyproject.toml` but not installed.
3. **Reconciliation filter limitation (Stage 5A Bank API):** `GET /api/v1/payments` has no `idempotency_key` query parameter, so Scenario C/D recovery filters by `(invoice_id, beneficiary_id, source_account_id)` with `limit=200` and matches `idempotency_key` client-side. If >=200 matching payments exist and none match, the workflow fails closed as `uncertain` instead of guessing or re-POSTing.
4. **Startup-only retention cleanup:** Pruning runs during FastAPI lifespan startup (or via explicit `run_retention_cleanup()` / `prune()` calls) to avoid adding background worker threads in Stage 5D.
5. **Single-host SQLite:** SQLite WAL + CAS leases are appropriate for the single-container low-RAM architecture; multi-replica horizontal scaling would require a separate Agent-owned network store (out of scope).
6. **Raw prompt across restart:** Because raw `user_request` is never persisted to SQLite, an open-ended real LLM resumed from a pre-planning checkpoint would require re-supplying context; Stage 5D pauses only after validation/proposal steps where raw prompt text is no longer needed.
