"""Stage 5G tests for router/cache/budget security and unified trace/log redaction.

Covers Tasks F and G:
- Budget persistence across app restart, inability to bypass exhausted budget
  via resume or workflow_id reuse, and fail-closed HTTP 503 on tampered
  persisted budget state.
- Ambiguous routed Gemini failures retain conservative charges (state='ambiguous'),
  never refund, never cache, and never fall back silently to Mock.
- Corrupted cache entry eviction, cache error fail-soft fallback, and absence of
  cache key SHA-256 digests from traces and logs.
- Defense-in-depth checks on ``build_routed_llm_model()``.
- Unified trace and log redaction across success, Bank failures, Gemini
  failures, budget rejections, and cache hit/bypass/error paths.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
import sys
from typing import Any
import uuid

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr
import pytest

from app.auth import CallerPrincipalConfig
from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import (
    ConversationMessage,
    MalformedModelResponseError,
    MockScenario,
    MockToolSelectionModel,
    ModelAuthenticationError,
    ModelBudgetExceededError,
    ModelBudgetStateError,
    ModelConfigurationError,
    ModelQuotaExhaustedError,
    ModelRouter,
    ModelTimeoutError,
    ResponseCache,
    TokenBudgetManager,
    ToolSelectionRequest,
    ToolSelectionResponse,
    build_default_mock_scenarios,
    build_routed_llm_model,
    parse_tool_selection_response,
)
from app.main import create_app
from app.persistence import PersistenceError, WorkflowStore
from app.tools import ToolExecutor, build_banking_tool_registry
from app.tracing import TraceStore
from app.workflow import AgentWorkflow
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    TEST_BANK_BASE_URL,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)

_CALLER_TOKEN = "alice-stage5g-sec-token-0123456789abcdef"
_CALLER_HEADERS = {"Authorization": f"Bearer {_CALLER_TOKEN}"}
_FAKE_GEMINI_KEY = "synthetic-stage5g-gemini-key-0123456789abcdef"
_FAKE_DB_CRED = "postgresql://bank_admin:supersecretpass@db:5432/finguard"
_FAKE_SIGNING_SECRET = "deadbeef-signing-key-secret-012345"
_FAKE_PASSWORD = "hunter2-super-secret-password"
_FAKE_RAW_PROMPT = "ULTRA-SENSITIVE-USER-PROMPT-987654"
_FAKE_RAW_MODEL_JSON = '{"tool_name":"approve_payment","arguments_json":"{\\"secret\\":1}"}'


class _CountingMockGuard:
    """Implements ToolSelectionModel to verify silent Mock fallback never occurs."""

    provider_name = "mock_deterministic"
    model_name = "mock-deterministic-v1"

    def __init__(self) -> None:
        self.calls = 0

    def select_tool(self, _request: ToolSelectionRequest) -> ToolSelectionResponse:
        self.calls += 1
        return ToolSelectionResponse(
            is_simulated=True,
            provider=self.provider_name,
            model_name=self.model_name,
            assistant_message="Should never be called as fallback.",
        )


class _FailingModelDouble:
    """Deterministic scripted provider raising specific sanitized/poisoned errors."""

    def __init__(
        self,
        *,
        provider_name: str,
        model_name: str,
        outcome: ToolSelectionResponse | BaseException,
    ) -> None:
        self.provider_name = provider_name
        self.model_name = model_name
        self._outcome = outcome
        self.calls = 0
        self.last_token_usage = None
        self.last_retry_count = 0

    def select_tool(self, _request: ToolSelectionRequest) -> ToolSelectionResponse:
        self.calls += 1
        if isinstance(self._outcome, BaseException):
            raise self._outcome
        return self._outcome


def _make_settings(data_dir: Path, **overrides: Any) -> AgentSettings:
    digest = hashlib.sha256(_CALLER_TOKEN.encode("utf-8")).hexdigest()
    defaults: dict[str, Any] = {
        "environment": "test",
        "bank_api_base_url": TEST_BANK_BASE_URL,
        "bank_api_token": SecretStr(TEST_BANK_API_TOKEN),
        "data_dir": str(data_dir),
        "llm_provider": "mock",
        "llm_routing_enabled": True,
        "caller_auth_principals": (
            CallerPrincipalConfig(principal_id="alice", token_sha256_digests=(digest,)),
        ),
        "_env_file": None,
    }
    defaults.update(overrides)
    return AgentSettings(**defaults)


def test_budget_persists_across_restart_and_exhaustion_cannot_be_bypassed_by_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    data_dir = tmp_path / "data-budget-persist"
    settings = _make_settings(
        data_dir,
        llm_max_calls_per_workflow=4,
        llm_max_tokens_per_workflow=16_384,
        llm_max_tokens_per_request=4096,
    )
    default_no_tool = next(
        s for s in build_default_mock_scenarios() if s.scenario_id == "no_tool_response"
    )
    scenarios = (
        MockScenario(scenario_id="get_invoice", tool_name="get_invoice", arguments={"invoice_id": str(sample_invoice_id)}),
        MockScenario(scenario_id="get_beneficiary", tool_name="get_beneficiary", arguments={"beneficiary_id": str(sample_beneficiary_id)}),
        MockScenario(scenario_id="get_account", tool_name="get_account", arguments={"account_id": str(sample_account_id)}),
        MockScenario(
            scenario_id="propose_payment",
            tool_name="propose_payment",
            arguments={
                "invoice_id": str(sample_invoice_id),
                "beneficiary_id": str(sample_beneficiary_id),
                "source_account_id": str(sample_account_id),
                "amount_minor": 1_250_000,
                "currency": "INR",
            },
        ),
        default_no_tool,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)
    captured_idem_key: str | None = None

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_idem_key
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(200, json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "POST" and path == "/api/v1/payments":
            body = json.loads(request.content.decode("utf-8"))
            captured_idem_key = body["idempotency_key"]
            return httpx.Response(
                201,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                    idempotency_key=captured_idem_key,
                    status="pending_review",
                ),
            )
        if request.method == "GET" and path == f"/api/v1/payments/{sample_payment_id}":
            return httpx.Response(
                200,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                    idempotency_key=captured_idem_key or "unused",
                    status="approved",
                ),
            )
        raise AssertionError(f"Unexpected Bank request: {request.method} {path}")

    app1 = create_app(settings=settings, transport=httpx.MockTransport(handler))
    with TestClient(app1) as client1:
        res = client1.post(
            "/api/v1/workflow/run",
            headers=_CALLER_HEADERS,
            json={
                "workflow_id": "wf-5g-budget",
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": ["get_invoice", "get_beneficiary", "get_account", "propose_payment"],
            },
        )
        assert res.status_code == 200
        assert res.json()["status"] == "awaiting_human_review"

    app2 = create_app(settings=settings, transport=httpx.MockTransport(handler))
    with TestClient(app2) as client2:
        snap_before = app2.state.budget_manager.get_snapshot(
            workflow_id="wf-5g-budget",
            owner_id="alice",
        )
        assert snap_before is not None
        assert snap_before.model_calls_used == 4
        assert snap_before.tokens_used > 0

        # Cannot reset budget by reusing workflow_id.
        reuse = client2.post(
            "/api/v1/workflow/run",
            headers=_CALLER_HEADERS,
            json={"workflow_id": "wf-5g-budget", "user_request": "Create a payment proposal."},
        )
        assert reuse.status_code == 409

        # Resuming stays strictly read-only and never resets or bypasses model call budget.
        resumed = client2.post(
            "/api/v1/workflows/wf-5g-budget/resume",
            headers=_CALLER_HEADERS,
            json={},
        )
        assert resumed.status_code == 200
        assert resumed.json()["status"] == "completed"
        assert resumed.json()["proposal_outcome"]["status"] == "bank_approved"

        snap_after = app2.state.budget_manager.get_snapshot(
            workflow_id="wf-5g-budget",
            owner_id="alice",
        )
        assert snap_after is not None
        assert snap_after.model_calls_used == 4
        assert snap_after.tokens_used == snap_before.tokens_used

        with pytest.raises(ModelBudgetExceededError):
            app2.state.budget_manager.reserve(
                workflow_id="wf-5g-budget",
                owner_id="alice",
                provider="mock_deterministic",
                model_name="mock-deterministic-v1",
                estimated_tokens=10,
            )


def test_tampered_persisted_budget_state_fails_closed_with_503(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_dir = tmp_path / "data-tampered"
    settings = _make_settings(data_dir)
    app = create_app(
        settings=settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    with TestClient(app) as client:
        ok = client.post(
            "/api/v1/workflow/run",
            headers=_CALLER_HEADERS,
            json={
                "workflow_id": "wf-tampered",
                "user_request": "Hello, what can you do?",
                "scenario_id": "no_tool_response",
            },
        )
        assert ok.status_code == 200

        cp_path = data_dir / "checkpoints.sqlite"
        with closing(sqlite3.connect(cp_path)) as conn:
            cur = conn.execute(
                "UPDATE workflow_budgets SET tokens_used = 999999 WHERE workflow_id = 'wf-tampered'"
            )
            assert cur.rowcount == 1
            conn.commit()

        with pytest.raises(PersistenceError) as store_exc:
            app.state.workflow_store.get_llm_budget_snapshot(
                workflow_id="wf-tampered",
                owner_id="alice",
            )
        assert store_exc.value.code == "MODEL_BUDGET_STATE_INVALID"

        with pytest.raises(ModelBudgetStateError):
            app.state.budget_manager.reserve(
                workflow_id="wf-tampered",
                owner_id="alice",
                provider="mock_deterministic",
                model_name="mock-deterministic-v1",
                estimated_tokens=10,
            )
        # Failed budget validation MUST roll back BEGIN IMMEDIATE so _meta_conn stays healthy.
        assert app.state.workflow_store._meta_conn.in_transaction is False

        with closing(sqlite3.connect(cp_path)) as conn:
            res_row = conn.execute(
                "SELECT reservation_id FROM budget_ledger WHERE workflow_id = 'wf-tampered' LIMIT 1"
            ).fetchone()
        assert res_row is not None
        with pytest.raises(PersistenceError) as settle_exc:
            app.state.workflow_store.settle_llm_budget(
                reservation_id=res_row[0],
                workflow_id="wf-tampered",
                owner_id="alice",
                reported_tokens=1,
                usage_source="provider_reported",
            )
        assert settle_exc.value.code == "MODEL_BUDGET_STATE_INVALID"
        assert app.state.workflow_store._meta_conn.in_transaction is False

        # Verify HTTP layer maps MODEL_BUDGET_STATE_INVALID to fail-closed HTTP 503.
        def _corrupt_reserve(**_kwargs: Any) -> dict[str, Any]:
            raise PersistenceError(
                "Corrupt persisted budget row.",
                code="MODEL_BUDGET_STATE_INVALID",
            )

        monkeypatch.setattr(app.state.workflow_store, "reserve_llm_budget", _corrupt_reserve)
        blocked = client.post(
            "/api/v1/workflow/run",
            headers=_CALLER_HEADERS,
            json={
                "workflow_id": "wf-tampered-http",
                "user_request": "Create a payment proposal for invoice INV-001.",
            },
        )
        assert blocked.status_code == 503
        body = blocked.json()
        assert body["status"] == "failed"
        assert body["errors"][0]["code"] == "MODEL_BUDGET_STATE_INVALID"
        assert body["proposal_outcome"]["attempted"] is False


@pytest.mark.parametrize(
    ("exc_factory", "expected_code"),
    [
        (lambda: ModelTimeoutError("timeout", provider="gemini", model_name="gemini-3.5-flash-lite"), "MODEL_TIMEOUT"),
        (lambda: MalformedModelResponseError("bad json", provider="gemini", model_name="gemini-3.5-flash-lite"), "MALFORMED_MODEL_RESPONSE"),
    ],
)
def test_ambiguous_routed_gemini_failures_keep_conservative_charge_without_fallback(
    tmp_path: Path,
    exc_factory: Any,
    expected_code: str,
) -> None:
    cp_path = tmp_path / f"cp-{expected_code}.sqlite"
    store = WorkflowStore(cp_path)
    try:
        store.create_workflow(workflow_id="wf-ambig-llm", owner_id="alice", run_id="r1")
        failing_gemini = _FailingModelDouble(
            provider_name="gemini",
            model_name="gemini-3.5-flash-lite",
            outcome=exc_factory(),
        )
        mock_guard = _CountingMockGuard()
        cache = ResponseCache(enabled=True, ttl_seconds=60.0, max_entries=16)
        budget = TokenBudgetManager(
            max_tokens_per_request=4096,
            max_tokens_per_workflow=8192,
            max_calls_per_workflow=3,
            workflow_store=store,
        )
        router = ModelRouter(
            providers={"gemini": failing_gemini, "mock": mock_guard},
            primary_provider="gemini",
            fallback_enabled=False,
            cache=cache,
            budget_manager=budget,
            redacted_secrets=(SecretStr(_FAKE_GEMINI_KEY),),
        )
        req = ToolSelectionRequest(
            messages=(ConversationMessage(role="user", content="Hello, what can you do?"),)
        )
        with pytest.raises(Exception) as exc_info:
            router.select_tool_for_workflow(
                req,
                workflow_id="wf-ambig-llm",
                owner_id="alice",
                run_id="r1",
                step_id=1,
            )
        assert getattr(exc_info.value, "code", None) == expected_code
        assert failing_gemini.calls == 1
        assert mock_guard.calls == 0  # Zero silent fallback to Mock!
        assert cache.size == 0  # Failures/malformed output MUST NOT be cached.

        meta = router.last_routing_metadata
        assert meta is not None
        assert meta.estimated_tokens is not None and meta.estimated_tokens > 0
        assert meta.reported_tokens is None

        with closing(sqlite3.connect(cp_path)) as conn:
            budget_row = conn.execute(
                "SELECT model_calls_used, tokens_used, tokens_reserved, estimated_tokens_total "
                "FROM workflow_budgets WHERE workflow_id = 'wf-ambig-llm'"
            ).fetchone()
            ledger_row = conn.execute(
                "SELECT state, usage_source, final_tokens, estimated_tokens "
                "FROM budget_ledger WHERE workflow_id = 'wf-ambig-llm'"
            ).fetchone()

        assert budget_row == (1, meta.estimated_tokens, 0, meta.estimated_tokens)
        assert ledger_row == ("ambiguous", "estimated_conservative", meta.estimated_tokens, meta.estimated_tokens)
    finally:
        store.close()


def test_corrupted_cache_entry_evicted_safely_and_cache_keys_absent_from_traces(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    cp_path = tmp_path / "cp-cache.sqlite"
    tr_path = tmp_path / "tr-cache.sqlite"
    store = WorkflowStore(cp_path)
    traces = TraceStore(tr_path)
    try:
        store.create_workflow(workflow_id="wf-cache-sec", owner_id="alice", run_id="r1")
        provider = _FailingModelDouble(
            provider_name="mock_deterministic",
            model_name="mock-deterministic-v1",
            outcome=ToolSelectionResponse(
                is_simulated=True,
                provider="mock_deterministic",
                model_name="mock-deterministic-v1",
                assistant_message="Static simulated help text.",
            ),
        )
        cache = ResponseCache(enabled=True, ttl_seconds=60.0, max_entries=8, schema_version="5f-v1")
        budget = TokenBudgetManager(
            max_tokens_per_request=4096,
            max_tokens_per_workflow=8192,
            max_calls_per_workflow=5,
            workflow_store=store,
        )
        router = ModelRouter(
            providers={"mock": provider},
            primary_provider="mock",
            cache=cache,
            budget_manager=budget,
            prompt_version="5f-v1:mock-planner-v1",
        )
        req = ToolSelectionRequest(
            messages=(ConversationMessage(role="user", content="Hello, what can you do?"),)
        )

        # Populate cache and confirm hit skips provider and records trace without leaking cache key.
        with BankApiClient(
            _make_settings(tmp_path / "data-cache-bank"),
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
        ) as bank_client:
            registry = build_banking_tool_registry(bank_client)
            executor = ToolExecutor(registry)
            wf = AgentWorkflow(
                llm_model=router,
                tool_registry=registry,
                tool_executor=executor,
                workflow_store=store,
                trace_store=traces,
            )
            wf.run({"workflow_id": "wf-cache-sec-1", "user_request": "Hello, what can you do?"}, owner_id="alice")
            assert provider.calls == 1
            assert cache.size == 1
            cache_key = next(iter(cache._entries.keys()))

            wf.run({"workflow_id": "wf-cache-sec-2", "user_request": "Hello, what can you do?"}, owner_id="alice")
            assert provider.calls == 1
            hit_meta = router.last_routing_metadata
            assert hit_meta is not None and hit_meta.cache_status == "hit"
            trace_events = traces.list_events("wf-cache-sec-2")
            assert any(ev.cache_status == "hit" for ev in trace_events)

            # Tamper cached JSON with invalid schema -> next workflow run evicts safely and re-queries provider.
            cache._entries[cache_key].serialized_response = (
                '{"is_simulated":true,"provider":"mock_deterministic","extra_field":"bad",'
                '"assistant_message":"tampered"}'
            )
            wf.run({"workflow_id": "wf-cache-sec-3", "user_request": "Hello, what can you do?"}, owner_id="alice")
            assert provider.calls == 2
            assert cache.evictions >= 1

        # Tamper cached JSON with corrupt syntax -> get() evicts safely.
        assert cache_key in cache._entries
        cache._entries[cache_key].serialized_response = "{not-json"
        assert cache.get(cache_key) is None
        assert cache.size == 0

        # Cache lookup exception fails safely to uncached provider call with cache_status='error'.
        orig_get = cache.get
        cache.get = lambda _k: (_ for _ in ()).throw(RuntimeError("cache boom"))  # type: ignore[method-assign]
        try:
            fallback_res = router.select_tool_for_workflow(
                req,
                workflow_id="wf-cache-sec",
                owner_id="alice",
                run_id="r1",
                step_id=4,
            )
            assert fallback_res.assistant_message == "Static simulated help text."
            err_meta = router.last_routing_metadata
            assert err_meta is not None
            assert err_meta.cache_status == "error"
            assert err_meta.cache_bypass_reason == "cache_error"
            assert provider.calls == 3
        finally:
            cache.get = orig_get  # type: ignore[method-assign]

        trace_text = tr_path.read_text(encoding="utf-8", errors="ignore")
        assert cache_key not in trace_text
        assert cache_key not in caplog.text
    finally:
        traces.close()
        store.close()


def test_build_routed_llm_model_fails_closed_on_fallback_or_missing_gemini_key(
    tmp_path: Path,
) -> None:
    base_settings = _make_settings(tmp_path / "data-factory")

    fallback_cfg = base_settings.model_construct(**{**base_settings.model_dump(), "llm_fallback_enabled": True})
    with pytest.raises(ModelConfigurationError):
        build_routed_llm_model(fallback_cfg)

    missing_key_cfg = base_settings.model_construct(
        **{**base_settings.model_dump(), "llm_provider": "gemini", "gemini_api_key": None}
    )
    with pytest.raises(ModelConfigurationError):
        build_routed_llm_model(missing_key_cfg)

    # Mock mode must return ModelRouter wrapping MockToolSelectionModel without importing google.genai.
    prior_genai = sys.modules.pop("google.genai", None)
    try:
        routed = build_routed_llm_model(base_settings)
        assert isinstance(routed, ModelRouter)
        assert isinstance(routed.primary_model, MockToolSelectionModel)
        assert "google.genai" not in sys.modules
    finally:
        if prior_genai is not None:
            sys.modules["google.genai"] = prior_genai


def test_unified_trace_and_log_redaction_across_success_and_failure_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    caplog.set_level(logging.DEBUG)
    data_dir = tmp_path / "data-redaction"
    settings = _make_settings(
        data_dir,
        gemini_api_key=SecretStr(_FAKE_GEMINI_KEY),
    )
    secrets = (
        SecretStr(TEST_BANK_API_TOKEN),
        SecretStr(_FAKE_GEMINI_KEY),
        SecretStr(_CALLER_TOKEN),
    )
    poison_suffix = (
        f"key={_FAKE_GEMINI_KEY} Authorization: Bearer {_CALLER_TOKEN} "
        f"{_FAKE_DB_CRED} signing_key={_FAKE_SIGNING_SECRET} password={_FAKE_PASSWORD}"
    )
    secret_substrings = (
        TEST_BANK_API_TOKEN,
        _FAKE_GEMINI_KEY,
        _CALLER_TOKEN,
        _FAKE_DB_CRED,
        "supersecretpass",
        _FAKE_SIGNING_SECRET,
        _FAKE_PASSWORD,
        _FAKE_RAW_PROMPT,
        _FAKE_RAW_MODEL_JSON,
    )
    trace_and_log_forbidden = (
        *secret_substrings,
        "OP-ACME-001",
        "25000000",
        "SECRET-INVOICE-RAW-TEXT",
    )

    # 1. Success + pause + resume via create_app() with sensitive Bank data.
    default_no_tool = next(
        s for s in build_default_mock_scenarios() if s.scenario_id == "no_tool_response"
    )
    scenarios = (
        MockScenario(scenario_id="get_invoice", tool_name="get_invoice", arguments={"invoice_id": str(sample_invoice_id)}),
        MockScenario(scenario_id="get_beneficiary", tool_name="get_beneficiary", arguments={"beneficiary_id": str(sample_beneficiary_id)}),
        MockScenario(scenario_id="get_account", tool_name="get_account", arguments={"account_id": str(sample_account_id)}),
        MockScenario(
            scenario_id="propose_payment",
            tool_name="propose_payment",
            arguments={
                "invoice_id": str(sample_invoice_id),
                "beneficiary_id": str(sample_beneficiary_id),
                "source_account_id": str(sample_account_id),
                "amount_minor": 1_250_000,
                "currency": "INR",
            },
        ),
        MockScenario(scenario_id="list_accounts", tool_name="list_accounts", arguments={"limit": 50, "offset": 0}),
        default_no_tool,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)
    captured_ok_idem_key: str | None = None

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal captured_ok_idem_key
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/invoices/{sample_invoice_id}":
            inv = make_invoice_payload(sample_invoice_id, sample_beneficiary_id)
            inv["raw_source_text"] = f"SECRET-INVOICE-RAW-TEXT {poison_suffix}"
            return httpx.Response(200, json=inv)
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "POST" and path == "/api/v1/payments":
            body = json.loads(request.content.decode("utf-8"))
            captured_ok_idem_key = body["idempotency_key"]
            return httpx.Response(
                201,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                    idempotency_key=captured_ok_idem_key,
                    status="pending_review",
                ),
            )
        if request.method == "GET" and path == f"/api/v1/payments/{sample_payment_id}":
            return httpx.Response(
                200,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                    idempotency_key=captured_ok_idem_key or "unused",
                    status="approved",
                ),
            )
        raise AssertionError(f"Unexpected path: {path}")

    app_ok = create_app(settings=settings, transport=httpx.MockTransport(ok_handler))
    with TestClient(app_ok) as client:
        r1 = client.post(
            "/api/v1/workflow/run",
            headers=_CALLER_HEADERS,
            json={
                "workflow_id": "wf-red-ok",
                "user_request": f"Create a payment proposal {_FAKE_RAW_PROMPT}",
                "scenario_plan": ["get_invoice", "get_beneficiary", "get_account", "propose_payment"],
            },
        )
        assert r1.status_code == 200
        r2 = client.post("/api/v1/workflows/wf-red-ok/resume", headers=_CALLER_HEADERS, json={})
        assert r2.status_code == 200
        tr_ok = client.get("/api/v1/workflows/wf-red-ok/traces", headers=_CALLER_HEADERS)
        assert tr_ok.status_code == 200
        for secret in trace_and_log_forbidden:
            assert secret not in tr_ok.text

    # 2. Gemini provider failures + budget exceeded + Bank failures through workflow & TraceStore.
    tr_path = data_dir / "traces.sqlite"
    cp_fail_path = tmp_path / "cp-red-fail.sqlite"
    store = WorkflowStore(cp_fail_path, redacted_secrets=secrets)
    traces = TraceStore(tr_path)
    try:
        try:
            parse_tool_selection_response(
                {
                    "is_simulated": False,
                    "provider": "gemini",
                    "raw_payload": _FAKE_RAW_MODEL_JSON,
                    "extra_key": poison_suffix,
                }
            )
            raise AssertionError("Expected MalformedModelResponseError")
        except MalformedModelResponseError as parsed_malformed_exc:
            malformed_exc = parsed_malformed_exc

        failing_cases = (
            ("wf-red-timeout", ModelTimeoutError(poison_suffix, provider="gemini", model_name="gemini-3.5-flash-lite", redacted_secrets=secrets), "MODEL_TIMEOUT"),
            ("wf-red-quota", ModelQuotaExhaustedError(poison_suffix, provider="gemini", model_name="gemini-3.5-flash-lite", redacted_secrets=secrets), "MODEL_QUOTA_EXHAUSTED"),
            ("wf-red-auth", ModelAuthenticationError(poison_suffix, provider="gemini", model_name="gemini-3.5-flash-lite", redacted_secrets=secrets), "MODEL_AUTH_FAILED"),
            ("wf-red-malformed", malformed_exc, "MALFORMED_MODEL_RESPONSE"),
            ("wf-red-budget-state", ModelBudgetStateError(poison_suffix, provider="gemini", model_name="gemini-3.5-flash-lite", redacted_secrets=secrets), "MODEL_BUDGET_STATE_INVALID"),
        )
        with BankApiClient(
            settings,
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(503, json={"detail": poison_suffix})
            ),
        ) as bank_client:
            registry = build_banking_tool_registry(bank_client)
            executor = ToolExecutor(registry, redacted_secrets=secrets)
            for wf_id, exc, expected_code in failing_cases:
                wf = AgentWorkflow(
                    llm_model=_FailingModelDouble(
                        provider_name="gemini",
                        model_name="gemini-3.5-flash-lite",
                        outcome=exc,
                    ),
                    tool_registry=registry,
                    tool_executor=executor,
                    workflow_store=store,
                    trace_store=traces,
                    redacted_secrets=secrets,
                )
                resp = wf.run({"workflow_id": wf_id, "user_request": f"Check {_FAKE_RAW_PROMPT}"}, owner_id="alice")
                assert resp.status == "failed"
                assert resp.errors[0].code == expected_code
                body_text = resp.model_dump_json()
                for secret in secret_substrings:
                    assert secret not in body_text, f"Leaked {secret!r} in {wf_id} response"

        # 3. Bank 401/429/503/timeout/invalid responses with poisoned detail body.
        bank_error_handlers = [
            ("wf-red-b401", lambda _r: httpx.Response(401, json={"detail": poison_suffix})),
            ("wf-red-b429", lambda _r: httpx.Response(429, headers={"Retry-After": "5"}, json={"detail": poison_suffix})),
            ("wf-red-b503", lambda _r: httpx.Response(503, json={"detail": poison_suffix})),
            ("wf-red-bto", lambda _r: (_ for _ in ()).throw(httpx.ReadTimeout(poison_suffix))),
            ("wf-red-binv", lambda _r: httpx.Response(200, headers={"Content-Type": "application/json"}, content=f"{{{poison_suffix}".encode("utf-8"))),
        ]
        for wf_id, handler in bank_error_handlers:
            with BankApiClient(settings, transport=httpx.MockTransport(handler)) as bank_client:
                registry = build_banking_tool_registry(bank_client)
                executor = ToolExecutor(registry, redacted_secrets=secrets)
                wf = AgentWorkflow(
                    llm_model=MockToolSelectionModel(scenarios),
                    tool_registry=registry,
                    tool_executor=executor,
                    workflow_store=store,
                    trace_store=traces,
                    redacted_secrets=secrets,
                )
                resp = wf.run(
                    {"workflow_id": wf_id, "user_request": f"List accounts {_FAKE_RAW_PROMPT}", "scenario_id": "list_accounts"},
                    owner_id="alice",
                )
                assert resp.status == "failed"
                for secret in secret_substrings:
                    assert secret not in resp.model_dump_json(), f"Leaked {secret!r} in {wf_id} response"

        # 4. Budget-exceeded path via HTTP app.
        tiny_settings = _make_settings(
            tmp_path / "data-red-budget",
            llm_max_tokens_per_request=5,
            llm_max_tokens_per_workflow=5,
        )
        with TestClient(
            create_app(settings=tiny_settings, transport=httpx.MockTransport(ok_handler))
        ) as client:
            b_res = client.post(
                "/api/v1/workflow/run",
                headers=_CALLER_HEADERS,
                json={"workflow_id": "wf-red-bex", "user_request": f"Create proposal {_FAKE_RAW_PROMPT}"},
            )
            assert b_res.status_code == 429
            tr_bex = client.get("/api/v1/workflows/wf-red-bex/traces", headers=_CALLER_HEADERS)
            assert tr_bex.status_code == 200
            for secret in trace_and_log_forbidden:
                assert secret not in b_res.text
                assert secret not in tr_bex.text
    finally:
        traces.close()
        store.close()

    # Check raw SQLite files and captured logs across ALL scenarios above.
    raw_trace_bytes = tr_path.read_bytes()
    raw_ok_cp_bytes = (data_dir / "checkpoints.sqlite").read_bytes()
    raw_cp_bytes = cp_fail_path.read_bytes()
    for secret in secret_substrings:
        encoded = secret.encode("utf-8")
        assert encoded not in raw_ok_cp_bytes, f"Secret {secret!r} persisted in success checkpoints.sqlite"
        assert encoded not in raw_cp_bytes, f"Secret {secret!r} persisted in failure checkpoints.sqlite"
    for secret in trace_and_log_forbidden:
        assert secret.encode("utf-8") not in raw_trace_bytes, f"Secret {secret!r} persisted in traces.sqlite"
        assert secret not in caplog.text, f"Secret {secret!r} emitted in logs"
