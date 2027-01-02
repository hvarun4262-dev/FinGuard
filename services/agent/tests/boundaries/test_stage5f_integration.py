"""Integration & security boundary tests for Stage 5F router, cache, and budget."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import types as py_types
import uuid

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr

from app.auth import CallerPrincipalConfig
from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import (
    GEMINI_PROVIDER_NAME,
    MOCK_PROVIDER_NAME,
    ConversationMessage,
    GeminiToolSelectionModel,
    MockToolSelectionModel,
    ModelRouter,
    ResponseCache,
    TokenBudgetManager,
    ToolSelectionRequest,
    build_default_mock_scenarios,
)
from app.main import create_app
from app.persistence import WorkflowStore
from app.tools import ToolExecutor, build_banking_tool_registry
from app.tracing import TraceStore
from app.workflow import AgentWorkflow, WorkflowRequest
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    TEST_BANK_BASE_URL,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)

FAKE_GEMINI_KEY = "fake-stage5f-gemini-key-0123456789abcdef"
_CALLER_TOKEN = "alice-stage5f-caller-token-0123456789abcdef"
LLM_PKG_DIR = Path(__file__).resolve().parents[2] / "app" / "llm"


class _FakeGeminiResponse:
    def __init__(
        self,
        text: str,
        *,
        prompt_tokens: int = 40,
        output_tokens: int = 20,
    ) -> None:
        self.text = text
        self.candidates = [py_types.SimpleNamespace(finish_reason="STOP")]
        self.usage_metadata = py_types.SimpleNamespace(
            prompt_token_count=prompt_tokens,
            candidates_token_count=output_tokens,
            total_token_count=prompt_tokens + output_tokens,
        )


class _ScriptedGeminiClient:
    def __init__(self, outcomes: list[object]) -> None:
        self._outcomes = list(outcomes)
        self.calls = 0
        self.aio = py_types.SimpleNamespace(
            models=py_types.SimpleNamespace(generate_content=self._generate_content),
            aclose=self._aclose,
        )

    async def _generate_content(self, **_kwargs: object) -> object:
        self.calls += 1
        item = self._outcomes.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    async def _aclose(self) -> None:
        return None


def _env_json(
    *,
    tool_name: str | None = None,
    arguments: dict[str, object] | None = None,
    assistant_message: str | None = None,
) -> str:
    return json.dumps(
        {
            "tool_name": tool_name,
            "arguments_json": json.dumps(arguments) if arguments is not None else None,
            "assistant_message": assistant_message,
        }
    )


def test_cache_hit_skips_provider_and_does_not_consume_budget() -> None:
    fake_client = _ScriptedGeminiClient(
        [
            _FakeGeminiResponse(
                _env_json(assistant_message="Static policy overview."),
                prompt_tokens=30,
                output_tokens=15,
            )
        ]
    )
    gemini = GeminiToolSelectionModel(
        api_key=SecretStr(FAKE_GEMINI_KEY),
        client=fake_client,
    )
    cache = ResponseCache(enabled=True, ttl_seconds=60.0, max_entries=10)
    budget = TokenBudgetManager(
        max_tokens_per_request=200,
        max_tokens_per_workflow=200,
        max_calls_per_workflow=1,
    )
    router = ModelRouter(
        providers={"gemini": gemini},
        primary_provider="gemini",
        cache=cache,
        budget_manager=budget,
    )
    req = ToolSelectionRequest(
        messages=(ConversationMessage(role="user", content="Hello, what can you do?"),)
    )

    first = router.select_tool_for_workflow(
        req,
        workflow_id="wf-cache-budget",
        owner_id="alice",
        run_id="r1",
    )
    assert first.assistant_message == "Static policy overview."
    assert fake_client.calls == 1
    meta1 = router.last_routing_metadata
    assert meta1 is not None
    assert meta1.cache_status == "miss"
    assert meta1.reported_tokens == 45
    assert meta1.model_call_count == 1
    assert meta1.budget_remaining == 155

    # Second identical eligible request hits cache — provider NOT called, call limit NOT breached!
    second = router.select_tool_for_workflow(
        req,
        workflow_id="wf-cache-budget",
        owner_id="alice",
        run_id="r2",
    )
    assert second.assistant_message == "Static policy overview."
    assert fake_client.calls == 1
    meta2 = router.last_routing_metadata
    assert meta2 is not None
    assert meta2.cache_status == "hit"
    assert meta2.estimated_tokens == 0
    assert meta2.reported_tokens == 0
    assert meta2.model_call_count == 1
    assert meta2.budget_remaining == 155


def test_app_wires_router_cache_budget_and_blocks_over_budget_before_gemini(
    tmp_path: Path,
) -> None:
    caller_digest = hashlib.sha256(_CALLER_TOKEN.encode("utf-8")).hexdigest()
    settings = AgentSettings(
        environment="test",
        bank_api_base_url=TEST_BANK_BASE_URL,
        bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
        data_dir=str(tmp_path / "data"),
        llm_provider="mock",
        llm_routing_enabled=True,
        llm_max_tokens_per_request=10,  # Intentionally tiny to force budget rejection!
        llm_max_tokens_per_workflow=10,
        llm_max_calls_per_workflow=1,
        caller_auth_principals=(
            CallerPrincipalConfig(
                principal_id="alice",
                token_sha256_digests=(caller_digest,),
            ),
        ),
        _env_file=None,  # type: ignore[call-arg]
    )
    app = create_app(
        settings=settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    with TestClient(app) as client:
        assert isinstance(app.state.llm_router, ModelRouter)
        assert isinstance(app.state.llm_model, MockToolSelectionModel)
        assert isinstance(app.state.response_cache, ResponseCache)
        assert isinstance(app.state.budget_manager, TokenBudgetManager)

        res = client.post(
            "/api/v1/workflow/run",
            headers={"Authorization": f"Bearer {_CALLER_TOKEN}"},
            json={
                "workflow_id": "wf-budget-hit",
                "user_request": "Create a payment proposal for invoice INV-001.",
            },
        )
        assert res.status_code == 429
        body = res.json()
        assert body["status"] == "failed"
        assert body["errors"][0]["code"] == "MODEL_BUDGET_EXCEEDED"
        assert body["proposal_outcome"]["attempted"] is False
        assert body["requires_human_action"] is True

        traces = client.get(
            "/api/v1/workflows/wf-budget-hit/traces",
            headers={"Authorization": f"Bearer {_CALLER_TOKEN}"},
        )
        assert traces.status_code == 200
        plan_evs = [
            ev for ev in traces.json()["events"] if ev["event_type"] == "planning_completed"
        ]
        assert len(plan_evs) == 1
        assert plan_evs[0]["error_category"] == "MODEL_BUDGET_EXCEEDED"
        assert plan_evs[0]["cache_status"] == "bypass"
        assert plan_evs[0]["cache_bypass_reason"] == "proposal_intent"
        assert TEST_BANK_API_TOKEN not in traces.text


def test_routed_gemini_workflow_preserves_pause_resume_and_budget_accounting(
    agent_settings: AgentSettings,
    tmp_path: Path,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    post_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_count
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(200, json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "POST" and path == "/api/v1/payments":
            post_count += 1
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                    idempotency_key=body["idempotency_key"],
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
                    status="approved",
                ),
            )
        raise AssertionError(f"Unexpected Bank call: {request.method} {path}")

    fake_client = _ScriptedGeminiClient(
        [
            _FakeGeminiResponse(_env_json(tool_name="get_invoice", arguments={"invoice_id": str(sample_invoice_id)})),
            _FakeGeminiResponse(_env_json(tool_name="get_beneficiary", arguments={"beneficiary_id": str(sample_beneficiary_id)})),
            _FakeGeminiResponse(_env_json(tool_name="get_account", arguments={"account_id": str(sample_account_id)})),
            _FakeGeminiResponse(
                _env_json(
                    tool_name="propose_payment",
                    arguments={
                        "idempotency_key": "idem-5f-001",
                        "invoice_id": str(sample_invoice_id),
                        "beneficiary_id": str(sample_beneficiary_id),
                        "source_account_id": str(sample_account_id),
                        "amount_minor": 1_250_000,
                        "currency": "INR",
                    },
                )
            ),
        ]
    )
    gemini = GeminiToolSelectionModel(
        api_key=SecretStr(FAKE_GEMINI_KEY),
        model_name="gemini-3.5-flash-lite",
        client=fake_client,
    )
    cp_path = tmp_path / "cp.sqlite"
    tr_path = tmp_path / "tr.sqlite"
    store = WorkflowStore(cp_path, redacted_secrets=(SecretStr(FAKE_GEMINI_KEY),))
    traces = TraceStore(tr_path)
    cache = ResponseCache(enabled=True)
    budget = TokenBudgetManager(
        max_tokens_per_request=4096,
        max_tokens_per_workflow=16_384,
        max_calls_per_workflow=5,
        workflow_store=store,
    )
    router = ModelRouter(
        providers={"gemini": gemini},
        primary_provider="gemini",
        cache=cache,
        budget_manager=budget,
        redacted_secrets=(SecretStr(FAKE_GEMINI_KEY), SecretStr(TEST_BANK_API_TOKEN)),
    )
    try:
        with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as bank_client:
            registry = build_banking_tool_registry(bank_client)
            executor = ToolExecutor(
                registry,
                redacted_secrets=(SecretStr(FAKE_GEMINI_KEY), SecretStr(TEST_BANK_API_TOKEN)),
            )
            wf = AgentWorkflow(
                llm_model=router,
                tool_registry=registry,
                tool_executor=executor,
                workflow_store=store,
                trace_store=traces,
                pause_on_review=True,
                redacted_secrets=(SecretStr(FAKE_GEMINI_KEY), SecretStr(TEST_BANK_API_TOKEN)),
            )
            paused = wf.run(
                WorkflowRequest(
                    workflow_id="wf-5f-e2e",
                    user_request="Create a payment proposal for invoice INV-SEED-2026-001.",
                ),
                owner_id="alice",
            )
            assert paused.status == "awaiting_human_review"
            assert paused.provider == GEMINI_PROVIDER_NAME
            assert post_count == 1
            assert cache.size == 0  # Financial proposal workflow never cached!

            resumed = wf.resume(workflow_id="wf-5f-e2e", owner_id="alice")
            assert resumed.status == "completed"
            assert resumed.proposal_outcome.status == "bank_approved"
            assert post_count == 1

            snap = budget.get_snapshot(workflow_id="wf-5f-e2e", owner_id="alice")
            assert snap is not None
            assert snap.model_calls_used == 4
            assert snap.reported_tokens_total == 240  # 4 * (40 + 20)
            assert snap.tokens_used == 240
            assert snap.tokens_remaining == 16_384 - 240
            assert FAKE_GEMINI_KEY.encode("utf-8") not in cp_path.read_bytes()
            assert FAKE_GEMINI_KEY.encode("utf-8") not in tr_path.read_bytes()
    finally:
        traces.close()
        store.close()


def test_stage_5f_modules_exclude_forbidden_deps_and_bypass_imports() -> None:
    forbidden = {
        "redis",
        "memcache",
        "pymemcache",
        "sqlalchemy",
        "psycopg",
        "psycopg2",
        "alembic",
        "httpx",
        "requests",
        "urllib",
        "google",
        "openai",
        "langchain",
        "langgraph",
        "transformers",
        "torch",
        "tiktoken",
        "subprocess",
        "importlib",
    }
    for fname in ("cache.py", "budget.py", "router.py", "factory.py"):
        py_file = LLM_PKG_DIR / fname
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden, (
                        f"Forbidden import {alias.name!r} in {fname}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module.split(".")[0] not in forbidden, (
                    f"Forbidden import {node.module!r} in {fname}"
                )


def test_in_memory_workflow_store_serializes_checkpoints_and_budget_transactions(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    tmp_path: Path,
) -> None:
    # File-backed stores keep separate WAL connections and independent locks.
    file_store = WorkflowStore(tmp_path / "separate.sqlite")
    try:
        assert file_store._meta_lock is not file_store.checkpointer.lock
    finally:
        file_store.close()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/api/v1/accounts"
        return httpx.Response(200, json=[make_account_payload(sample_account_id)])

    ok_app = create_app(settings=agent_settings, transport=httpx.MockTransport(ok_handler))
    with TestClient(ok_app) as client:
        store = ok_app.state.workflow_store
        assert isinstance(store, WorkflowStore)
        # :memory: shares one sqlite3.Connection, so metadata/budget and SqliteSaver
        # MUST serialize on the exact same lock to prevent background checkpoint races.
        assert store._meta_lock is store.checkpointer.lock

        for _ in range(8):
            res = client.post(
                "/api/v1/workflow/run",
                json={"user_request": "List accounts.", "scenario_id": "list_accounts"},
            )
            assert res.status_code == 200
            body = res.json()
            assert body["status"] == "completed"
            assert body["tools_used"] == ["list_accounts"]
            snap = store.get_llm_budget_snapshot(
                workflow_id=body["workflow_id"],
                owner_id="local-dev-default",
            )
            assert snap is not None
            assert snap["model_calls_used"] == 1
            assert snap["tokens_reserved"] == 0
            assert snap["tokens_used"] > 0
            assert snap["estimated_tokens_total"] == snap["tokens_used"]

    # Confirm upstream Bank 429 is preserved instead of being masked by HTTP 503.
    def rate_limit_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"Retry-After": "7"},
            json={"detail": "Rate limit exceeded"},
        )

    rl_app = create_app(
        settings=agent_settings,
        transport=httpx.MockTransport(rate_limit_handler),
    )
    with TestClient(rl_app) as client:
        rl_res = client.post(
            "/api/v1/workflow/run",
            json={"user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert rl_res.status_code == 429
        assert rl_res.headers.get("retry-after") == "7"
        rl_body = rl_res.json()
        assert rl_body["errors"][0]["code"] == "BANK_RATE_LIMITED"
        rl_snap = rl_app.state.workflow_store.get_llm_budget_snapshot(
            workflow_id=rl_body["workflow_id"],
            owner_id="local-dev-default",
        )
        assert rl_snap is not None
        assert rl_snap["model_calls_used"] == 1
        assert rl_snap["tokens_reserved"] == 0
        assert rl_snap["tokens_used"] > 0
