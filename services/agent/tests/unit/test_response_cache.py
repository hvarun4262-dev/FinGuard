"""Offline unit & safety tests for Stage 5F bounded in-memory ResponseCache."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from pydantic import SecretStr
import pytest

from app.llm import (
    ConversationMessage,
    MalformedModelResponseError,
    ModelRouter,
    ModelServiceUnavailableError,
    ResponseCache,
    ToolSelectionRequest,
    ToolSelectionResponse,
    build_cache_key,
    evaluate_cache_eligibility,
    is_response_cacheable,
)


def _static_request(text: str = "Hello, what rules apply?") -> ToolSelectionRequest:
    return ToolSelectionRequest(
        messages=(
            ConversationMessage(
                role="system",
                content="Never inspect invoice descriptions or propose_payment without approval.",
            ),
            ConversationMessage(role="user", content=text),
        )
    )


def _static_response(msg: str = "General guidance only.") -> ToolSelectionResponse:
    return ToolSelectionResponse(
        is_simulated=True,
        provider="mock_deterministic",
        model_name="mock-deterministic-v1",
        assistant_message=msg,
    )


def test_cache_hit_miss_ttl_expiration_and_lru_eviction() -> None:
    now = [100.0]
    cache = ResponseCache(
        enabled=True,
        ttl_seconds=10.0,
        max_entries=2,
        schema_version="5f-v1",
        clock=lambda: now[0],
    )
    k1 = build_cache_key(
        _static_request("First"),
        provider="mock_deterministic",
        model_name="mock-deterministic-v1",
        schema_version="5f-v1",
        prompt_version="p1",
    )
    k2 = build_cache_key(
        _static_request("Second"),
        provider="mock_deterministic",
        model_name="mock-deterministic-v1",
        schema_version="5f-v1",
        prompt_version="p1",
    )
    k3 = build_cache_key(
        _static_request("Third"),
        provider="mock_deterministic",
        model_name="mock-deterministic-v1",
        schema_version="5f-v1",
        prompt_version="p1",
    )

    assert cache.get(k1) is None
    assert cache.misses == 1

    assert cache.put(k1, _static_response("One")) is True
    assert cache.put(k2, _static_response("Two")) is True
    assert cache.size == 2

    # Touch k1 so k2 becomes least-recently-used.
    hit = cache.get(k1)
    assert hit is not None and hit.assistant_message == "One"
    assert cache.hits == 1

    # Adding k3 evicts k2 (bounded capacity strictly enforced).
    assert cache.put(k3, _static_response("Three")) is True
    assert cache.size == 2
    assert cache.get(k2) is None
    assert cache.get(k1) is not None
    assert cache.evictions >= 1

    # Advancing past TTL expires entries cleanly.
    now[0] += 11.0
    assert cache.get(k1) is None
    assert cache.get(k3) is None


def test_cache_keys_isolate_provider_model_and_schema_version() -> None:
    req = _static_request("Explain help options.")
    base = build_cache_key(
        req,
        provider="mock_deterministic",
        model_name="mock-v1",
        schema_version="5f-v1",
        prompt_version="p1",
    )
    diff_provider = build_cache_key(
        req,
        provider="gemini",
        model_name="mock-v1",
        schema_version="5f-v1",
        prompt_version="p1",
    )
    diff_model = build_cache_key(
        req,
        provider="mock_deterministic",
        model_name="mock-v2",
        schema_version="5f-v1",
        prompt_version="p1",
    )
    diff_schema = build_cache_key(
        req,
        provider="mock_deterministic",
        model_name="mock-v1",
        schema_version="5f-v2",
        prompt_version="p1",
    )
    diff_prompt = build_cache_key(
        req,
        provider="mock_deterministic",
        model_name="mock-v1",
        schema_version="5f-v1",
        prompt_version="p2",
    )
    assert len({base, diff_provider, diff_model, diff_schema, diff_prompt}) == 5


@pytest.mark.parametrize(
    ("text", "expected_reason"),
    [
        ("List my bank accounts.", "sensitive_financial_content"),
        ("Check current balance.", "sensitive_financial_content"),
        ("Summarize invoice INV-001.", "sensitive_financial_content"),
        ("Show beneficiary details.", "sensitive_financial_content"),
        ("What is the payment status?", "sensitive_financial_content"),
        ("Show recent ledger transactions.", "sensitive_financial_content"),
        ("Please approve this transfer.", "sensitive_financial_content"),
        ("Lookup entity 33333333-3333-4333-8333-333333333333", "sensitive_financial_content"),
        ("Use Bearer super-secret-token-value", "potential_secret"),
    ],
)
def test_sensitive_financial_and_secret_requests_bypass_cache(
    text: str,
    expected_reason: str,
) -> None:
    elig = evaluate_cache_eligibility(
        _static_request(text),
        redacted_secrets=(SecretStr("my-explicit-secret-token"),),
    )
    assert elig.eligible is False
    assert elig.bypass_reason == expected_reason


def test_tool_results_proposal_intent_and_banking_tool_responses_never_cached() -> None:
    req = _static_request("Hello.")
    assert evaluate_cache_eligibility(req, explicit_proposal_intent=True).bypass_reason == "proposal_intent"
    assert evaluate_cache_eligibility(req, has_tool_results=True).bypass_reason == "dynamic_tool_context"

    tool_msg_req = ToolSelectionRequest(
        messages=(
            ConversationMessage(role="user", content="Hello."),
            ConversationMessage(role="tool", tool_name="help", content="data"),
        )
    )
    assert evaluate_cache_eligibility(tool_msg_req).bypass_reason == "dynamic_tool_context"

    cache = ResponseCache(enabled=True)
    for blocked_tool in ("propose_payment", "list_accounts", "get_invoice", "get_beneficiary", "get_payment"):
        resp = ToolSelectionResponse(
            is_simulated=True,
            provider="mock_deterministic",
            tool_call={"tool_name": blocked_tool, "arguments": {}},
        )
        assert is_response_cacheable(resp) is False
        assert cache.put("k", resp) is False
    assert cache.size == 0

    secret_resp = _static_response("Leak my-explicit-secret-value")
    assert cache.put("k-sec", secret_resp, redacted_secrets=(SecretStr("my-explicit-secret-value"),)) is False
    assert cache.size == 0


def test_invalid_response_and_provider_failure_are_never_cached_and_cache_error_bypasses() -> None:
    class _FlakyModel:
        def __init__(self) -> None:
            self.calls = 0

        def select_tool(self, _req: ToolSelectionRequest) -> ToolSelectionResponse:
            self.calls += 1
            if self.calls == 1:
                raise ModelServiceUnavailableError("Down", provider="gemini")
            if self.calls == 2:
                raise MalformedModelResponseError("Bad JSON", provider="gemini")
            return _static_response("Recovered ok.")

    cache = ResponseCache(enabled=True)
    model = _FlakyModel()
    router = ModelRouter(
        providers={"gemini": model},
        primary_provider="gemini",
        cache=cache,
    )
    req = _static_request("Hello help.")
    with pytest.raises(ModelServiceUnavailableError):
        router.select_tool(req)
    with pytest.raises(MalformedModelResponseError):
        router.select_tool(req)
    assert cache.size == 0

    ok1 = router.select_tool(req)
    assert ok1.assistant_message == "Recovered ok."
    assert cache.size == 1
    ok2 = router.select_tool(req)
    assert ok2.assistant_message == "Recovered ok."
    assert model.calls == 3  # Hit served from cache!

    # Broken cache falls back safely to uncached provider call.
    class _BrokenCache:
        enabled = True
        schema_version = "5f-v1"

        def get(self, _key: str):
            raise RuntimeError("cache read boom")

        def put(self, _key: str, _resp, **_kw) -> bool:
            raise RuntimeError("cache write boom")

        def record_bypass(self) -> None:
            return None

    resilient_router = ModelRouter(
        providers={"gemini": model},
        primary_provider="gemini",
        cache=_BrokenCache(),  # type: ignore[arg-type]
    )
    ok3 = resilient_router.select_tool(req)
    assert ok3.assistant_message == "Recovered ok."
    assert resilient_router.last_routing_metadata is not None
    assert resilient_router.last_routing_metadata.cache_status == "error"
    assert resilient_router.last_routing_metadata.cache_bypass_reason == "cache_error"


def test_cache_thread_safety_and_bounded_memory() -> None:
    cache = ResponseCache(enabled=True, max_entries=16, ttl_seconds=60.0)

    def _worker(idx: int) -> None:
        key = f"k-{idx % 40}"
        cache.put(key, _static_response(f"msg-{idx}"))
        cache.get(key)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_worker, range(200)))

    assert cache.size <= 16
