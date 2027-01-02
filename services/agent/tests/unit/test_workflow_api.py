"""API integration tests for POST /api/v1/workflow/run and endpoint boundaries."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient
import httpx

from app.config import AgentSettings
from app.main import create_app
from tests.conftest import TEST_BANK_API_TOKEN, make_account_payload


def test_workflow_endpoint_read_only_and_invalid_request_handling(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/api/v1/accounts"
        return httpx.Response(200, json=[make_account_payload(sample_account_id)])

    app = create_app(settings=agent_settings, transport=httpx.MockTransport(handler))
    with TestClient(app) as client:
        ok = client.post(
            "/api/v1/workflow/run",
            json={"user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert ok.status_code == 200
        body = ok.json()
        assert body["status"] == "completed"
        assert body["response_category"] == "information_retrieved"
        assert body["tools_used"] == ["list_accounts"]
        assert body["is_simulated"] is True
        assert TEST_BANK_API_TOKEN not in ok.text

        empty = client.post("/api/v1/workflow/run", json={"user_request": "   "})
        assert empty.status_code == 422
        assert empty.json()["status"] == "invalid_request"

        extra = client.post(
            "/api/v1/workflow/run",
            json={"user_request": "List accounts.", "approve": True},
        )
        assert extra.status_code == 422

        # Tool Executor must never be exposed as an unrestricted public endpoint.
        assert client.post("/api/v1/tools/execute", json={}).status_code == 404


def test_workflow_endpoint_maps_upstream_rate_limit_timeout_and_auth_errors(
    agent_settings: AgentSettings,
) -> None:
    def rate_limit_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            429,
            headers={"Retry-After": "7"},
            json={"detail": "Rate limit exceeded"},
        )

    def timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    def auth_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": f"bad {TEST_BANK_API_TOKEN}"})

    with TestClient(
        create_app(settings=agent_settings, transport=httpx.MockTransport(rate_limit_handler))
    ) as client:
        res_429 = client.post(
            "/api/v1/workflow/run",
            json={"user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert res_429.status_code == 429
        assert res_429.headers.get("retry-after") == "7"
        assert res_429.json()["errors"][0]["code"] == "BANK_RATE_LIMITED"

    with TestClient(
        create_app(settings=agent_settings, transport=httpx.MockTransport(timeout_handler))
    ) as client:
        res_504 = client.post(
            "/api/v1/workflow/run",
            json={"user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert res_504.status_code == 504
        assert res_504.json()["errors"][0]["code"] == "BANK_REQUEST_TIMEOUT"

    with TestClient(
        create_app(settings=agent_settings, transport=httpx.MockTransport(auth_handler))
    ) as client:
        res_502 = client.post(
            "/api/v1/workflow/run",
            json={"user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert res_502.status_code == 502
        assert res_502.json()["errors"][0]["code"] == "BANK_AUTH_FAILED"
        assert TEST_BANK_API_TOKEN not in res_502.text


def test_workflow_endpoint_returns_503_when_lifespan_not_active(
    agent_settings: AgentSettings,
) -> None:
    app = create_app(
        settings=agent_settings,
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=[])),
    )
    client = TestClient(app)
    res = client.post("/api/v1/workflow/run", json={"user_request": "List accounts."})
    assert res.status_code == 503
