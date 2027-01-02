"""Authentication, workflow ownership, and package boundary tests for Stage 5D."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import uuid

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr, ValidationError
import pytest

from app.auth import CallerPrincipalConfig
from app.config import AgentSettings
from app.llm import MockScenario, MockToolSelectionModel
from app.main import create_app
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    TEST_BANK_BASE_URL,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)

AGENT_APP_DIR = Path(__file__).resolve().parents[2] / "app"

_ALICE_TOKEN = "alice-opaque-caller-token-0123456789abcdef"
_BOB_TOKEN = "bob-opaque-caller-token-fedcba9876543210"


def _sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _authed_settings(tmp_path: Path, *, environment: str = "test") -> AgentSettings:
    return AgentSettings(
        environment=environment,
        bank_api_base_url=TEST_BANK_BASE_URL,
        bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
        data_dir=str(tmp_path / "agent_data"),
        caller_auth_principals=(
            CallerPrincipalConfig(
                principal_id="alice",
                token_sha256_digests=(_sha256(_ALICE_TOKEN),),
            ),
            CallerPrincipalConfig(
                principal_id="bob",
                token_sha256_digests=(_sha256(_BOB_TOKEN),),
            ),
        ),
        _env_file=None,  # type: ignore[call-arg]
    )


def test_production_environment_fails_closed_without_caller_auth() -> None:
    with pytest.raises(ValidationError):
        AgentSettings(
            environment="production",
            bank_api_base_url=TEST_BANK_BASE_URL,
            bank_api_token=SecretStr(TEST_BANK_API_TOKEN),
            _env_file=None,  # type: ignore[call-arg]
        )


def test_caller_auth_and_workflow_ownership_boundaries(
    tmp_path: Path,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(200, json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "POST" and path == "/api/v1/payments":
            return httpx.Response(
                201,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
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
                    status="pending_review",
                ),
            )
        raise AssertionError(f"Unexpected call: {request.method} {path}")

    llm = MockToolSelectionModel(
        (
            MockScenario(scenario_id="get_invoice", tool_name="get_invoice", arguments={"invoice_id": str(sample_invoice_id)}),
            MockScenario(scenario_id="get_beneficiary", tool_name="get_beneficiary", arguments={"beneficiary_id": str(sample_beneficiary_id)}),
            MockScenario(scenario_id="get_account", tool_name="get_account", arguments={"account_id": str(sample_account_id)}),
            MockScenario(
                scenario_id="propose",
                tool_name="propose_payment",
                arguments={
                    "idempotency_key": "idem-auth-001",
                    "invoice_id": str(sample_invoice_id),
                    "beneficiary_id": str(sample_beneficiary_id),
                    "source_account_id": str(sample_account_id),
                    "amount_minor": 1_250_000,
                    "currency": "INR",
                },
            ),
        )
    )
    app = create_app(
        settings=_authed_settings(tmp_path),
        transport=httpx.MockTransport(handler),
        llm_model=llm,
    )
    with TestClient(app) as client:
        # Unauthenticated, wrong token, and replayed BANK_API_TOKEN are all rejected with 401.
        for headers in (
            {},
            {"Authorization": "Bearer wrong-token"},
            {"Authorization": f"Bearer {TEST_BANK_API_TOKEN}"},
            {"X-Owner": "alice"},
        ):
            r = client.post(
                "/api/v1/workflow/run",
                headers=headers,
                json={"user_request": "List accounts."},
            )
            assert r.status_code == 401

        # Alice creates workflow.
        alice_hdr = {"Authorization": f"Bearer {_ALICE_TOKEN}"}
        bob_hdr = {"Authorization": f"Bearer {_BOB_TOKEN}"}
        created = client.post(
            "/api/v1/workflow/run",
            headers={**alice_hdr, "X-Owner": "bob"},  # Spoofed header ignored!
            json={
                "workflow_id": "wf-alice-1",
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": ("get_invoice", "get_beneficiary", "get_account", "propose"),
            },
        )
        assert created.status_code == 200
        assert created.json()["status"] == "awaiting_human_review"

        # Client cannot inject owner_id or approval fields in run or resume body.
        assert client.post(
            "/api/v1/workflow/run",
            headers=alice_hdr,
            json={"user_request": "Hi", "owner_id": "bob"},
        ).status_code == 422
        assert client.post(
            "/api/v1/workflows/wf-alice-1/resume",
            headers=alice_hdr,
            json={"approved": True},
        ).status_code == 422

        # Bob cannot read status, traces, resume, or cancel Alice's workflow (non-enumerating 404).
        assert client.get("/api/v1/workflows/wf-alice-1", headers=bob_hdr).status_code == 404
        assert client.get("/api/v1/workflows/wf-alice-1/traces", headers=bob_hdr).status_code == 404
        assert client.post("/api/v1/workflows/wf-alice-1/resume", headers=bob_hdr, json={}).status_code == 404
        assert client.post("/api/v1/workflows/wf-alice-1/cancel", headers=bob_hdr).status_code == 404

        # Alice can inspect status, traces, and resume her workflow.
        assert client.get("/api/v1/workflows/wf-alice-1", headers=alice_hdr).status_code == 200
        traces_res = client.get("/api/v1/workflows/wf-alice-1/traces", headers=alice_hdr)
        assert traces_res.status_code == 200
        assert TEST_BANK_API_TOKEN not in traces_res.text
        resumed = client.post("/api/v1/workflows/wf-alice-1/resume", headers=alice_hdr, json={})
        assert resumed.status_code == 200
        assert resumed.json()["status"] == "awaiting_human_review"

        # No approval, execution, or raw checkpoint endpoints exist.
        assert client.post("/api/v1/workflows/wf-alice-1/approve", headers=alice_hdr, json={}).status_code == 404
        assert client.post("/api/v1/workflows/wf-alice-1/execute", headers=alice_hdr, json={}).status_code == 404
        assert client.get("/api/v1/checkpoints/wf-alice-1", headers=alice_hdr).status_code == 404


def test_persistence_and_tracing_packages_exclude_bank_db_and_exec_imports() -> None:
    forbidden_imports = {
        "sqlalchemy",
        "psycopg",
        "psycopg2",
        "alembic",
        "pickle",
        "subprocess",
        "importlib",
        "httpx",
        "requests",
        "urllib",
        "google",
        "openai",
        "langchain",
    }
    forbidden_calls = {"eval", "exec", "__import__", "compile"}
    for pkg in ("persistence", "tracing"):
        for py_file in sorted((AGENT_APP_DIR / pkg).glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert alias.name.split(".")[0] not in forbidden_imports, (
                            f"Forbidden import {alias.name!r} in {py_file}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    assert node.module.split(".")[0] not in forbidden_imports, (
                        f"Forbidden import {node.module!r} in {py_file}"
                    )
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                        raise AssertionError(f"Forbidden call {node.func.id!r} in {py_file}")
