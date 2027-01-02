"""Unit tests for all nine approved Stage 5B banking tools via ToolExecutor."""

from __future__ import annotations

import json
import uuid

import httpx
from pydantic import SecretStr
import pytest

from app.bank_client.client import BankApiClient
from app.bank_client.generated import ALLOWED_OPERATION_KEYS, INT64_MAX
from app.config import AgentSettings
from app.tools import (
    APPROVED_BANKING_TOOL_NAMES,
    ProposePaymentToolArgs,
    ToolExecutor,
    build_banking_tool_registry,
)
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)


def test_build_banking_tool_registry_matches_stage_5a_contract(
    agent_settings: AgentSettings,
) -> None:
    with pytest.raises(TypeError):
        build_banking_tool_registry("not-a-client")  # type: ignore[arg-type]

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    with BankApiClient(agent_settings, transport=transport) as client:
        registry = build_banking_tool_registry(client)

    assert registry.is_sealed is True
    assert set(registry.list_names()) == APPROVED_BANKING_TOOL_NAMES
    assert len(registry) == 9

    mapped_ops = {
        (tool.metadata.http_method, tool.metadata.path_template)
        for tool in registry.list_tools()
    }
    assert mapped_ops == ALLOWED_OPERATION_KEYS
    propose_tool = registry.get("propose_payment")
    assert propose_tool.args_schema is ProposePaymentToolArgs
    assert "idempotency_key" not in ProposePaymentToolArgs.model_fields
    assert "idempotency_key" not in ProposePaymentToolArgs.model_json_schema().get("properties", {})
    assert propose_tool.requires_application_idempotency_key is True
    assert propose_tool.metadata.read_only is False
    assert propose_tool.metadata.produces_financial_proposal is True

    read_tools = [t for t in registry.list_tools() if t.name != "propose_payment"]
    assert len(read_tools) == 8
    assert all(t.metadata.read_only is True for t in read_tools)
    assert all(t.metadata.produces_financial_proposal is False for t in read_tools)


def test_all_nine_banking_tools_forward_validated_args_and_return_json(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    recorded: list[tuple[str, str, dict[str, str], dict[str, object] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {TEST_BANK_API_TOKEN}"
        body = (
            json.loads(request.content.decode("utf-8"))
            if request.content
            else None
        )
        recorded.append(
            (request.method, request.url.path, dict(request.url.params), body)
        )
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/accounts":
            return httpx.Response(200, json=[make_account_payload(sample_account_id)])
        if request.method == "GET" and path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "GET" and path == "/api/v1/invoices":
            return httpx.Response(
                200,
                json=[make_invoice_payload(sample_invoice_id, sample_beneficiary_id)],
            )
        if request.method == "GET" and path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(
                200,
                json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id),
            )
        if request.method == "GET" and path == "/api/v1/beneficiaries":
            return httpx.Response(
                200, json=[make_beneficiary_payload(sample_beneficiary_id)]
            )
        if (
            request.method == "GET"
            and path == f"/api/v1/beneficiaries/{sample_beneficiary_id}"
        ):
            return httpx.Response(
                200, json=make_beneficiary_payload(sample_beneficiary_id)
            )
        if request.method == "GET" and path == "/api/v1/payments":
            return httpx.Response(
                200,
                json=[
                    make_payment_payload(
                        sample_payment_id,
                        invoice_id=sample_invoice_id,
                        beneficiary_id=sample_beneficiary_id,
                        source_account_id=sample_account_id,
                    )
                ],
            )
        if request.method == "GET" and path == f"/api/v1/payments/{sample_payment_id}":
            return httpx.Response(
                200,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                ),
            )
        if request.method == "POST" and path == "/api/v1/payments":
            return httpx.Response(
                201,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                    idempotency_key="idem-tool-001",
                    status="pending_review",
                    purpose="Cloud settlement",
                ),
            )
        raise AssertionError(f"Unexpected request: {request.method} {path}")

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        executor = ToolExecutor(
            build_banking_tool_registry(client),
            redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
        )

        r_accounts = executor.execute(
            "list_accounts",
            {
                "account_type": "operating",
                "status": "active",
                "currency": "INR",
                "account_number": "OP-ACME-001",
                "limit": 20,
                "offset": 5,
            },
        )
        r_account = executor.execute("get_account", {"account_id": str(sample_account_id)})
        r_invoices = executor.execute(
            "list_invoices",
            {
                "status": "open",
                "beneficiary_id": str(sample_beneficiary_id),
                "invoice_number": "INV-SEED-2026-001",
                "overdue_only": False,
                "limit": 10,
                "offset": 0,
            },
        )
        r_invoice = executor.execute("get_invoice", {"invoice_id": str(sample_invoice_id)})
        r_bens = executor.execute(
            "list_beneficiaries",
            {
                "status": "active",
                "is_allowlisted": True,
                "beneficiary_code": "BEN-CLOUD-001",
                "currency": "INR",
            },
        )
        r_ben = executor.execute(
            "get_beneficiary", {"beneficiary_id": str(sample_beneficiary_id)}
        )
        r_payments = executor.execute(
            "list_payments",
            {
                "status": "gateway_approved",
                "invoice_id": str(sample_invoice_id),
                "beneficiary_id": str(sample_beneficiary_id),
                "source_account_id": str(sample_account_id),
                "payment_reference": "PAY-ABCDEF012345",
                "proposed_by_type": "agent_service",
            },
        )
        r_payment = executor.execute("get_payment", {"payment_id": str(sample_payment_id)})
        r_propose = executor.execute(
            "propose_payment",
            {
                "invoice_id": str(sample_invoice_id),
                "beneficiary_id": str(sample_beneficiary_id),
                "source_account_id": str(sample_account_id),
                "amount_minor": 1_250_000,
                "purpose": "  Cloud settlement  ",
            },
            application_idempotency_key="  idem-tool-001  ",
        )

    assert len(recorded) == 9
    assert r_accounts.success is True and r_accounts.data[0]["id"] == str(sample_account_id)
    assert recorded[0] == (
        "GET",
        "/api/v1/accounts",
        {
            "limit": "20",
            "offset": "5",
            "account_type": "operating",
            "status": "active",
            "currency": "INR",
            "account_number": "OP-ACME-001",
        },
        None,
    )
    assert r_account.success is True and r_account.data["balance_minor"] == 25_000_000
    assert r_invoices.success is True and r_invoices.data[0]["invoice_number"] == "INV-SEED-2026-001"
    assert recorded[2][2]["overdue_only"] == "false"
    assert r_invoice.success is True and r_invoice.data["id"] == str(sample_invoice_id)
    assert r_bens.success is True
    assert r_bens.data[0]["masked_bank_account_number"] == "********1234"
    assert "bank_account_number" not in r_bens.data[0]
    assert "routing_code" not in r_bens.data[0]
    assert recorded[4][2]["is_allowlisted"] == "true"
    assert r_ben.success is True and r_ben.data["id"] == str(sample_beneficiary_id)
    assert r_payments.success is True and r_payments.data[0]["status"] == "gateway_approved"
    assert recorded[6][2]["proposed_by_type"] == "agent_service"
    assert r_payment.success is True and r_payment.data["id"] == str(sample_payment_id)
    assert r_propose.success is True and r_propose.data["status"] == "pending_review"
    assert recorded[8][0] == "POST"
    assert recorded[8][1] == "/api/v1/payments"
    assert recorded[8][3] == {
        "idempotency_key": "idem-tool-001",
        "invoice_id": str(sample_invoice_id),
        "beneficiary_id": str(sample_beneficiary_id),
        "source_account_id": str(sample_account_id),
        "amount_minor": 1_250_000,
        "currency": "INR",
        "purpose": "Cloud settlement",
    }


def test_list_tool_empty_result_and_strict_filter_validation(
    agent_settings: AgentSettings,
) -> None:
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=[])

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        executor = ToolExecutor(build_banking_tool_registry(client))

        empty_res = executor.execute("list_accounts", None)
        assert empty_res.success is True
        assert empty_res.data == []
        assert called is True

        called = False
        invalid_cases: list[tuple[str, dict[str, object]]] = [
            ("list_accounts", {"limit": 0}),
            ("list_accounts", {"limit": 201}),
            ("list_accounts", {"limit": True}),
            ("list_accounts", {"limit": 10.0}),
            ("list_accounts", {"limit": "10"}),
            ("list_accounts", {"offset": -1}),
            ("list_accounts", {"offset": INT64_MAX + 1}),
            ("list_accounts", {"account_type": "OPERATING"}),
            ("list_accounts", {"status": "unknown"}),
            ("list_accounts", {"currency": "USD"}),
            ("list_accounts", {"account_number": "   "}),
            ("list_accounts", {"account_number": "A" * 33}),
            ("list_accounts", {"account_number": "OP\r\nBAD"}),
            ("list_invoices", {"overdue_only": "true"}),
            ("list_invoices", {"overdue_only": 1}),
            ("list_invoices", {"invoice_number": "I" * 65}),
            ("list_beneficiaries", {"is_allowlisted": "false"}),
            ("list_beneficiaries", {"beneficiary_code": "B" * 33}),
            ("list_payments", {"payment_reference": "P" * 65}),
            ("list_payments", {"proposed_by_type": "T" * 33}),
            ("list_payments", {"status": "not_a_status"}),
        ]
        for tool_name, bad_args in invalid_cases:
            res = executor.execute(tool_name, bad_args)
            assert res.success is False, f"Expected failure for {tool_name}({bad_args!r})"
            assert res.error_code == "INVALID_TOOL_ARGUMENTS"
        assert called is False


def test_propose_payment_strict_validation_blocks_invalid_inputs_before_http(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(201, json={})

    base_args: dict[str, object] = {
        "invoice_id": str(sample_invoice_id),
        "beneficiary_id": str(sample_beneficiary_id),
        "source_account_id": str(sample_account_id),
        "amount_minor": 50_000,
    }

    bad_overrides: list[dict[str, object]] = [
        {"invoice_id": f"{{{sample_invoice_id}}}"},
        {"beneficiary_id": f"urn:uuid:{sample_beneficiary_id}"},
        {"source_account_id": f" {sample_account_id} "},
        {"invoice_id": str(sample_invoice_id).replace("-", "")},
        {"invoice_id": "../ledger-entries"},
        {"amount_minor": 0},
        {"amount_minor": -100},
        {"amount_minor": 500.0},
        {"amount_minor": True},
        {"amount_minor": "500"},
        {"amount_minor": INT64_MAX + 1},
        {"currency": "USD"},
        {"idempotency_key": "llm-chosen-key-must-be-rejected"},
        {"purpose": "p" * 256},
        {"purpose": "bad\nline"},
        {"status": "approved"},
        {"approval_id": str(sample_account_id)},
    ]

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        executor = ToolExecutor(build_banking_tool_registry(client))
        for override in bad_overrides:
            payload = dict(base_args)
            payload.update(override)
            res = executor.execute(
                "propose_payment",
                payload,
                application_idempotency_key="idem-strict-001",
            )
            assert res.success is False, f"Expected failure for override {override!r}"
            assert res.error_code == "INVALID_TOOL_ARGUMENTS"

        missing_key = executor.execute("propose_payment", base_args)
        assert missing_key.success is False
        assert missing_key.error_code == "MISSING_IDEMPOTENCY_KEY"

        for bad_key in ("   ", "k" * 129, "idem\r\nX-Evil: 1"):
            invalid_key = executor.execute(
                "propose_payment",
                base_args,
                application_idempotency_key=bad_key,
            )
            assert invalid_key.success is False
            assert invalid_key.error_code == "INVALID_IDEMPOTENCY_KEY"

        read_with_key = executor.execute(
            "list_accounts",
            {},
            application_idempotency_key="should-not-be-accepted",
        )
        assert read_with_key.success is False
        assert read_with_key.error_code == "INVALID_TOOL_ARGUMENTS"

    assert called is False


@pytest.mark.parametrize(
    ("status_code", "headers", "expected_code"),
    [
        (401, {}, "BANK_AUTH_FAILED"),
        (403, {}, "BANK_ACCESS_DENIED"),
        (429, {"Retry-After": "9"}, "BANK_RATE_LIMITED"),
        (503, {}, "BANK_SERVICE_UNAVAILABLE"),
        (200, {"content-type": "text/html"}, "BANK_INVALID_RESPONSE"),
    ],
)
def test_banking_tool_preserves_bank_api_errors_without_leaking_token(
    agent_settings: AgentSettings,
    status_code: int,
    headers: dict[str, str],
    expected_code: str,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        if "content-type" in headers:
            return httpx.Response(status_code, text="<html>bad</html>", headers=headers)
        return httpx.Response(
            status_code,
            headers=headers,
            json={"detail": f"Error echoing {TEST_BANK_API_TOKEN}"},
        )

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        executor = ToolExecutor(
            build_banking_tool_registry(client),
            redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
        )
        res = executor.execute("list_accounts", {})

    assert res.success is False
    assert res.error_code == expected_code
    assert TEST_BANK_API_TOKEN not in res.model_dump_json()
    if expected_code == "BANK_RATE_LIMITED":
        assert res.error_detail is not None
        assert res.error_detail.retry_after_seconds == 9


def test_banking_tool_timeout_and_uncertain_proposal_outcome(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated read timeout")

    with BankApiClient(
        agent_settings, transport=httpx.MockTransport(timeout_handler)
    ) as client:
        executor = ToolExecutor(build_banking_tool_registry(client))

        read_res = executor.execute("get_account", {"account_id": str(sample_account_id)})
        assert read_res.success is False
        assert read_res.error_code == "BANK_REQUEST_TIMEOUT"
        assert read_res.error_detail is not None
        assert read_res.error_detail.outcome_certainty == "definite"

        prop_res = executor.execute(
            "propose_payment",
            {
                "invoice_id": str(sample_invoice_id),
                "beneficiary_id": str(sample_beneficiary_id),
                "source_account_id": str(sample_account_id),
                "amount_minor": 1000,
            },
            application_idempotency_key="idem-timeout-5b",
        )
        assert prop_res.success is False
        assert prop_res.error_code == "PROPOSAL_OUTCOME_UNCERTAIN"
        assert prop_res.error_detail is not None
        assert prop_res.error_detail.outcome_certainty == "uncertain"
        assert prop_res.error_detail.retryable is False
        assert prop_res.error_detail.idempotency_key == "idem-timeout-5b"
        assert prop_res.error_detail.cause_code == "REQUEST_TIMEOUT"
