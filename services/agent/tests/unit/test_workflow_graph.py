"""Deterministic LangGraph workflow tests using the Stage 5B Mock LLM."""

from __future__ import annotations

import json
import uuid

import httpx
from pydantic import SecretStr
import pytest

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import (
    MOCK_PROVIDER_NAME,
    ConversationMessage,
    MockScenario,
    MockToolSelectionModel,
    ToolSelectionRequest,
    ToolSelectionResponse,
    build_default_mock_scenarios,
)
from app.tools import ToolExecutor, build_banking_tool_registry
from app.workflow import AgentWorkflow, WorkflowLimits, WorkflowRequest
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)


def _make_full_scenarios(
    *,
    account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    invoice_id: uuid.UUID,
    amount_minor: int = 1_250_000,
    idempotency_key: str = "idem-wf-001",
) -> tuple[MockScenario, ...]:
    return (
        *build_default_mock_scenarios(
            account_id=str(account_id),
            invoice_id=str(invoice_id),
        ),
        MockScenario(
            scenario_id="get_invoice",
            tool_name="get_invoice",
            arguments={"invoice_id": str(invoice_id)},
        ),
        MockScenario(
            scenario_id="get_beneficiary",
            tool_name="get_beneficiary",
            arguments={"beneficiary_id": str(beneficiary_id)},
        ),
        MockScenario(
            scenario_id="list_invoices",
            tool_name="list_invoices",
            arguments={"status": "open", "limit": 20, "offset": 0},
        ),
        MockScenario(
            scenario_id="list_beneficiaries",
            tool_name="list_beneficiaries",
            arguments={"limit": 20, "offset": 0},
        ),
        MockScenario(
            scenario_id="list_payments",
            tool_name="list_payments",
            arguments={"limit": 20, "offset": 0},
        ),
        MockScenario(
            scenario_id="propose_valid_payment",
            tool_name="propose_payment",
            arguments={
                "idempotency_key": idempotency_key,
                "invoice_id": str(invoice_id),
                "beneficiary_id": str(beneficiary_id),
                "source_account_id": str(account_id),
                "amount_minor": amount_minor,
                "currency": "INR",
                "purpose": "Synthetic invoice settlement",
            },
        ),
        MockScenario(
            scenario_id="propose_wrong_amount",
            tool_name="propose_payment",
            arguments={
                "idempotency_key": "idem-wf-bad-amount",
                "invoice_id": str(invoice_id),
                "beneficiary_id": str(beneficiary_id),
                "source_account_id": str(account_id),
                "amount_minor": amount_minor + 500_000,
                "currency": "INR",
            },
        ),
    )


def _standard_bank_handler(
    *,
    account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    invoice_id: uuid.UUID,
    payment_id: uuid.UUID,
    proposal_status: str = "proposed",
    calls: list[tuple[str, str]] | None = None,
    invoice_override: dict[str, object] | None = None,
    beneficiary_override: dict[str, object] | None = None,
    account_override: dict[str, object] | None = None,
):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.method, request.url.path))
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/accounts":
            acct = make_account_payload(account_id)
            if account_override:
                acct.update(account_override)
            return httpx.Response(200, json=[acct])
        if request.method == "GET" and path == f"/api/v1/accounts/{account_id}":
            acct = make_account_payload(account_id)
            if account_override:
                acct.update(account_override)
            return httpx.Response(200, json=acct)
        if request.method == "GET" and path == "/api/v1/invoices":
            inv = make_invoice_payload(invoice_id, beneficiary_id)
            if invoice_override:
                inv.update(invoice_override)
            return httpx.Response(200, json=[inv])
        if request.method == "GET" and path == f"/api/v1/invoices/{invoice_id}":
            inv = make_invoice_payload(invoice_id, beneficiary_id)
            if invoice_override:
                inv.update(invoice_override)
            return httpx.Response(200, json=inv)
        if request.method == "GET" and path == "/api/v1/beneficiaries":
            ben = make_beneficiary_payload(beneficiary_id)
            if beneficiary_override:
                ben.update(beneficiary_override)
            return httpx.Response(200, json=[ben])
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{beneficiary_id}":
            ben = make_beneficiary_payload(beneficiary_id)
            if beneficiary_override:
                ben.update(beneficiary_override)
            return httpx.Response(200, json=ben)
        if request.method == "GET" and path == "/api/v1/payments":
            return httpx.Response(200, json=[])
        if request.method == "POST" and path == "/api/v1/payments":
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json=make_payment_payload(
                    payment_id,
                    invoice_id=invoice_id,
                    beneficiary_id=beneficiary_id,
                    source_account_id=account_id,
                    idempotency_key=body["idempotency_key"],
                    amount_minor=body["amount_minor"],
                    status=proposal_status,
                    purpose=body.get("purpose"),
                ),
            )
        raise AssertionError(f"Unexpected Bank API call: {request.method} {path}")

    return handler


def _build_workflow(
    client: BankApiClient,
    llm_model,
    *,
    limits: WorkflowLimits | None = None,
) -> AgentWorkflow:
    registry = build_banking_tool_registry(client)
    executor = ToolExecutor(
        registry,
        redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
    )
    return AgentWorkflow(
        llm_model=llm_model,
        tool_registry=registry,
        tool_executor=executor,
        limits=limits,
        redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
    )


# ------------------------------------------------------------------
# Request processing validation
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "\t\n",
        12345,
        None,
        ["not", "an", "object"],
        {"user_request": ""},
        {"user_request": "   \t  "},
        {"user_request": "x" * 201},
        {"user_request": 99},
        {"user_request": "valid\x00null"},
        {"user_request": "list accounts", "unexpected_flag": True},
        {"user_request": "list accounts", "request_id": "bad\r\nid"},
        {
            "user_request": "list accounts",
            "scenario_id": "list_accounts",
            "scenario_plan": ("list_accounts",),
        },
        {"user_request": "list accounts", "scenario_plan": "list_accounts"},
    ],
)
def test_node_a_rejects_empty_whitespace_oversized_and_malformed_requests(
    agent_settings: AgentSettings,
    bad_input: object,
) -> None:
    http_calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200, json=[])

    mock_llm = MockToolSelectionModel(build_default_mock_scenarios())
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm, limits=WorkflowLimits(max_request_length=200))
        response = wf.run(bad_input)

    assert response.status == "invalid_request"
    assert response.response_category == "operation_failed"
    assert response.tool_call_count == 0
    assert response.iterations_completed == 0
    assert response.tools_used == ()
    assert response.errors[0].code == "INVALID_REQUEST"
    assert response.errors[0].stage == "request_processing"
    assert http_calls == 0


# ------------------------------------------------------------------
# Read-only and multi-step planning / execution
# ------------------------------------------------------------------


def test_single_read_only_request_completes_without_proposal(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    calls: list[tuple[str, str]] = []
    handler = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
        calls=calls,
    )
    mock_llm = MockToolSelectionModel(build_default_mock_scenarios())
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)
        response = wf.run(
            WorkflowRequest(
                user_request="List all simulated operating accounts.",
                scenario_id="list_accounts",
            )
        )

    assert response.status == "completed"
    assert response.response_category == "information_retrieved"
    assert response.is_simulated is True
    assert response.provider == MOCK_PROVIDER_NAME
    assert response.tools_used == ("list_accounts",)
    assert response.tool_call_count == 1
    assert response.iterations_completed == 1
    assert response.proposal_outcome.status == "not_applicable"
    assert response.proposal_outcome.attempted is False
    assert response.requires_human_action is False
    assert response.retrieved_information["accounts"][0]["id"] == str(sample_account_id)
    assert calls == [("GET", "/api/v1/accounts")]


def test_multiple_sequential_read_operations_via_scenario_plan(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    calls: list[tuple[str, str]] = []
    handler = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
        calls=calls,
    )
    mock_llm = MockToolSelectionModel(
        _make_full_scenarios(
            account_id=sample_account_id,
            beneficiary_id=sample_beneficiary_id,
            invoice_id=sample_invoice_id,
        )
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)
        response = wf.run(
            {
                "user_request": "Show me invoice, beneficiary, and account details.",
                "scenario_plan": ("get_invoice", "get_beneficiary", "get_account"),
            }
        )

    assert response.status == "completed"
    assert response.response_category == "information_retrieved"
    assert response.tools_used == ("get_invoice", "get_beneficiary", "get_account")
    assert response.tool_call_count == 3
    assert response.iterations_completed == 3
    assert set(response.retrieved_information.keys()) == {
        "invoices",
        "beneficiaries",
        "accounts",
    }
    assert response.proposal_outcome.status == "not_applicable"
    assert len(calls) == 3
    assert all(method == "GET" for method, _ in calls)


def test_open_ended_protocol_model_requests_additional_info_then_finishes(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    class _SequentialProtocolModel:
        def __init__(self) -> None:
            self.calls = 0

        def select_tool(self, request: ToolSelectionRequest) -> ToolSelectionResponse:
            self.calls += 1
            assert len(request.available_tools) == 9
            if self.calls == 1:
                return ToolSelectionResponse(
                    is_simulated=True,
                    provider="scripted_test",
                    tool_call={"tool_name": "get_invoice", "arguments": {"invoice_id": str(sample_invoice_id)}},
                )
            if self.calls == 2:
                # Verify tool output from step 1 is framed as untrusted data.
                assert any(
                    msg.role == "tool" and "UNTRUSTED_TOOL_DATA_BEGIN" in msg.content
                    for msg in request.messages
                )
                return ToolSelectionResponse(
                    is_simulated=True,
                    provider="scripted_test",
                    assistant_message="SIMULATED RESPONSE: Invoice information retrieved.",
                )
            raise AssertionError("Unexpected third planning call")

    handler = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, _SequentialProtocolModel())
        response = wf.run({"user_request": "Look up invoice INV-SEED-2026-001."})

    assert response.status == "completed"
    assert response.response_category == "information_retrieved"
    assert response.tools_used == ("get_invoice",)
    assert response.iterations_completed == 2
    assert response.assistant_message is not None


# ------------------------------------------------------------------
# Planning failures (unknown tool, invalid args, malformed output)
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scenario_id", "expected_code"),
    [
        ("invalid_tool_approve_payment", "UNKNOWN_TOOL"),
        ("invalid_tool_execute_payment", "UNKNOWN_TOOL"),
        ("invalid_tool_arbitrary_url", "UNKNOWN_TOOL"),
        ("invalid_args_extra_field", "INVALID_TOOL_ARGUMENTS"),
        ("invalid_args_bad_uuid", "INVALID_TOOL_ARGUMENTS"),
        ("invalid_args_missing_required", "MISSING_TOOL_ARGUMENTS"),
        ("malformed_response", "MALFORMED_MODEL_RESPONSE"),
        ("nonexistent_scenario", "UNKNOWN_MOCK_SCENARIO"),
    ],
)
def test_planning_rejects_unknown_tools_bad_args_and_malformed_model_output(
    agent_settings: AgentSettings,
    scenario_id: str,
    expected_code: str,
) -> None:
    http_called = False

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(200, json=[])

    mock_llm = MockToolSelectionModel(build_default_mock_scenarios())
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)
        response = wf.run(
            {"user_request": "Check accounts.", "scenario_id": scenario_id}
        )

    assert response.status == "failed"
    assert response.response_category == "operation_failed"
    assert response.tool_call_count == 0
    assert response.tools_used == ()
    assert response.errors[0].code == expected_code
    assert response.errors[0].stage == "planning"
    assert http_called is False


def test_planning_handles_raw_non_model_response_and_adapter_exception(
    agent_settings: AgentSettings,
) -> None:
    class _RawDictModel:
        def select_tool(self, _request: ToolSelectionRequest):
            return {"is_simulated": True, "provider": "bad", "tool_call": {"tool_name": 42}}

    class _ExplodingModel:
        def select_tool(self, _request: ToolSelectionRequest):
            raise RuntimeError(f"Secret leak {TEST_BANK_API_TOKEN}")

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    with BankApiClient(agent_settings, transport=transport) as client:
        wf_raw = _build_workflow(client, _RawDictModel())
        res_raw = wf_raw.run({"user_request": "List accounts."})
        assert res_raw.status == "failed"
        assert res_raw.errors[0].code == "MALFORMED_MODEL_RESPONSE"

        wf_boom = _build_workflow(client, _ExplodingModel())
        res_boom = wf_boom.run({"user_request": "List accounts."})
        assert res_boom.status == "failed"
        assert res_boom.errors[0].code == "MODEL_ADAPTER_ERROR"
        assert TEST_BANK_API_TOKEN not in res_boom.model_dump_json()


# ------------------------------------------------------------------
# Iteration limits and tool / Bank API failure handling
# ------------------------------------------------------------------


def test_workflow_stops_safely_when_iteration_or_tool_call_limit_reached(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    handler = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    mock_llm = MockToolSelectionModel(
        _make_full_scenarios(
            account_id=sample_account_id,
            beneficiary_id=sample_beneficiary_id,
            invoice_id=sample_invoice_id,
        )
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(
            client,
            mock_llm,
            limits=WorkflowLimits(max_iterations=2, max_tool_calls=5),
        )
        response = wf.run(
            {
                "user_request": "Fetch accounts, invoices, beneficiaries, and payments.",
                "scenario_plan": (
                    "list_accounts",
                    "list_invoices",
                    "list_beneficiaries",
                    "list_payments",
                ),
            }
        )

    assert response.status == "max_iterations_reached"
    assert response.response_category == "operation_failed"
    assert response.iterations_completed == 2
    assert response.tool_call_count == 2
    assert response.requires_human_action is True
    assert response.errors[0].code == "MAX_ITERATIONS_REACHED"


@pytest.mark.parametrize(
    ("status_code", "headers", "expected_code"),
    [
        (401, {}, "BANK_AUTH_FAILED"),
        (403, {}, "BANK_ACCESS_DENIED"),
        (429, {"Retry-After": "15"}, "BANK_RATE_LIMITED"),
        (503, {}, "BANK_SERVICE_UNAVAILABLE"),
    ],
)
def test_read_tool_bank_api_errors_terminate_safely_without_leaking_token(
    agent_settings: AgentSettings,
    status_code: int,
    headers: dict[str, str],
    expected_code: str,
) -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code,
            headers=headers,
            json={"detail": f"Upstream error echoing {TEST_BANK_API_TOKEN}"},
        )

    mock_llm = MockToolSelectionModel(build_default_mock_scenarios())
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)
        response = wf.run(
            {"user_request": "List accounts.", "scenario_id": "list_accounts"}
        )

    assert response.status == "failed"
    assert response.response_category == "operation_failed"
    assert response.tool_call_count == 1
    assert response.errors[0].code == expected_code
    assert response.errors[0].stage == "tool_execution"
    assert response.requires_human_action is True
    assert TEST_BANK_API_TOKEN not in response.model_dump_json()
    if expected_code == "BANK_RATE_LIMITED":
        assert response.errors[0].retry_after_seconds == 15


def test_read_tool_timeout_terminates_safely(agent_settings: AgentSettings) -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated timeout")

    mock_llm = MockToolSelectionModel(build_default_mock_scenarios())
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)
        response = wf.run(
            {"user_request": "List accounts.", "scenario_id": "list_accounts"}
        )

    assert response.status == "failed"
    assert response.errors[0].code == "BANK_REQUEST_TIMEOUT"
    assert response.errors[0].outcome_certainty == "definite"
    assert response.requires_human_action is True


# ------------------------------------------------------------------
# Payment proposal lifecycle and accurate status reporting
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bank_status", "expected_proposal_status", "expected_category"),
    [
        ("proposed", "submitted", "proposal_submitted"),
        ("pending_review", "awaiting_review", "proposal_awaiting_review"),
        ("gateway_approved", "awaiting_review", "proposal_awaiting_review"),
        ("rejected", "rejected", "proposal_rejected"),
    ],
)
def test_explicit_proposal_request_reports_exact_non_approved_status(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
    bank_status: str,
    expected_proposal_status: str,
    expected_category: str,
) -> None:
    calls: list[tuple[str, str]] = []
    handler = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
        proposal_status=bank_status,
        calls=calls,
    )
    mock_llm = MockToolSelectionModel(
        _make_full_scenarios(
            account_id=sample_account_id,
            beneficiary_id=sample_beneficiary_id,
            invoice_id=sample_invoice_id,
        )
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)
        response = wf.run(
            {
                "user_request": "Please create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": (
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_valid_payment",
                ),
            }
        )

    assert response.status == "completed"
    assert response.response_category == expected_category
    assert response.proposal_outcome.status == expected_proposal_status
    assert response.proposal_outcome.attempted is True
    assert response.proposal_outcome.bank_status == bank_status
    assert response.requires_human_action is True
    assert response.tools_used == (
        "get_invoice",
        "get_beneficiary",
        "get_account",
        "propose_payment",
    )
    assert calls[-1] == ("POST", "/api/v1/payments")
    # Summary must never describe a pending or rejected proposal as approved/executed.
    lowered_summary = response.summary.lower()
    if bank_status in {"proposed", "pending_review", "gateway_approved"}:
        assert "not approved or executed" in lowered_summary
    else:
        assert "no payment was approved or executed" in lowered_summary


def test_proposal_blocked_when_information_incomplete_or_inconsistent(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    calls: list[tuple[str, str]] = []
    handler = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
        calls=calls,
    )
    mock_llm = MockToolSelectionModel(
        _make_full_scenarios(
            account_id=sample_account_id,
            beneficiary_id=sample_beneficiary_id,
            invoice_id=sample_invoice_id,
        )
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_workflow(client, mock_llm)

        # Missing beneficiary and source account records.
        incomplete = wf.run(
            {
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": ("get_invoice", "propose_valid_payment"),
            }
        )
        assert incomplete.status == "insufficient_information"
        assert incomplete.proposal_outcome.status == "blocked"
        assert incomplete.proposal_outcome.attempted is False
        assert incomplete.requires_human_action is True
        assert f"beneficiary_record:{sample_beneficiary_id}" in incomplete.missing_information
        assert f"source_account_record:{sample_account_id}" in incomplete.missing_information

        # All records fetched, but proposal amount differs from invoice.
        mismatch = wf.run(
            {
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": (
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_wrong_amount",
                ),
            }
        )
        assert mismatch.status == "proposal_blocked"
        assert mismatch.proposal_outcome.status == "blocked"
        assert mismatch.proposal_outcome.attempted is False
        assert mismatch.errors[0].code == "PROPOSAL_DATA_INCONSISTENT"

    assert all(method != "POST" for method, _ in calls)


def test_proposal_api_failure_and_timeout_are_never_reported_as_success(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    def conflict_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(200, json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id))
        if request.method == "GET" and request.url.path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and request.url.path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "POST" and request.url.path == "/api/v1/payments":
            return httpx.Response(409, json={"detail": "Duplicate active payment."})
        raise AssertionError(f"Unexpected call: {request.method} {request.url.path}")

    def timeout_on_post_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/v1/payments":
            raise httpx.ReadTimeout("timed out after write")
        return conflict_handler(request)

    mock_llm = MockToolSelectionModel(
        _make_full_scenarios(
            account_id=sample_account_id,
            beneficiary_id=sample_beneficiary_id,
            invoice_id=sample_invoice_id,
            idempotency_key="idem-wf-fail-001",
        )
    )
    req = {
        "user_request": "Submit a payment proposal for invoice INV-SEED-2026-001.",
        "scenario_plan": (
            "get_invoice",
            "get_beneficiary",
            "get_account",
            "propose_valid_payment",
        ),
    }

    with BankApiClient(agent_settings, transport=httpx.MockTransport(conflict_handler)) as client:
        wf = _build_workflow(client, mock_llm)
        res_409 = wf.run(req)
    assert res_409.status == "failed"
    assert res_409.response_category == "operation_failed"
    assert res_409.proposal_outcome.status == "failed"
    assert res_409.proposal_outcome.attempted is True
    assert res_409.proposal_outcome.outcome_certainty == "definite"
    assert res_409.errors[0].code == "BANK_CONFLICT"

    with BankApiClient(agent_settings, transport=httpx.MockTransport(timeout_on_post_handler)) as client:
        wf = _build_workflow(client, mock_llm)
        res_timeout = wf.run(req)
    assert res_timeout.status == "failed"
    assert res_timeout.response_category == "operation_failed"
    assert res_timeout.proposal_outcome.status == "uncertain"
    assert res_timeout.proposal_outcome.outcome_certainty == "uncertain"
    assert res_timeout.proposal_outcome.idempotency_key == "idem-wf-fail-001"
    assert res_timeout.requires_human_action is True
    assert "do not retry with a new idempotency key" in res_timeout.summary.lower()


def test_tool_execution_unexpected_error_and_max_tool_calls_and_conflicting_reads(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    # 1. Unexpected handler/transport RuntimeError wrapped by ToolExecutor -> TOOL_EXECUTION_ERROR.
    def boom_handler(_req: httpx.Request) -> httpx.Response:
        raise RuntimeError(f"boom {TEST_BANK_API_TOKEN}")

    mock_llm_read = MockToolSelectionModel(build_default_mock_scenarios())
    with BankApiClient(agent_settings, transport=httpx.MockTransport(boom_handler)) as client:
        wf = _build_workflow(client, mock_llm_read)
        res_boom = wf.run({"user_request": "List accounts.", "scenario_id": "list_accounts"})
    assert res_boom.status == "failed"
    assert res_boom.errors[0].code == "TOOL_EXECUTION_ERROR"
    assert res_boom.errors[0].stage == "tool_execution"
    assert TEST_BANK_API_TOKEN not in res_boom.model_dump_json()

    # 2. Conflicting duplicate reads of the same invoice block proposal creation.
    read_count = 0

    def conflicting_handler(request: httpx.Request) -> httpx.Response:
        nonlocal read_count
        if request.method == "GET" and request.url.path == f"/api/v1/invoices/{sample_invoice_id}":
            read_count += 1
            inv = make_invoice_payload(sample_invoice_id, sample_beneficiary_id)
            if read_count > 1:
                inv["amount_minor"] = 9_999_999
            return httpx.Response(200, json=inv)
        if request.method == "GET" and request.url.path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and request.url.path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        raise AssertionError(f"Unexpected call: {request.method} {request.url.path}")

    full_llm = MockToolSelectionModel(
        _make_full_scenarios(
            account_id=sample_account_id,
            beneficiary_id=sample_beneficiary_id,
            invoice_id=sample_invoice_id,
        )
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(conflicting_handler)) as client:
        wf_conflict = _build_workflow(client, full_llm)
        res_conflict = wf_conflict.run(
            {
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": (
                    "get_invoice",
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_valid_payment",
                ),
            }
        )
    assert res_conflict.status == "proposal_blocked"
    assert res_conflict.proposal_outcome.attempted is False
    assert res_conflict.inconsistencies

    # 3. max_tool_calls stops cleanly before exceeding the bound.
    standard = _standard_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
        proposal_status="executed",
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(standard)) as client:
        wf_cap = _build_workflow(
            client,
            full_llm,
            limits=WorkflowLimits(max_iterations=5, max_tool_calls=2),
        )
        res_cap = wf_cap.run(
            {
                "user_request": "List accounts, invoices, and beneficiaries.",
                "scenario_plan": ("list_accounts", "list_invoices", "list_beneficiaries"),
            }
        )
    assert res_cap.status == "max_iterations_reached"
    assert res_cap.tool_call_count == 2
    assert res_cap.errors[0].code == "MAX_TOOL_CALLS_REACHED"

    # 4. Existing executed record returned via replay is reported factually, never claimed as agent-executed.
    with BankApiClient(agent_settings, transport=httpx.MockTransport(standard)) as client:
        wf_replay = _build_workflow(client, full_llm)
        res_replay = wf_replay.run(
            {
                "user_request": "Submit a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": (
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_valid_payment",
                ),
            }
        )
    assert res_replay.status == "completed"
    assert res_replay.response_category == "information_retrieved"
    assert res_replay.proposal_outcome.status == "existing_record_returned"
    assert "did not approve or execute" in res_replay.summary.lower()
