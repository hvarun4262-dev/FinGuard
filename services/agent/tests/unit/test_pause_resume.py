"""Pause/resume, restart recovery, Scenario A-D idempotency, and CAS concurrency tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import threading
import uuid

import httpx
from pydantic import SecretStr
import pytest

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import MockScenario, MockToolSelectionModel
from app.persistence import (
    ConcurrentResumeError,
    InvalidStatusTransitionError,
    WorkflowExpiredError,
    WorkflowStore,
)
from app.tools import ToolExecutor, build_banking_tool_registry
from app.tracing import TraceStore
from app.workflow import AgentWorkflow, WorkflowRequest
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)


def _scenarios(
    account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    invoice_id: uuid.UUID,
) -> tuple[MockScenario, ...]:
    return (
        MockScenario(scenario_id="get_invoice", tool_name="get_invoice", arguments={"invoice_id": str(invoice_id)}),
        MockScenario(scenario_id="get_beneficiary", tool_name="get_beneficiary", arguments={"beneficiary_id": str(beneficiary_id)}),
        MockScenario(scenario_id="get_account", tool_name="get_account", arguments={"account_id": str(account_id)}),
        MockScenario(
            scenario_id="propose",
            tool_name="propose_payment",
            arguments={
                "invoice_id": str(invoice_id),
                "beneficiary_id": str(beneficiary_id),
                "source_account_id": str(account_id),
                "amount_minor": 1_250_000,
                "currency": "INR",
            },
        ),
    )


def _build_durable_wf(
    client: BankApiClient,
    llm: MockToolSelectionModel,
    store: WorkflowStore,
    trace_store: TraceStore,
) -> AgentWorkflow:
    registry = build_banking_tool_registry(client)
    executor = ToolExecutor(registry, redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),))
    return AgentWorkflow(
        llm_model=llm,
        tool_registry=registry,
        tool_executor=executor,
        workflow_store=store,
        trace_store=trace_store,
        pause_on_review=True,
        redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
    )


@pytest.mark.parametrize(
    ("resume_status", "expected_wf_status", "expected_prop_status", "expected_resumable"),
    [
        ("pending_review", "awaiting_human_review", "awaiting_review", True),
        ("approved", "completed", "bank_approved", False),
        ("rejected", "completed", "rejected", False),
    ],
)
def test_pause_resume_retrieves_authoritative_status_without_repeating_reads_or_proposal(
    tmp_path: Path,
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
    resume_status: str,
    expected_wf_status: str,
    expected_prop_status: str,
    expected_resumable: bool,
) -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(200, json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(sample_beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if request.method == "POST" and path == "/api/v1/payments":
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
                    status=resume_status,
                ),
            )
        raise AssertionError(f"Unexpected call: {request.method} {path}")

    db_path = tmp_path / "checkpoints.sqlite"
    trace_path = tmp_path / "traces.sqlite"
    llm = MockToolSelectionModel(_scenarios(sample_account_id, sample_beneficiary_id, sample_invoice_id))
    store1 = WorkflowStore(db_path)
    traces1 = TraceStore(trace_path)
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as c1:
        wf1 = _build_durable_wf(c1, llm, store1, traces1)
        paused = wf1.run(
            WorkflowRequest(
                workflow_id="wf-pr-1",
                user_request="Create a payment proposal for invoice INV-SEED-2026-001.",
                scenario_plan=("get_invoice", "get_beneficiary", "get_account", "propose"),
            ),
            owner_id="alice",
        )
    traces1.close()
    store1.close()

    assert paused.status == "awaiting_human_review"
    assert paused.resume_eligible is True
    assert paused.proposal_outcome.status == "awaiting_review"
    assert "not approved or executed" in paused.summary.lower()

    calls_before_resume = len(calls)
    assert sum(1 for m, p in calls if m == "POST" and p == "/api/v1/payments") == 1

    # Simulated restart before resume.
    store2 = WorkflowStore(db_path)
    traces2 = TraceStore(trace_path)
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as c2:
        wf2 = _build_durable_wf(c2, llm, store2, traces2)
        resumed = wf2.resume(workflow_id="wf-pr-1", owner_id="alice", note="check bank status")

        # Terminal workflows cannot resume again.
        if not expected_resumable:
            with pytest.raises(InvalidStatusTransitionError):
                wf2.resume(workflow_id="wf-pr-1", owner_id="alice")
    traces2.close()
    store2.close()

    assert resumed.status == expected_wf_status
    assert resumed.proposal_outcome.status == expected_prop_status
    assert resumed.resume_eligible is expected_resumable
    # Only the single read-only GET /payments/{id} ran during resume!
    assert calls[calls_before_resume:] == [("GET", f"/api/v1/payments/{sample_payment_id}")]
    if resume_status == "approved":
        assert "did not approve or execute" in resumed.summary.lower()


def test_scenario_c_timeout_and_scenario_d_crash_reconcile_without_duplicate_post(
    tmp_path: Path,
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    post_count = 0
    bank_created = False
    captured_idem_key: str | None = None

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_count, bank_created, captured_idem_key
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
            captured_idem_key = body["idempotency_key"]
            bank_created = True
            raise httpx.ReadTimeout("timeout after bank committed proposal")
        if request.method == "GET" and path == "/api/v1/payments":
            rows = (
                [
                    make_payment_payload(
                        sample_payment_id,
                        invoice_id=sample_invoice_id,
                        beneficiary_id=sample_beneficiary_id,
                        source_account_id=sample_account_id,
                        idempotency_key=captured_idem_key or "unused",
                        status="pending_review",
                    )
                ]
                if bank_created
                else []
            )
            return httpx.Response(200, json=rows)
        raise AssertionError(f"Unexpected call: {request.method} {path}")

    store = WorkflowStore(tmp_path / "ambig.sqlite")
    traces = TraceStore(tmp_path / "ambig_traces.sqlite")
    llm = MockToolSelectionModel(
        _scenarios(sample_account_id, sample_beneficiary_id, sample_invoice_id)
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_durable_wf(client, llm, store, traces)
        # Scenario C: timeout after POST pauses safely as uncertain.
        paused = wf.run(
            WorkflowRequest(
                workflow_id="wf-ambig",
                user_request="Create a payment proposal for invoice INV-SEED-2026-001.",
                scenario_plan=("get_invoice", "get_beneficiary", "get_account", "propose"),
            ),
            owner_id="alice",
        )
        assert paused.status == "paused"
        assert paused.proposal_outcome.status == "uncertain"
        assert paused.resume_eligible is True
        assert post_count == 1

        # Resume reconciles via GET /payments and recovers the original proposal with zero duplicate POST.
        recovered = wf.resume(workflow_id="wf-ambig", owner_id="alice")
        assert recovered.status == "awaiting_human_review"
        assert recovered.proposal_outcome.payment_id == str(sample_payment_id)
        assert post_count == 1

        # Scenario D: simulated crash after write-ahead dispatching intent (before checkpoint interrupt).
        store.create_workflow(workflow_id="wf-crash", owner_id="alice", run_id="crash-run")
        store.record_proposal_intent(
            workflow_id="wf-crash",
            owner_id="alice",
            idempotency_key="idem-ambig-001-crash",
            proposal_fingerprint="fp-crash-unique",
            invoice_id=str(sample_invoice_id),
            beneficiary_id=str(sample_beneficiary_id),
            source_account_id=str(sample_account_id),
        )
        store.finalize_run_state(
            workflow_id="wf-crash",
            owner_id="alice",
            status="paused",
            pause_reason="proposal_outcome_uncertain",
            resume_eligible=True,
        )
        reconciled_missing = wf.resume(workflow_id="wf-crash", owner_id="alice")
        assert reconciled_missing.status == "paused"
        assert reconciled_missing.proposal_outcome.status == "uncertain"
        assert post_count == 1  # Never blindly re-POSTed!
    traces.close()
    store.close()


def test_concurrent_resume_blocks_duplicate_execution(
    tmp_path: Path,
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    gate = threading.Event()
    entered = threading.Event()
    get_payment_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal get_payment_calls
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
            get_payment_calls += 1
            entered.set()
            gate.wait(timeout=3.0)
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
        raise AssertionError(f"Unexpected call: {request.method} {path}")

    store = WorkflowStore(tmp_path / "conc.sqlite")
    traces = TraceStore(tmp_path / "conc_traces.sqlite")
    llm = MockToolSelectionModel(_scenarios(sample_account_id, sample_beneficiary_id, sample_invoice_id))
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_durable_wf(client, llm, store, traces)
        wf.run(
            WorkflowRequest(
                workflow_id="wf-conc",
                user_request="Create a payment proposal for invoice INV-SEED-2026-001.",
                scenario_plan=("get_invoice", "get_beneficiary", "get_account", "propose"),
            ),
            owner_id="alice",
        )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(wf.resume, workflow_id="wf-conc", owner_id="alice")
            assert entered.wait(timeout=3.0)
            with pytest.raises(ConcurrentResumeError):
                wf.resume(workflow_id="wf-conc", owner_id="alice")
            gate.set()
            res = f1.result(timeout=3.0)
            assert res.status == "completed"
            assert get_payment_calls == 1
    traces.close()
    store.close()


def test_expired_workflow_cannot_resume_and_cancel_prevents_resume(
    tmp_path: Path,
) -> None:
    store = WorkflowStore(tmp_path / "exp.sqlite", workflow_ttl_hours=1)
    try:
        old = datetime.now(timezone.utc) - timedelta(hours=5)
        store.create_workflow(workflow_id="wf-exp", owner_id="alice", run_id="r1", now=old)
        store.finalize_run_state(
            workflow_id="wf-exp",
            owner_id="alice",
            status="awaiting_human_review",
            pause_reason="awaiting_human_review",
            resume_eligible=True,
            now=old,
        )
        with pytest.raises(WorkflowExpiredError):
            store.acquire_resume_lease(workflow_id="wf-exp", owner_id="alice", run_id="r2")

        store.create_workflow(workflow_id="wf-cancel", owner_id="alice", run_id="r3")
        store.finalize_run_state(
            workflow_id="wf-cancel",
            owner_id="alice",
            status="paused",
            pause_reason="human_decision_required",
            resume_eligible=True,
        )
        cancelled = store.cancel_workflow(workflow_id="wf-cancel", owner_id="alice")
        assert cancelled.status == "cancelled"
        assert cancelled.resume_eligible is False
        with pytest.raises(InvalidStatusTransitionError):
            store.acquire_resume_lease(workflow_id="wf-cancel", owner_id="alice", run_id="r4")
    finally:
        store.close()


def test_pause_before_proposal_resumes_to_submit_once_then_awaits_bank_review(
    tmp_path: Path,
    agent_settings: AgentSettings,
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
        raise AssertionError(f"Unexpected call: {request.method} {path}")

    store = WorkflowStore(tmp_path / "pbp.sqlite")
    traces = TraceStore(tmp_path / "pbp_traces.sqlite")
    llm = MockToolSelectionModel(_scenarios(sample_account_id, sample_beneficiary_id, sample_invoice_id))
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        wf = _build_durable_wf(client, llm, store, traces)
        p1 = wf.run(
            WorkflowRequest(
                workflow_id="wf-pbp",
                user_request="Prepare a payment proposal for invoice INV-SEED-2026-001.",
                scenario_plan=("get_invoice", "get_beneficiary", "get_account", "propose"),
                pause_before_proposal=True,
            ),
            owner_id="alice",
        )
        assert p1.status == "paused"
        assert p1.pause_reason == "human_decision_required"
        assert post_count == 0

        p2 = wf.resume(workflow_id="wf-pbp", owner_id="alice")
        assert p2.status == "awaiting_human_review"
        assert post_count == 1
    traces.close()
    store.close()
