"""Durable SQLite checkpoint, restart survival, isolation, corruption, and retention tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import uuid

import httpx
from pydantic import SecretStr
import pytest

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import MockScenario, MockToolSelectionModel
from app.persistence import (
    CheckpointStorageError,
    CorruptCheckpointError,
    FINGUARD_SERDE_TYPE,
    FinguardCheckpointSerializer,
    WorkflowAlreadyExistsError,
    WorkflowNotFoundError,
    WorkflowStore,
)
from app.tools import ToolExecutor, build_banking_tool_registry
from app.workflow import AgentWorkflow, ProposalOutcome, WorkflowRequest
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)


def _proposal_scenarios(
    account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    invoice_id: uuid.UUID,
) -> tuple[MockScenario, ...]:
    return (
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
            scenario_id="get_account",
            tool_name="get_account",
            arguments={"account_id": str(account_id)},
        ),
        MockScenario(
            scenario_id="propose",
            tool_name="propose_payment",
            arguments={
                "invoice_id": str(invoice_id),
                "beneficiary_id": str(beneficiary_id),
                "source_account_id": str(account_id),
                "amount_minor": 1_250_000,
                "currency": "INR",
                "purpose": "Durable checkpoint settlement",
            },
        ),
    )


def _make_bank_handler(
    *,
    account_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    invoice_id: uuid.UUID,
    payment_id: uuid.UUID,
    post_status: str = "pending_review",
    get_status: str = "pending_review",
    recorded_calls: list[tuple[str, str]] | None = None,
):
    def handler(request: httpx.Request) -> httpx.Response:
        if recorded_calls is not None:
            recorded_calls.append((request.method, request.url.path))
        path = request.url.path
        if request.method == "GET" and path == f"/api/v1/invoices/{invoice_id}":
            inv = make_invoice_payload(invoice_id, beneficiary_id)
            inv["raw_source_text"] = f"SECRET_RAW_INVOICE_{TEST_BANK_API_TOKEN}"
            return httpx.Response(200, json=inv)
        if request.method == "GET" and path == f"/api/v1/beneficiaries/{beneficiary_id}":
            return httpx.Response(200, json=make_beneficiary_payload(beneficiary_id))
        if request.method == "GET" and path == f"/api/v1/accounts/{account_id}":
            return httpx.Response(200, json=make_account_payload(account_id))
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
                    status=post_status,
                ),
            )
        if request.method == "GET" and path == f"/api/v1/payments/{payment_id}":
            return httpx.Response(
                200,
                json=make_payment_payload(
                    payment_id,
                    invoice_id=invoice_id,
                    beneficiary_id=beneficiary_id,
                    source_account_id=account_id,
                    status=get_status,
                ),
            )
        raise AssertionError(f"Unexpected Bank API call: {request.method} {path}")

    return handler


def test_checkpoint_survives_simulated_restart_and_minimizes_persisted_data(
    tmp_path: Path,
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    db_path = tmp_path / "checkpoints.sqlite"
    prompt = "Create a payment proposal for invoice INV-SEED-2026-001 confidential-prompt-marker."
    llm = MockToolSelectionModel(
        _proposal_scenarios(sample_account_id, sample_beneficiary_id, sample_invoice_id)
    )
    handler = _make_bank_handler(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )

    store1 = WorkflowStore(db_path, redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),))
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client1:
        reg1 = build_banking_tool_registry(client1)
        ex1 = ToolExecutor(reg1, redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),))
        wf1 = AgentWorkflow(
            llm_model=llm,
            tool_registry=reg1,
            tool_executor=ex1,
            workflow_store=store1,
            pause_on_review=True,
            redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
        )
        res1 = wf1.run(
            WorkflowRequest(
                workflow_id="wf-restart-1",
                user_request=prompt,
                scenario_plan=("get_invoice", "get_beneficiary", "get_account", "propose"),
            ),
            owner_id="alice",
        )
    store1.close()

    assert res1.workflow_id == "wf-restart-1"
    assert res1.status == "awaiting_human_review"
    assert res1.resume_eligible is True
    assert res1.proposal_outcome.payment_id == str(sample_payment_id)

    # Confirm raw prompt, token, raw_source_text, and account_number were never persisted.
    raw_bytes = db_path.read_bytes()
    assert b"confidential-prompt-marker" not in raw_bytes
    assert TEST_BANK_API_TOKEN.encode("utf-8") not in raw_bytes
    assert b"SECRET_RAW_INVOICE_" not in raw_bytes
    assert b"OP-ACME-001" not in raw_bytes

    # Simulated restart: brand-new WorkflowStore, BankApiClient, and AgentWorkflow.
    store2 = WorkflowStore(db_path, redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),))
    try:
        status_after_restart = store2.get_workflow_for_owner(
            workflow_id="wf-restart-1", owner_id="alice"
        )
        assert status_after_restart.status == "awaiting_human_review"
        assert status_after_restart.proposal_payment_id == str(sample_payment_id)
        assert status_after_restart.proposal_idempotency_key is not None
        assert status_after_restart.proposal_idempotency_key.startswith("fg-prop-")
        assert status_after_restart.resume_eligible is True
        ckpt = store2.verify_checkpoint_tuple("wf-restart-1")
        assert ckpt is not None
    finally:
        store2.close()


def test_multiple_workflows_stay_isolated_and_id_reuse_is_rejected(
    tmp_path: Path,
) -> None:
    store = WorkflowStore(tmp_path / "checkpoints.sqlite")
    try:
        r1 = store.create_workflow(workflow_id="wf-a", owner_id="alice", run_id="run-1")
        r2 = store.create_workflow(workflow_id="wf-b", owner_id="bob", run_id="run-2")
        assert r1.workflow_id != r2.workflow_id

        with pytest.raises(WorkflowAlreadyExistsError):
            store.create_workflow(workflow_id="wf-a", owner_id="alice", run_id="run-3")

        with pytest.raises(WorkflowNotFoundError):
            store.get_workflow_for_owner(workflow_id="wf-a", owner_id="bob")
    finally:
        store.close()


def test_missing_corrupt_and_unavailable_checkpoints_fail_closed(
    tmp_path: Path,
) -> None:
    # 1. Missing checkpoint row for existing workflow metadata.
    db_path = tmp_path / "missing.sqlite"
    store = WorkflowStore(db_path)
    try:
        store.create_workflow(workflow_id="wf-missing", owner_id="alice", run_id="r1")
        with pytest.raises(CorruptCheckpointError):
            store.verify_checkpoint_tuple("wf-missing")
    finally:
        store.close()

    # 2. Corrupt SQLite file.
    corrupt_path = tmp_path / "corrupt.sqlite"
    corrupt_path.write_bytes(b"this-is-not-a-sqlite-database")
    with pytest.raises(CorruptCheckpointError):
        WorkflowStore(corrupt_path)

    # 3. Invalid storage path (parent is a regular file).
    blocker = tmp_path / "blocker"
    blocker.write_text("file", encoding="utf-8")
    with pytest.raises(CheckpointStorageError):
        WorkflowStore(blocker / "checkpoints.sqlite")

    # 4. Serializer rejects pickle and unknown model tags and strips sensitive keys.
    serde = FinguardCheckpointSerializer(redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),))
    with pytest.raises(CorruptCheckpointError):
        serde.loads_typed(("pickle", b"bad"))
    with pytest.raises(CorruptCheckpointError):
        serde.loads_typed((FINGUARD_SERDE_TYPE, b'{"__fg_model__":"Evil","data":{}}'))
    with pytest.raises(CorruptCheckpointError):
        serde.loads_typed((FINGUARD_SERDE_TYPE, b"{broken-json"))

    outcome = ProposalOutcome(
        status="submitted",
        attempted=True,
        bank_status="proposed",
        payment_id="p1",
        bank_response={"secret": TEST_BANK_API_TOKEN},
        message=f"echo {TEST_BANK_API_TOKEN}",
    )
    tag, encoded = serde.dumps_typed(outcome)
    assert tag == FINGUARD_SERDE_TYPE
    assert TEST_BANK_API_TOKEN.encode("utf-8") not in encoded
    assert b"bank_response" not in encoded
    restored = serde.loads_typed((tag, encoded))
    assert isinstance(restored, ProposalOutcome)
    assert restored.bank_response is None

    # 5. WorkflowRequest is minimized (raw user_request never persisted) and
    #    exact class identity is enforced (spoofed same-name model rejected).
    wf_req = WorkflowRequest(
        workflow_id="wf-req-serde",
        user_request=f"Sensitive prompt {TEST_BANK_API_TOKEN}",
        scenario_plan=("get_invoice",),
        pause_before_proposal=True,
    )
    req_tag, req_encoded = serde.dumps_typed(wf_req)
    assert req_tag == FINGUARD_SERDE_TYPE
    assert b"Sensitive prompt" not in req_encoded
    assert TEST_BANK_API_TOKEN.encode("utf-8") not in req_encoded
    restored_req = serde.loads_typed((req_tag, req_encoded))
    assert isinstance(restored_req, WorkflowRequest)
    assert restored_req.user_request == ""
    assert restored_req.workflow_id == "wf-req-serde"
    assert restored_req.scenario_plan == ("get_invoice",)
    assert restored_req.pause_before_proposal is True

    class _FakeWorkflowRequest(WorkflowRequest):
        pass

    _FakeWorkflowRequest.__name__ = "WorkflowRequest"
    with pytest.raises(CorruptCheckpointError):
        serde.dumps_typed(_FakeWorkflowRequest(user_request="spoofed"))


def test_corrupt_checkpoint_blob_rejected_on_read(tmp_path: Path) -> None:
    db_path = tmp_path / "blob_corrupt.sqlite"
    store = WorkflowStore(db_path)
    store.create_workflow(workflow_id="wf-bad-blob", owner_id="alice", run_id="r1")
    store.close()

    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        INSERT INTO checkpoints (thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata)
        VALUES ('wf-bad-blob', '', 'cp-1', NULL, 'finguard_json', ?, ?)
        """,
        (b"{corrupt", b"{}"),
    )
    conn.commit()
    conn.close()

    reopened = WorkflowStore(db_path)
    try:
        with pytest.raises(CorruptCheckpointError):
            reopened.verify_checkpoint_tuple("wf-bad-blob")
    finally:
        reopened.close()


def test_retention_cleanup_expires_idle_and_never_deletes_active_or_leased(
    tmp_path: Path,
) -> None:
    store = WorkflowStore(
        tmp_path / "retention.sqlite",
        workflow_ttl_hours=24,
        checkpoint_retention_hours=48,
        max_checkpoint_records=10,
    )
    try:
        t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        # Active paused workflow (fresh, must NOT be deleted).
        store.create_workflow(workflow_id="wf-active", owner_id="alice", run_id="r1", now=t0)
        store.finalize_run_state(
            workflow_id="wf-active",
            owner_id="alice",
            status="awaiting_human_review",
            pause_reason="awaiting_human_review",
            resume_eligible=True,
            now=t0,
        )
        # Old completed workflow (must be pruned after retention cutoff).
        store.create_workflow(workflow_id="wf-old-done", owner_id="alice", run_id="r2", now=t0)
        store.finalize_run_state(
            workflow_id="wf-old-done",
            owner_id="alice",
            status="completed",
            resume_eligible=False,
            now=t0,
        )

        # At t0 + 12h: neither expired nor pruned.
        c1 = store.run_retention_cleanup(now=t0 + timedelta(hours=12))
        assert c1 == {"expired": 0, "pruned": 0}

        # At t0 + 30h: wf-active becomes expired (past 24h TTL), wf-old-done not yet past 48h.
        c2 = store.run_retention_cleanup(now=t0 + timedelta(hours=30))
        assert c2 == {"expired": 1, "pruned": 0}
        assert store.get_workflow_for_owner(workflow_id="wf-active", owner_id="alice").status == "expired"

        # At t0 + 60h: old completed workflow pruned; recently-expired wf-active updated at +30h kept.
        c3 = store.run_retention_cleanup(now=t0 + timedelta(hours=60))
        assert c3["pruned"] == 1
        with pytest.raises(WorkflowNotFoundError):
            store.get_workflow_for_owner(workflow_id="wf-old-done", owner_id="alice")
        assert store.get_workflow_for_owner(workflow_id="wf-active", owner_id="alice").status == "expired"
    finally:
        store.close()
