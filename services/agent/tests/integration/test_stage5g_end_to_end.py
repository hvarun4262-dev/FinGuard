"""Stage 5G end-to-end HTTP lifecycle, restart recovery, and resilience tests.

Covers Tasks D, E, and I using the real ``create_app()`` Agent stack (``ModelRouter``,
``ResponseCache``, ``TokenBudgetManager``, ``WorkflowStore``, ``TraceStore``,
``ToolRegistry``, ``ToolExecutor``, and ``BankApiClient``) against a faithful stateful
``httpx.MockTransport`` Bank API simulator that enforces the exact Stage 2-4
``PaymentStatus`` transition rules from ``docs/PAYMENT_STATE_MACHINE.md``.

Note: ``services/agent`` and ``services/bank`` both expose a top-level ``app`` package
and run in separate virtualenvs in CI (``.github/workflows/ci.yml``), so live Bank
route-permission enforcement across all 31 routes x 5 principals is verified separately
in ``services/bank/tests/api/test_route_permission_matrix.py``.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any
import uuid

from fastapi.testclient import TestClient
import httpx
from pydantic import SecretStr
import pytest

from app.auth import CallerPrincipalConfig
from app.config import AgentSettings
from app.llm import MockScenario, build_default_mock_scenarios
from app.main import create_app
from app.persistence import CheckpointStorageError
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    TEST_BANK_BASE_URL,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)

_ALICE_TOKEN = "alice-stage5g-caller-token-0123456789abcdef"
_BOB_TOKEN = "bob-stage5g-caller-token-fedcba9876543210"
_ALICE_HEADERS = {"Authorization": f"Bearer {_ALICE_TOKEN}"}
_BOB_HEADERS = {"Authorization": f"Bearer {_BOB_TOKEN}"}

# Mirrors docs/PAYMENT_STATE_MACHINE.md transition edges strictly.
_ALLOWED_PAYMENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "proposed": frozenset({"pending_review", "gateway_approved", "rejected", "cancelled"}),
    "pending_review": frozenset({"gateway_approved", "approved", "rejected", "cancelled"}),
    "gateway_approved": frozenset({"approved", "rejected", "cancelled"}),
    "approved": frozenset({"executed", "failed", "cancelled"}),
    "executed": frozenset({"reversed"}),
    "rejected": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "reversed": frozenset(),
}


class _SimulatedBankBackend:
    """Stateful Bank API double enforcing Bearer auth, 9-route scope, and state machine."""

    def __init__(
        self,
        *,
        account_id: uuid.UUID,
        beneficiary_id: uuid.UUID,
        invoice_id: uuid.UUID,
        payment_id: uuid.UUID,
        extra_invoices: tuple[dict[str, Any], ...] = (),
        expected_token: str = TEST_BANK_API_TOKEN,
    ) -> None:
        self._expected_token = expected_token
        self.accounts: dict[str, dict[str, Any]] = {
            str(account_id): make_account_payload(account_id)
        }
        self.beneficiaries: dict[str, dict[str, Any]] = {
            str(beneficiary_id): make_beneficiary_payload(beneficiary_id)
        }
        self.invoices: dict[str, dict[str, Any]] = {
            str(invoice_id): make_invoice_payload(invoice_id, beneficiary_id)
        }
        for extra_inv in extra_invoices:
            self.invoices[str(extra_inv["id"])] = dict(extra_inv)
        self.payments: dict[str, dict[str, Any]] = {}
        self._default_payment_id = payment_id
        self.post_count = 0
        self.get_payment_count = 0
        self.list_payments_count = 0
        self.forbidden_attempts = 0
        self.post_fault: Callable[[dict[str, Any]], httpx.Response | BaseException] | None = None
        self.get_payment_fault: Callable[[], httpx.Response | BaseException] | None = None

    def advance_payment(self, payment_id: str, new_status: str) -> None:
        """External Bank-side human-review transition (never callable by Agent HTTP)."""
        record = self.payments[payment_id]
        current = record["status"]
        allowed = _ALLOWED_PAYMENT_TRANSITIONS[current]
        assert new_status in allowed, f"Invalid Bank transition {current!r} -> {new_status!r}"
        now_iso = datetime.now(timezone.utc).isoformat()
        record["status"] = new_status
        record["updated_at"] = now_iso
        if new_status == "approved":
            record["approval_id"] = str(uuid.uuid4())
        elif new_status == "executed":
            record["transaction_id"] = str(uuid.uuid4())
            record["executed_at"] = now_iso
        elif new_status == "rejected":
            record["rejection_reason"] = "Rejected by human reviewer."

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") != f"Bearer {self._expected_token}":
            return httpx.Response(401, json={"detail": "Authentication required."})

        path = request.url.path
        method = request.method

        if method == "GET" and path == "/api/v1/accounts":
            return httpx.Response(200, json=list(self.accounts.values()))
        if method == "GET" and path.startswith("/api/v1/accounts/"):
            acc_id = path.removeprefix("/api/v1/accounts/")
            item = self.accounts.get(acc_id)
            return httpx.Response(200, json=item) if item else httpx.Response(404, json={"detail": "Not found."})

        if method == "GET" and path == "/api/v1/beneficiaries":
            return httpx.Response(200, json=list(self.beneficiaries.values()))
        if method == "GET" and path.startswith("/api/v1/beneficiaries/"):
            ben_id = path.removeprefix("/api/v1/beneficiaries/")
            item = self.beneficiaries.get(ben_id)
            return httpx.Response(200, json=item) if item else httpx.Response(404, json={"detail": "Not found."})

        if method == "GET" and path == "/api/v1/invoices":
            return httpx.Response(200, json=list(self.invoices.values()))
        if method == "GET" and path.startswith("/api/v1/invoices/"):
            inv_id = path.removeprefix("/api/v1/invoices/")
            item = self.invoices.get(inv_id)
            return httpx.Response(200, json=item) if item else httpx.Response(404, json={"detail": "Not found."})

        if method == "GET" and path == "/api/v1/payments":
            self.list_payments_count += 1
            rows = list(self.payments.values())
            for param_name in ("invoice_id", "beneficiary_id", "source_account_id", "status"):
                val = request.url.params.get(param_name)
                if val:
                    rows = [r for r in rows if r.get(param_name) == val]
            return httpx.Response(200, json=rows)

        if method == "GET" and path.startswith("/api/v1/payments/") and "/" not in path.removeprefix("/api/v1/payments/"):
            self.get_payment_count += 1
            if self.get_payment_fault is not None:
                fault = self.get_payment_fault
                self.get_payment_fault = None
                outcome = fault()
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome
            pay_id = path.removeprefix("/api/v1/payments/")
            item = self.payments.get(pay_id)
            return httpx.Response(200, json=item) if item else httpx.Response(404, json={"detail": "Not found."})

        if method == "POST" and path == "/api/v1/payments":
            self.post_count += 1
            body = json.loads(request.content.decode("utf-8"))
            idem_key = body["idempotency_key"]
            for existing in self.payments.values():
                if existing["idempotency_key"] == idem_key:
                    if existing["amount_minor"] != body["amount_minor"]:
                        return httpx.Response(409, json={"detail": "Idempotency key conflict."})
                    return httpx.Response(201, json=existing)
            new_payment_id = self._default_payment_id if not self.payments else uuid.uuid4()
            created = make_payment_payload(
                new_payment_id,
                invoice_id=uuid.UUID(body["invoice_id"]),
                beneficiary_id=uuid.UUID(body["beneficiary_id"]),
                source_account_id=uuid.UUID(body["source_account_id"]),
                idempotency_key=idem_key,
                amount_minor=body["amount_minor"],
                status="pending_review",
                purpose=body.get("purpose"),
            )
            self.payments[created["id"]] = created
            if self.post_fault is not None:
                fault = self.post_fault
                self.post_fault = None
                outcome = fault(created)
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome
            return httpx.Response(201, json=created)

        self.forbidden_attempts += 1
        return httpx.Response(403, json={"detail": "Operation forbidden for agent_service."})


def _make_persistent_settings(data_dir: Path, **overrides: Any) -> AgentSettings:
    alice_digest = hashlib.sha256(_ALICE_TOKEN.encode("utf-8")).hexdigest()
    bob_digest = hashlib.sha256(_BOB_TOKEN.encode("utf-8")).hexdigest()
    defaults: dict[str, Any] = {
        "environment": "test",
        "bank_api_base_url": TEST_BANK_BASE_URL,
        "bank_api_token": SecretStr(TEST_BANK_API_TOKEN),
        "data_dir": str(data_dir),
        "llm_provider": "mock",
        "llm_routing_enabled": True,
        "caller_auth_principals": (
            CallerPrincipalConfig(principal_id="alice", token_sha256_digests=(alice_digest,)),
            CallerPrincipalConfig(principal_id="bob", token_sha256_digests=(bob_digest,)),
        ),
        "_env_file": None,
    }
    defaults.update(overrides)
    return AgentSettings(**defaults)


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
            scenario_id="propose_payment",
            tool_name="propose_payment",
            arguments={
                "invoice_id": str(invoice_id),
                "beneficiary_id": str(beneficiary_id),
                "source_account_id": str(account_id),
                "amount_minor": 1_250_000,
                "currency": "INR",
            },
        ),
        MockScenario(
            scenario_id="list_accounts",
            tool_name="list_accounts",
            arguments={"limit": 50, "offset": 0},
        ),
        MockScenario(
            scenario_id="no_tool_response",
            assistant_message="SIMULATED RESPONSE: No banking tool call requested.",
        ),
    )


@pytest.mark.parametrize(
    (
        "case_name",
        "external_transitions",
        "expected_wf_status",
        "expected_prop_status",
        "expected_bank_status",
        "expected_resumable",
        "expected_summary_phrase",
    ),
    [
        (
            "pending_review_only",
            (),
            "awaiting_human_review",
            "awaiting_review",
            "pending_review",
            True,
            "not approved or executed",
        ),
        (
            "approved_and_executed",
            ("gateway_approved", "approved", "executed"),
            "completed",
            "bank_executed",
            "executed",
            False,
            "did not approve or execute",
        ),
        (
            "rejected_by_human",
            ("rejected",),
            "completed",
            "rejected",
            "rejected",
            False,
            "no payment was approved or executed",
        ),
    ],
)
def test_end_to_end_http_lifecycle_across_app_restart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
    case_name: str,
    external_transitions: tuple[str, ...],
    expected_wf_status: str,
    expected_prop_status: str,
    expected_bank_status: str,
    expected_resumable: bool,
    expected_summary_phrase: str,
) -> None:
    data_dir = tmp_path / f"data-{case_name}"
    settings = _make_persistent_settings(data_dir)
    bank = _SimulatedBankBackend(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    scenarios = _proposal_scenarios(
        sample_account_id,
        sample_beneficiary_id,
        sample_invoice_id,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)
    wf_id = f"wf-e2e-{case_name}"

    app1 = create_app(settings=settings, transport=bank.transport())
    with TestClient(app1) as client1:
        run_res = client1.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": wf_id,
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": [
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment",
                ],
            },
        )
        assert run_res.status_code == 200
        run_body = run_res.json()
        assert run_body["status"] == "awaiting_human_review"
        assert run_body["proposal_outcome"]["status"] == "awaiting_review"
        assert run_body["proposal_outcome"]["bank_status"] == "pending_review"
        assert run_body["resume_eligible"] is True
        assert "not approved or executed" in run_body["summary"].lower()
        assert bank.post_count == 1
        assert bank.forbidden_attempts == 0
        assert app1.state.response_cache.size == 0

    # Verify durable proposal_intents and workflow_budgets were committed on disk.
    cp_path = data_dir / "checkpoints.sqlite"
    with closing(sqlite3.connect(cp_path)) as conn:
        intent_row = conn.execute(
            "SELECT state, payment_id FROM proposal_intents WHERE workflow_id = ?",
            (wf_id,),
        ).fetchone()
        budget_row = conn.execute(
            "SELECT model_calls_used, tokens_reserved, tokens_used FROM workflow_budgets WHERE workflow_id = ?",
            (wf_id,),
        ).fetchone()
    assert intent_row == ("created", str(sample_payment_id))
    assert budget_row is not None
    assert budget_row[0] == 4
    assert budget_row[1] == 0
    assert budget_row[2] > 0

    # External authorized Bank human-review transitions (outside Agent completely).
    for target in external_transitions:
        bank.advance_payment(str(sample_payment_id), target)

    # Recreate FastAPI app completely over the same persistent data_dir.
    app2 = create_app(settings=settings, transport=bank.transport())
    with TestClient(app2) as client2:
        # Cross-owner isolation before resume.
        assert client2.get(f"/api/v1/workflows/{wf_id}", headers=_BOB_HEADERS).status_code == 404
        assert client2.post(f"/api/v1/workflows/{wf_id}/resume", headers=_BOB_HEADERS, json={}).status_code == 404
        assert client2.post(f"/api/v1/workflows/{wf_id}/cancel", headers=_BOB_HEADERS).status_code == 404
        assert client2.get(f"/api/v1/workflows/{wf_id}/traces", headers=_BOB_HEADERS).status_code == 404

        resume_res = client2.post(
            f"/api/v1/workflows/{wf_id}/resume",
            headers=_ALICE_HEADERS,
            json={"note": "Check authoritative payment state"},
        )
        assert resume_res.status_code == 200
        resumed = resume_res.json()
        assert resumed["status"] == expected_wf_status
        assert resumed["proposal_outcome"]["status"] == expected_prop_status
        assert resumed["proposal_outcome"]["bank_status"] == expected_bank_status
        assert resumed["resume_eligible"] is expected_resumable
        assert expected_summary_phrase in resumed["summary"].lower()
        assert bank.post_count == 1
        assert bank.get_payment_count == 1
        assert bank.forbidden_attempts == 0

        status_res = client2.get(f"/api/v1/workflows/{wf_id}", headers=_ALICE_HEADERS)
        assert status_res.status_code == 200
        assert status_res.json()["status"] == expected_wf_status
        assert status_res.json()["bank_status"] == expected_bank_status

        traces_res = client2.get(f"/api/v1/workflows/{wf_id}/traces", headers=_ALICE_HEADERS)
        assert traces_res.status_code == 200
        event_types = {ev["event_type"] for ev in traces_res.json()["events"]}
        assert {"workflow_started", "workflow_paused", "workflow_resumed", "bank_status_retrieved"} <= event_types

        # Durable call counter must NOT reset across restart/resume.
        post_resume_budget = app2.state.workflow_store.get_llm_budget_snapshot(
            workflow_id=wf_id,
            owner_id="alice",
        )
        assert post_resume_budget is not None
        assert post_resume_budget["model_calls_used"] == 4


def test_http_lifecycle_rejects_duplicate_leased_expired_cancelled_and_terminal_resumes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    data_dir = tmp_path / "data-lifecycle"
    settings = _make_persistent_settings(data_dir)
    invoice_id_2 = uuid.UUID("66666666-6666-4666-8666-666666666666")
    invoice_2 = make_invoice_payload(invoice_id_2, sample_beneficiary_id)
    invoice_2["invoice_number"] = "INV-SEED-2026-002"
    bank = _SimulatedBankBackend(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
        extra_invoices=(invoice_2,),
    )
    scenarios = (
        *_proposal_scenarios(
            sample_account_id,
            sample_beneficiary_id,
            sample_invoice_id,
        ),
        MockScenario(
            scenario_id="get_invoice_cancel",
            tool_name="get_invoice",
            arguments={"invoice_id": str(invoice_id_2)},
        ),
        MockScenario(
            scenario_id="propose_payment_cancel",
            tool_name="propose_payment",
            arguments={
                "invoice_id": str(invoice_id_2),
                "beneficiary_id": str(sample_beneficiary_id),
                "source_account_id": str(sample_account_id),
                "amount_minor": 1_250_000,
                "currency": "INR",
            },
        ),
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)

    app = create_app(settings=settings, transport=bank.transport())
    with TestClient(app) as client:
        # 1. Start paused workflow.
        res = client.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": "wf-lc-1",
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": [
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment",
                ],
            },
        )
        assert res.status_code == 200
        assert res.json()["status"] == "awaiting_human_review"

        # 2. Duplicate workflow_id rejected (409).
        dup = client.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={"workflow_id": "wf-lc-1", "user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert dup.status_code == 409
        assert dup.json()["code"] == "WORKFLOW_ALREADY_EXISTS"

        # 3. Active unexpired lease blocks concurrent resume (409).
        cp_path = data_dir / "checkpoints.sqlite"
        future_iso = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        with closing(sqlite3.connect(cp_path)) as conn:
            conn.execute(
                "UPDATE workflows SET active_run_id = 'other-worker', lease_expires_at = ? WHERE workflow_id = 'wf-lc-1'",
                (future_iso,),
            )
            conn.commit()
        leased = client.post("/api/v1/workflows/wf-lc-1/resume", headers=_ALICE_HEADERS, json={})
        assert leased.status_code == 409
        assert leased.json()["code"] == "WORKFLOW_CONCURRENT_RESUME"

        # 4. Expired lease permits safe recovery resume (200).
        past_iso = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        with closing(sqlite3.connect(cp_path)) as conn:
            conn.execute(
                "UPDATE workflows SET active_run_id = 'crashed-worker', lease_expires_at = ? WHERE workflow_id = 'wf-lc-1'",
                (past_iso,),
            )
            conn.commit()
        recovered = client.post("/api/v1/workflows/wf-lc-1/resume", headers=_ALICE_HEADERS, json={})
        assert recovered.status_code == 200
        assert recovered.json()["status"] == "awaiting_human_review"
        assert bank.post_count == 1

        # 5. Expired workflow cannot be resumed (410).
        with closing(sqlite3.connect(cp_path)) as conn:
            conn.execute(
                "UPDATE workflows SET expires_at = ? WHERE workflow_id = 'wf-lc-1'",
                (past_iso,),
            )
            conn.commit()
        expired = client.post("/api/v1/workflows/wf-lc-1/resume", headers=_ALICE_HEADERS, json={})
        assert expired.status_code == 410
        assert expired.json()["code"] == "WORKFLOW_EXPIRED"

        # 6. Cancelled workflow cannot be resumed (409).
        # Use a distinct open invoice so proposal_fingerprint differs from wf-lc-1.
        wf2_res = client.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": "wf-lc-cancel",
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-002.",
                "scenario_plan": [
                    "get_invoice_cancel",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment_cancel",
                ],
            },
        )
        assert wf2_res.status_code == 200
        assert wf2_res.json()["status"] == "awaiting_human_review"
        cancel_res = client.post("/api/v1/workflows/wf-lc-cancel/cancel", headers=_ALICE_HEADERS)
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "cancelled"
        resume_cancelled = client.post("/api/v1/workflows/wf-lc-cancel/resume", headers=_ALICE_HEADERS, json={})
        assert resume_cancelled.status_code == 409
        assert resume_cancelled.json()["code"] == "INVALID_STATUS_TRANSITION"

        # 7. Terminal completed workflow cannot be resumed (409).
        done_res = client.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={"workflow_id": "wf-lc-done", "user_request": "List accounts.", "scenario_id": "list_accounts"},
        )
        assert done_res.status_code == 200
        assert done_res.json()["status"] == "completed"
        resume_done = client.post("/api/v1/workflows/wf-lc-done/resume", headers=_ALICE_HEADERS, json={})
        assert resume_done.status_code == 409
        assert resume_done.json()["code"] == "INVALID_STATUS_TRANSITION"


@pytest.mark.parametrize("fault_kind", ["read_timeout", "http_500", "malformed_201"])
def test_ambiguous_proposal_outcomes_reconcile_without_duplicate_post_across_restart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
    fault_kind: str,
) -> None:
    data_dir = tmp_path / f"data-ambig-{fault_kind}"
    settings = _make_persistent_settings(data_dir)
    bank = _SimulatedBankBackend(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    if fault_kind == "read_timeout":
        bank.post_fault = lambda _created: httpx.ReadTimeout("timeout after commit")
    elif fault_kind == "http_500":
        bank.post_fault = lambda _created: httpx.Response(500, json={"detail": "internal error"})
    else:
        bank.post_fault = lambda _created: httpx.Response(
            201,
            headers={"Content-Type": "application/json"},
            content=b"{not-valid-json",
        )

    scenarios = _proposal_scenarios(
        sample_account_id,
        sample_beneficiary_id,
        sample_invoice_id,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)
    wf_id = f"wf-ambig-{fault_kind}"

    app1 = create_app(settings=settings, transport=bank.transport())
    with TestClient(app1) as client1:
        res = client1.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": wf_id,
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": [
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment",
                ],
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "paused"
        assert body["pause_reason"] == "proposal_outcome_uncertain"
        assert body["proposal_outcome"]["status"] == "uncertain"
        assert body["proposal_outcome"]["outcome_certainty"] == "uncertain"
        assert body["resume_eligible"] is True
        assert body["errors"][0]["code"] == "PROPOSAL_OUTCOME_UNCERTAIN"
        assert bank.post_count == 1

    # Advance payment externally and restart app before reconciling.
    bank.advance_payment(str(sample_payment_id), "approved")

    app2 = create_app(settings=settings, transport=bank.transport())
    with TestClient(app2) as client2:
        rec = client2.post(f"/api/v1/workflows/{wf_id}/resume", headers=_ALICE_HEADERS, json={})
        assert rec.status_code == 200
        rec_body = rec.json()
        assert rec_body["status"] == "completed"
        assert rec_body["proposal_outcome"]["status"] == "bank_approved"
        assert rec_body["proposal_outcome"]["payment_id"] == str(sample_payment_id)
        assert bank.post_count == 1
        assert bank.list_payments_count == 1


@pytest.mark.parametrize(
    ("fault_name", "expected_http", "expected_code"),
    [
        ("rate_limit_429", 429, "BANK_RATE_LIMITED"),
        ("unavailable_503", 502, "BANK_SERVICE_UNAVAILABLE"),
        ("timeout", 504, "BANK_REQUEST_TIMEOUT"),
    ],
)
def test_resume_bank_status_check_failure_keeps_paused_releases_lease_and_recovers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
    fault_name: str,
    expected_http: int,
    expected_code: str,
) -> None:
    data_dir = tmp_path / f"data-res-err-{fault_name}"
    settings = _make_persistent_settings(data_dir)
    bank = _SimulatedBankBackend(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    scenarios = _proposal_scenarios(
        sample_account_id,
        sample_beneficiary_id,
        sample_invoice_id,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)
    wf_id = f"wf-res-err-{fault_name}"

    app = create_app(settings=settings, transport=bank.transport())
    with TestClient(app) as client:
        first = client.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": wf_id,
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": [
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment",
                ],
            },
        )
        assert first.status_code == 200
        assert first.json()["status"] == "awaiting_human_review"

        if fault_name == "rate_limit_429":
            bank.get_payment_fault = lambda: httpx.Response(
                429, headers={"Retry-After": "3"}, json={"detail": "Slow down"}
            )
        elif fault_name == "unavailable_503":
            bank.get_payment_fault = lambda: httpx.Response(
                503, json={"detail": "Service unavailable"}
            )
        else:
            bank.get_payment_fault = lambda: httpx.ReadTimeout("timeout reading payment")

        failed_resume = client.post(f"/api/v1/workflows/{wf_id}/resume", headers=_ALICE_HEADERS, json={})
        assert failed_resume.status_code == expected_http
        if expected_http == 429:
            assert failed_resume.headers.get("retry-after") == "3"
        failed_body = failed_resume.json()
        assert failed_body["status"] == "awaiting_human_review"
        assert failed_body["pause_reason"] == "bank_status_check_failed"
        assert failed_body["resume_eligible"] is True
        assert failed_body["errors"][-1]["code"] == expected_code

        # Lease MUST be released so a subsequent resume can proceed cleanly.
        record = app.state.workflow_store.get_workflow_for_owner(workflow_id=wf_id, owner_id="alice")
        assert record.active_run_id is None
        assert record.lease_expires_at is None

        bank.advance_payment(str(sample_payment_id), "approved")
        recovered = client.post(f"/api/v1/workflows/{wf_id}/resume", headers=_ALICE_HEADERS, json={})
        assert recovered.status_code == 200
        assert recovered.json()["status"] == "completed"
        assert recovered.json()["proposal_outcome"]["status"] == "bank_approved"
        assert bank.post_count == 1


def test_bank_unavailable_connection_and_invalid_responses_map_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_beneficiary_id: uuid.UUID,
) -> None:
    leaked_account_number = "9999888877776666"
    default_no_tool = next(
        s for s in build_default_mock_scenarios() if s.scenario_id == "no_tool_response"
    )
    scenarios = (
        MockScenario(scenario_id="list_accounts", tool_name="list_accounts", arguments={"limit": 50, "offset": 0}),
        MockScenario(
            scenario_id="get_beneficiary",
            tool_name="get_beneficiary",
            arguments={"beneficiary_id": str(sample_beneficiary_id)},
        ),
        default_no_tool,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)

    cases: list[tuple[str, str, Callable[[httpx.Request], httpx.Response], int, str]] = [
        (
            "wf-503",
            "list_accounts",
            lambda _req: httpx.Response(503, json={"detail": "down"}),
            502,
            "BANK_SERVICE_UNAVAILABLE",
        ),
        (
            "wf-conn",
            "list_accounts",
            lambda _req: (_ for _ in ()).throw(httpx.ConnectError("refused")),
            502,
            "BANK_CONNECTION_FAILED",
        ),
        (
            "wf-bad-json",
            "list_accounts",
            lambda _req: httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                content=b"{corrupt",
            ),
            502,
            "BANK_INVALID_RESPONSE",
        ),
        (
            "wf-leaked-field",
            "get_beneficiary",
            lambda _req: httpx.Response(
                200,
                json={
                    **make_beneficiary_payload(sample_beneficiary_id),
                    "bank_account_number": leaked_account_number,
                },
            ),
            502,
            "BANK_INVALID_RESPONSE",
        ),
        (
            "wf-401",
            "list_accounts",
            lambda _req: httpx.Response(
                401,
                json={"detail": f"bad token {TEST_BANK_API_TOKEN}"},
            ),
            502,
            "BANK_AUTH_FAILED",
        ),
    ]

    for wf_id, scenario_id, handler, expected_status, expected_code in cases:
        settings = _make_persistent_settings(tmp_path / wf_id)
        app = create_app(settings=settings, transport=httpx.MockTransport(handler))
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/workflow/run",
                headers=_ALICE_HEADERS,
                json={"workflow_id": wf_id, "user_request": "Read data.", "scenario_id": scenario_id},
            )
            assert res.status_code == expected_status
            assert res.json()["errors"][0]["code"] == expected_code
            assert leaked_account_number not in res.text
            assert TEST_BANK_API_TOKEN not in res.text


def test_checkpoint_intent_failure_blocks_post_and_trace_failure_stays_fail_soft(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    scenarios = _proposal_scenarios(
        sample_account_id,
        sample_beneficiary_id,
        sample_invoice_id,
    )
    monkeypatch.setattr("app.llm.factory.build_default_mock_scenarios", lambda: scenarios)

    # Part A: record_proposal_intent failure MUST block Bank POST fail-closed.
    bank_a = _SimulatedBankBackend(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    app_a = create_app(
        settings=_make_persistent_settings(tmp_path / "data-ckpt-fail"),
        transport=bank_a.transport(),
    )
    with TestClient(app_a) as client_a:
        def _boom(**_kwargs: Any) -> None:
            raise CheckpointStorageError("Simulated disk failure before proposal dispatch.")

        monkeypatch.setattr(app_a.state.workflow_store, "record_proposal_intent", _boom)
        res_a = client_a.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": "wf-ckpt-fail",
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": [
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment",
                ],
            },
        )
        # Note: handle_proposal captures CheckpointStorageError into a failed WorkflowResponse
        # (HTTP 200 envelope per main.py) while strictly blocking any Bank POST.
        assert res_a.status_code == 200
        body_a = res_a.json()
        assert body_a["status"] == "failed"
        assert body_a["proposal_outcome"]["status"] == "blocked"
        assert body_a["proposal_outcome"]["attempted"] is False
        assert body_a["errors"][0]["code"] == "CHECKPOINT_STORAGE_ERROR"
        assert bank_a.post_count == 0

    # Part B: TraceStore outage MUST stay fail-soft without breaking proposal or budget persistence.
    bank_b = _SimulatedBankBackend(
        account_id=sample_account_id,
        beneficiary_id=sample_beneficiary_id,
        invoice_id=sample_invoice_id,
        payment_id=sample_payment_id,
    )
    app_b = create_app(
        settings=_make_persistent_settings(tmp_path / "data-trace-fail"),
        transport=bank_b.transport(),
    )
    with TestClient(app_b) as client_b:
        app_b.state.trace_store.close()
        res_b = client_b.post(
            "/api/v1/workflow/run",
            headers=_ALICE_HEADERS,
            json={
                "workflow_id": "wf-trace-fail",
                "user_request": "Create a payment proposal for invoice INV-SEED-2026-001.",
                "scenario_plan": [
                    "get_invoice",
                    "get_beneficiary",
                    "get_account",
                    "propose_payment",
                ],
            },
        )
        assert res_b.status_code == 200
        body_b = res_b.json()
        assert body_b["status"] == "awaiting_human_review"
        assert bank_b.post_count == 1
        assert app_b.state.trace_store.write_failure_count > 0
        budget_snap = app_b.state.workflow_store.get_llm_budget_snapshot(
            workflow_id="wf-trace-fail",
            owner_id="alice",
        )
        assert budget_snap is not None
        assert budget_snap["model_calls_used"] == 4
