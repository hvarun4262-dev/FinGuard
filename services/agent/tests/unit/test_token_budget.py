"""Offline unit, durability, concurrency & tamper tests for TokenBudgetManager."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3

import pytest

from app.llm import (
    ConversationMessage,
    ModelBudgetExceededError,
    ModelBudgetStateError,
    ProviderTokenUsage,
    TokenBudgetManager,
    ToolSelectionRequest,
    estimate_input_tokens,
    validate_budget_snapshot,
)
from app.persistence import WorkflowStore


def _req(text: str = "Hello world") -> ToolSelectionRequest:
    return ToolSelectionRequest(
        messages=(ConversationMessage(role="user", content=text),)
    )


def test_token_budget_manager_defaults_match_hardened_limits() -> None:
    mgr = TokenBudgetManager()
    assert mgr.max_tokens_per_request == 8192
    assert mgr.max_tokens_per_workflow == 32_768
    assert mgr.max_calls_per_workflow == 5


def test_request_and_workflow_budget_and_call_count_limits() -> None:
    est = estimate_input_tokens(_req("Hello world"), multiplier=1.25)
    assert est >= 1

    # Per-request limit enforced before call.
    req_mgr = TokenBudgetManager(
        max_tokens_per_request=max(1, est - 1),
        max_tokens_per_workflow=1000,
        max_calls_per_workflow=5,
        estimate_multiplier=1.25,
    )
    with pytest.raises(ModelBudgetExceededError):
        req_mgr.reserve(
            workflow_id="wf-1",
            owner_id="alice",
            provider="gemini",
            model_name="gemini-3.5-flash-lite",
            estimated_tokens=est,
        )

    # Workflow token budget enforced cleanly with non-negative remaining.
    wf_mgr = TokenBudgetManager(
        max_tokens_per_request=100,
        max_tokens_per_workflow=150,
        max_calls_per_workflow=5,
    )
    r1 = wf_mgr.reserve(
        workflow_id="wf-2",
        owner_id="alice",
        provider="gemini",
        model_name="gemini-3.5-flash-lite",
        estimated_tokens=80,
    )
    s1 = wf_mgr.settle(
        r1,
        usage=ProviderTokenUsage(
            input_tokens=60,
            output_tokens=30,
            total_tokens=90,
            source="provider_reported",
        ),
    )
    assert s1.tokens_used == 90
    assert s1.reported_tokens_total == 90
    assert s1.estimated_tokens_total == 0
    assert s1.tokens_remaining == 60

    with pytest.raises(ModelBudgetExceededError):
        wf_mgr.reserve(
            workflow_id="wf-2",
            owner_id="alice",
            provider="gemini",
            model_name="gemini-3.5-flash-lite",
            estimated_tokens=70,
        )

    # Maximum call count enforced even when tokens remain.
    call_mgr = TokenBudgetManager(
        max_tokens_per_request=100,
        max_tokens_per_workflow=1000,
        max_calls_per_workflow=2,
    )
    for idx in range(2):
        res = call_mgr.reserve(
            workflow_id="wf-calls",
            owner_id="alice",
            provider="mock_deterministic",
            model_name="mock-deterministic-v1",
            estimated_tokens=10,
            reservation_id=f"res-{idx}",
        )
        call_mgr.settle(res, usage=None)  # Missing usage -> conservative estimate!
    snap = call_mgr.get_snapshot(workflow_id="wf-calls", owner_id="alice")
    assert snap is not None
    assert snap.model_calls_used == 2
    assert snap.estimated_tokens_total == 20
    assert snap.reported_tokens_total == 0
    with pytest.raises(ModelBudgetExceededError):
        call_mgr.reserve(
            workflow_id="wf-calls",
            owner_id="alice",
            provider="mock_deterministic",
            model_name="mock-deterministic-v1",
            estimated_tokens=10,
            reservation_id="res-3",
        )


def test_clamping_prevents_negative_remaining_and_duplicate_settle_is_idempotent() -> None:
    mgr = TokenBudgetManager(
        max_tokens_per_request=100,
        max_tokens_per_workflow=100,
        max_calls_per_workflow=3,
    )
    r1 = mgr.reserve(
        workflow_id="wf-clamp",
        owner_id="alice",
        provider="gemini",
        model_name="gemini-3.5-flash-lite",
        estimated_tokens=50,
        reservation_id="dup-res-1",
    )
    # Duplicate reserve returns existing reservation without double-counting.
    r1_dup = mgr.reserve(
        workflow_id="wf-clamp",
        owner_id="alice",
        provider="gemini",
        model_name="gemini-3.5-flash-lite",
        estimated_tokens=50,
        reservation_id="dup-res-1",
    )
    assert r1_dup.already_existed is True
    assert r1_dup.snapshot.model_calls_used == 1
    assert r1_dup.snapshot.tokens_reserved == 50

    # Provider reports more than remaining -> clamped cleanly to max_tokens_per_workflow.
    s1 = mgr.settle(
        r1,
        usage=ProviderTokenUsage(
            input_tokens=80,
            output_tokens=60,
            total_tokens=140,
            source="provider_reported",
        ),
    )
    assert s1.tokens_used == 100
    assert s1.tokens_remaining == 0

    # Duplicate settle is an idempotent no-op.
    s2 = mgr.settle(
        r1,
        usage=ProviderTokenUsage(
            input_tokens=50,
            output_tokens=10,
            total_tokens=60,
            source="provider_reported",
        ),
    )
    assert s2.tokens_used == 100
    assert s2.reported_tokens_total == 140


def test_durable_budget_survives_restart_handles_ambiguous_and_rejects_tampering(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "checkpoints.sqlite"
    store1 = WorkflowStore(db_path)
    store1.create_workflow(workflow_id="wf-dur-b", owner_id="alice", run_id="run-1")
    mgr1 = TokenBudgetManager(
        max_tokens_per_request=200,
        max_tokens_per_workflow=300,
        max_calls_per_workflow=2,
        workflow_store=store1,
    )
    r1 = mgr1.reserve(
        workflow_id="wf-dur-b",
        owner_id="alice",
        provider="gemini",
        model_name="gemini-3.5-flash-lite",
        estimated_tokens=120,
        reservation_id="dur-res-1",
    )
    # Ambiguous provider failure (e.g. timeout) keeps conservative estimate charged!
    s1 = mgr1.settle(r1, usage=None, ambiguous=True)
    assert s1.tokens_used == 120
    assert s1.tokens_reserved == 0
    assert s1.tokens_remaining == 180
    assert s1.model_calls_used == 1
    assert s1.estimated_tokens_total == 120
    store1.close()

    # Simulated container restart with brand-new store & budget manager.
    store2 = WorkflowStore(db_path)
    mgr2 = TokenBudgetManager(
        max_tokens_per_request=200,
        max_tokens_per_workflow=1000,  # Attempt to loosen limits after restart must NOT inflate!
        max_calls_per_workflow=10,
        workflow_store=store2,
    )
    restored = mgr2.get_snapshot(workflow_id="wf-dur-b", owner_id="alice")
    assert restored is not None
    assert restored.max_tokens_per_workflow == 300
    assert restored.max_calls_per_workflow == 2
    assert restored.tokens_used == 120
    assert restored.tokens_remaining == 180
    assert restored.model_calls_used == 1

    # Trying to exceed original durable cap fails closed.
    with pytest.raises(ModelBudgetExceededError):
        mgr2.reserve(
            workflow_id="wf-dur-b",
            owner_id="alice",
            provider="gemini",
            model_name="gemini-3.5-flash-lite",
            estimated_tokens=190,
            reservation_id="dur-res-2",
        )
    store2.close()

    # Tampering persisted SQLite budget row fails closed!
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE workflow_budgets SET tokens_used = -5 WHERE workflow_id = 'wf-dur-b'")
    conn.commit()
    conn.close()

    store3 = WorkflowStore(db_path)
    mgr3 = TokenBudgetManager(workflow_store=store3)
    with pytest.raises(ModelBudgetStateError):
        mgr3.get_snapshot(workflow_id="wf-dur-b", owner_id="alice")
    store3.close()


def test_invalid_persisted_checkpoint_budget_snapshot_fails_closed() -> None:
    bad_snapshots = [
        "not-a-dict",
        {"workflow_id": "wf-1", "tokens_used": -1},
        {
            "workflow_id": "wf-1",
            "max_tokens_per_workflow": 100,
            "max_calls_per_workflow": 2,
            "tokens_used": 90,
            "tokens_reserved": 20,
            "tokens_remaining": 0,
            "model_calls_used": 1,
            "estimated_tokens_total": 90,
            "reported_tokens_total": 0,
        },
        {
            "workflow_id": "wf-1",
            "max_tokens_per_workflow": 100,
            "max_calls_per_workflow": 2,
            "tokens_used": 50,
            "tokens_reserved": 0,
            "tokens_remaining": 99,  # inconsistent!
            "model_calls_used": 1,
            "estimated_tokens_total": 50,
            "reported_tokens_total": 0,
        },
        {
            "workflow_id": "wf-1",
            "max_tokens_per_workflow": 100,
            "max_calls_per_workflow": 2,
            "tokens_used": True,  # bool rejected!
            "tokens_reserved": 0,
            "tokens_remaining": 100,
            "model_calls_used": 0,
            "estimated_tokens_total": 0,
            "reported_tokens_total": 0,
        },
    ]
    for bad in bad_snapshots:
        with pytest.raises(ModelBudgetStateError):
            validate_budget_snapshot(bad)


def test_concurrent_durable_reservations_never_exceed_budget(tmp_path: Path) -> None:
    store = WorkflowStore(tmp_path / "conc_budget.sqlite")
    store.create_workflow(workflow_id="wf-conc-b", owner_id="alice", run_id="r1")
    mgr = TokenBudgetManager(
        max_tokens_per_request=50,
        max_tokens_per_workflow=100,
        max_calls_per_workflow=5,
        workflow_store=store,
    )

    def _attempt(idx: int) -> bool:
        try:
            r = mgr.reserve(
                workflow_id="wf-conc-b",
                owner_id="alice",
                provider="gemini",
                model_name="gemini-3.5-flash-lite",
                estimated_tokens=50,
                reservation_id=f"c-{idx}",
            )
            mgr.settle(r, usage=None)
            return True
        except ModelBudgetExceededError:
            return False

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_attempt, range(6)))

    assert sum(1 for ok in results if ok) == 2
    snap = mgr.get_snapshot(workflow_id="wf-conc-b", owner_id="alice")
    assert snap is not None
    assert snap.tokens_used == 100
    assert snap.tokens_remaining == 0
    assert snap.model_calls_used == 2
    store.close()
