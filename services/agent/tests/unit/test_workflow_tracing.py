"""Unit tests for strict allowlisted, redacted, fail-soft execution tracing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
import uuid

import httpx
from pydantic import SecretStr
import pytest

from app.bank_client.client import BankApiClient
from app.config import AgentSettings
from app.llm import MockScenario, MockToolSelectionModel
from app.persistence import WorkflowStore
from app.tools import ToolExecutor, build_banking_tool_registry
from app.tracing import TraceEvent, TraceStore
from app.workflow import AgentWorkflow, WorkflowRequest
from tests.conftest import TEST_BANK_API_TOKEN, make_account_payload


def test_trace_events_record_lifecycle_and_never_leak_prompts_tokens_or_responses(
    tmp_path: Path,
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        acct = make_account_payload(sample_account_id)
        acct["account_number"] = "SECRET-ACCT-999999"
        return httpx.Response(200, json=[acct])

    secret_prompt = f"List accounts SECRET_PROMPT_TEXT {TEST_BANK_API_TOKEN}"
    store = WorkflowStore(tmp_path / "cp.sqlite")
    trace_store = TraceStore(tmp_path / "traces.sqlite")
    llm = MockToolSelectionModel(
        [MockScenario(scenario_id="list_accounts", tool_name="list_accounts", arguments={"limit": 10})]
    )
    caplog.set_level(logging.INFO)
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        reg = build_banking_tool_registry(client)
        ex = ToolExecutor(reg, redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),))
        wf = AgentWorkflow(
            llm_model=llm,
            tool_registry=reg,
            tool_executor=ex,
            workflow_store=store,
            trace_store=trace_store,
            pause_on_review=True,
            redacted_secrets=(SecretStr(TEST_BANK_API_TOKEN),),
        )
        res = wf.run(
            WorkflowRequest(workflow_id="wf-trace-1", user_request=secret_prompt, scenario_id="list_accounts"),
            owner_id="alice",
        )

    assert res.status == "completed"
    events = trace_store.list_events("wf-trace-1", limit=50)
    event_types = [ev.event_type for ev in events]
    assert "workflow_started" in event_types
    assert "planning_completed" in event_types
    assert "tool_execution_started" in event_types
    assert "tool_execution_succeeded" in event_types
    assert "checkpoint_saved" in event_types
    assert "workflow_completed" in event_types

    for ev in events:
        datetime.fromisoformat(ev.timestamp)
        dumped = ev.model_dump_json()
        assert TEST_BANK_API_TOKEN not in dumped
        assert "SECRET_PROMPT_TEXT" not in dumped
        assert "SECRET-ACCT-999999" not in dumped

    assert TEST_BANK_API_TOKEN not in caplog.text
    assert "SECRET_PROMPT_TEXT" not in caplog.text
    assert "SECRET-ACCT-999999" not in caplog.text

    trace_store.close()
    store.close()


def test_trace_sanitization_size_limit_retention_and_fail_soft_on_closed_store(
    tmp_path: Path,
) -> None:
    store = TraceStore(tmp_path / "t.sqlite", max_event_bytes=512, retention_hours=24, max_events=5)
    ev = TraceEvent(
        workflow_id="wf-san",
        run_id="run-san",
        node_name="Bad-Node!",
        event_type="tool_execution_failed",
        tool_name=f"bearer_{TEST_BANK_API_TOKEN}",
        execution_status="failed",
        error_category="bank_auth_failed",
    )
    assert ev.tool_name == "redacted_tool"
    assert ev.node_name == "unknown_node"
    assert ev.error_category == "BANK_AUTH_FAILED"
    assert store.record(ev) is True

    # Old event pruned by retention.
    old_ts = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    old_ev = TraceEvent(
        workflow_id="wf-old",
        run_id="r-old",
        timestamp=old_ts,
        event_type="workflow_started",
        execution_status="started",
    )
    assert store.record(old_ev) is True
    assert store.prune() == 1
    assert store.list_events("wf-old") == []

    # Oversized event rejected safely.
    tiny = TraceStore(tmp_path / "tiny.sqlite", max_event_bytes=128)
    assert tiny.record(ev) is False
    assert tiny.write_failure_count == 1
    tiny.close()

    # Closed store fails soft (never raises and breaks workflow correctness).
    store.close()
    assert store.record(ev) is False
    assert store.write_failure_count == 1


def test_trace_records_sanitized_provider_model_and_retries_and_upgrades_old_schema(
    tmp_path: Path,
) -> None:
    import sqlite3

    # Simulate an existing Stage 5D traces.sqlite lacking provider/model_name columns.
    legacy_path = tmp_path / "legacy_traces.sqlite"
    conn = sqlite3.connect(str(legacy_path))
    conn.execute(
        """
        CREATE TABLE trace_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            workflow_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            node_name TEXT,
            event_type TEXT NOT NULL,
            tool_name TEXT,
            execution_status TEXT NOT NULL,
            duration_ms REAL,
            error_category TEXT,
            retry_count INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.commit()
    conn.close()

    fake_aiza = "AI" + "zaSyFakeKeyPatternForTraceTest0123456"
    store = TraceStore(legacy_path)
    try:
        good_ev = TraceEvent(
            workflow_id="wf-gem",
            run_id="run-gem",
            node_name="plan",
            event_type="planning_completed",
            execution_status="failed",
            duration_ms=42.5,
            error_category="MODEL_RATE_LIMITED",
            retry_count=2,
            provider="gemini",
            model_name="gemini-3.5-flash-lite",
        )
        bad_ev = TraceEvent(
            workflow_id="wf-gem",
            run_id="run-gem-2",
            node_name="plan",
            event_type="planning_completed",
            execution_status="failed",
            provider=f"api_key_{fake_aiza}",
            model_name=fake_aiza,
        )
        assert store.record(good_ev) is True
        assert store.record(bad_ev) is True
        assert bad_ev.provider == "redacted_provider"
        assert bad_ev.model_name == "redacted_model"

        events = store.list_events("wf-gem", limit=10)
        assert len(events) == 2
        assert events[0].provider == "gemini"
        assert events[0].model_name == "gemini-3.5-flash-lite"
        assert events[0].retry_count == 2
        assert events[1].provider == "redacted_provider"
        assert events[1].model_name == "redacted_model"
        assert fake_aiza not in events[1].model_dump_json()
    finally:
        store.close()
