"""Strongly typed LangGraph workflow state for the FinGuard Agent Service.

Contains only data required for bounded graph execution and safe pause/resume.
Never stores Bank API bearer tokens, database credentials, approval signing
keys, raw authentication headers, or HTTP client handles.
"""

from __future__ import annotations

from typing import Any, TypedDict

from app.workflow.models import (
    EvaluationDecision,
    PlannedAction,
    ProposalOutcome,
    ToolCallRecord,
    WorkflowError,
    WorkflowResponse,
    WorkflowStatus,
)


class AgentWorkflowState(TypedDict, total=False):
    """Explicit state passed between LangGraph nodes in Stage 5C/5D."""

    # Request and durable workflow identity
    request_id: str
    workflow_id: str
    owner_id: str
    run_id: str
    raw_input: Any
    user_request: str
    scenario_id: str | None
    scenario_plan: tuple[str, ...]
    request_valid: bool
    explicit_proposal_intent: bool
    pause_before_proposal: bool
    pause_on_review: bool

    # Explicit bounded-execution counters
    iteration_count: int
    tool_call_count: int
    max_iterations: int
    max_tool_calls: int

    # Planning and tool execution state
    current_plan: PlannedAction | None
    pending_proposal_plan: PlannedAction | None
    plan_history: tuple[PlannedAction, ...]
    tool_results: tuple[ToolCallRecord, ...]

    # Retrieved read-only banking records keyed by entity UUID
    collected_accounts: dict[str, dict[str, Any]]
    collected_invoices: dict[str, dict[str, Any]]
    collected_beneficiaries: dict[str, dict[str, Any]]
    collected_payments: dict[str, dict[str, Any]]
    entity_conflicts: tuple[str, ...]

    # Evaluation, pause/resume, and proposal-safety state
    evaluation: EvaluationDecision | None
    proposal_attempted: bool
    proposal_fingerprints: tuple[str, ...]
    proposal_state: str
    proposal_payment_id: str | None
    proposal_payment_reference: str | None
    proposal_bank_status: str | None
    proposal_idempotency_key: str | None
    proposal_invoice_id: str | None
    proposal_beneficiary_id: str | None
    proposal_source_account_id: str | None
    proposal_outcome: ProposalOutcome
    pause_reason: str | None
    resume_eligible: bool
    last_completed_operation: str | None
    last_error_category: str | None

    # Model provenance, budget mirror, sanitized errors, and terminal output
    is_simulated: bool | None
    provider: str | None
    budget_snapshot: dict[str, Any] | None
    last_assistant_message: str | None
    errors: tuple[WorkflowError, ...]
    status: WorkflowStatus
    final_response: WorkflowResponse | None
