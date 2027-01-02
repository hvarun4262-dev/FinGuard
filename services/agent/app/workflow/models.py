"""Typed Pydantic v2 models for the Stage 5C/5D LangGraph Agent workflow.

All models enforce ``extra="forbid"``, ``frozen=True``, and
``hide_input_in_errors=True`` so untrusted inputs and internal secrets never
leak through validation errors or unexpected fields.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.failures import OutcomeCertainty
from app.tools import FieldValidationIssue, ToolExecutionResult

WorkflowStage = Literal[
    "request_processing",
    "planning",
    "tool_execution",
    "result_evaluation",
    "proposal_handling",
    "human_review",
    "status_check",
    "persistence",
    "response_generation",
]

WorkflowStatus = Literal[
    "created",
    "initialized",
    "running",
    "paused",
    "awaiting_human_review",
    "completed",
    "insufficient_information",
    "proposal_blocked",
    "max_iterations_reached",
    "invalid_request",
    "failed",
    "cancelled",
    "expired",
]

ProposalStatus = Literal[
    "not_applicable",
    "blocked",
    "submitted",
    "awaiting_review",
    "rejected",
    "bank_approved",
    "bank_executed",
    "bank_reversed",
    "existing_record_returned",
    "uncertain",
    "failed",
]

ResponseCategory = Literal[
    "information_retrieved",
    "proposal_submitted",
    "proposal_awaiting_review",
    "proposal_rejected",
    "operation_failed",
]

EvaluationOutcome = Literal[
    "sufficient",
    "need_more_info",
    "ready_for_proposal",
    "paused_for_decision",
    "insufficient_info",
    "proposal_blocked",
    "max_iterations_reached",
    "terminate_error",
]


class _StrictWorkflowModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )


class WorkflowLimits(_StrictWorkflowModel):
    """Explicit execution bounds preventing runaway requests or tool loops."""

    max_request_length: int = Field(default=4000, ge=1, le=16000)
    max_iterations: int = Field(default=5, ge=1, le=20)
    max_tool_calls: int = Field(default=5, ge=1, le=20)

    @field_validator("max_request_length", "max_iterations", "max_tool_calls", mode="before")
    @classmethod
    def _reject_bool_limits(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Workflow limit values must be integers, not booleans.")
        return value

    @property
    def recursion_limit(self) -> int:
        """Outer LangGraph recursion guard kept above the domain iteration limit."""
        return max(25, (self.max_iterations * 5) + 10)


class WorkflowRequest(_StrictWorkflowModel):
    """Validated HTTP/caller input contract for initiating a workflow run."""

    user_request: str
    request_id: str | None = Field(default=None, min_length=1, max_length=64)
    workflow_id: str | None = Field(default=None, min_length=1, max_length=64)
    scenario_id: str | None = Field(default=None, min_length=1, max_length=128)
    scenario_plan: tuple[str, ...] = Field(default=(), max_length=20)
    pause_before_proposal: bool = False


class WorkflowResumeRequest(_StrictWorkflowModel):
    """Strict minimal input for resuming a paused workflow (cannot alter state/ownership)."""

    note: str | None = Field(default=None, max_length=255)


class WorkflowError(_StrictWorkflowModel):
    """Structured, sanitized workflow error preserving Stage 5A/5B error taxonomy."""

    code: str = Field(min_length=1, max_length=64)
    message: str
    stage: WorkflowStage
    tool_name: str | None = None
    status_code: int | None = None
    outcome_certainty: OutcomeCertainty = "definite"
    retryable: bool = False
    idempotency_key: str | None = None
    retry_after_seconds: int | None = None
    cause_code: str | None = None
    details: tuple[FieldValidationIssue, ...] = ()


class PlannedAction(_StrictWorkflowModel):
    """Structured result emitted by Node B (Planning) for a single iteration."""

    iteration: int = Field(ge=1)
    action_type: Literal["tool_call", "final_message", "blocked"]
    tool_name: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    read_only: bool | None = None
    produces_financial_proposal: bool = False
    assistant_message: str | None = None
    is_simulated: bool | None = None
    provider: str | None = Field(default=None, max_length=64)
    model_name: str | None = Field(default=None, max_length=128)
    scenario_id: str | None = Field(default=None, max_length=128)
    validation_error_code: str | None = None
    validation_error_message: str | None = None


class ToolCallRecord(_StrictWorkflowModel):
    """Immutable audit record of one execution dispatched via ``ToolExecutor``."""

    step: int = Field(ge=1)
    tool_name: str
    read_only: bool
    produces_financial_proposal: bool = False
    result: ToolExecutionResult


class EvaluationDecision(_StrictWorkflowModel):
    """Deterministic assessment produced by Node D (Result Evaluation)."""

    outcome: EvaluationOutcome
    reason: str
    missing_information: tuple[str, ...] = ()
    inconsistencies: tuple[str, ...] = ()
    collected_entity_counts: dict[str, int] = Field(default_factory=dict)


class ProposalOutcome(_StrictWorkflowModel):
    """Accurate payment-proposal outcome distinguishing submission from approval/execution."""

    status: ProposalStatus = "not_applicable"
    attempted: bool = False
    bank_status: str | None = None
    payment_id: str | None = None
    payment_reference: str | None = None
    idempotency_key: str | None = None
    outcome_certainty: OutcomeCertainty = "definite"
    message: str = "No payment proposal was requested or submitted."
    bank_response: dict[str, Any] | None = None
    error_code: str | None = None
    cause_code: str | None = None


class WorkflowStatusSummary(_StrictWorkflowModel):
    """Minimal owner-scoped status projection (never exposes raw checkpoints or prompts)."""

    workflow_id: str
    status: WorkflowStatus
    proposal_state: str = "none"
    bank_status: str | None = None
    payment_id: str | None = None
    payment_reference: str | None = None
    pause_reason: str | None = None
    resume_eligible: bool = False
    last_completed_operation: str | None = None
    error_category: str | None = None
    created_at: str
    updated_at: str
    expires_at: str | None = None


class WorkflowResponse(_StrictWorkflowModel):
    """Structured final or paused output emitted by Node F (Response Generation)."""

    request_id: str
    workflow_id: str | None = None
    status: WorkflowStatus
    response_category: ResponseCategory
    summary: str
    is_simulated: bool | None = None
    provider: str | None = None
    retrieved_information: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    tools_used: tuple[str, ...] = ()
    tool_call_count: int = Field(default=0, ge=0)
    iterations_completed: int = Field(default=0, ge=0)
    proposal_outcome: ProposalOutcome
    missing_information: tuple[str, ...] = ()
    inconsistencies: tuple[str, ...] = ()
    errors: tuple[WorkflowError, ...] = ()
    requires_human_action: bool = False
    assistant_message: str | None = None
    pause_reason: str | None = None
    resume_eligible: bool = False
    last_completed_operation: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    expires_at: str | None = None
