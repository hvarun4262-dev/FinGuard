"""Stage 5C/5D LangGraph Agent workflow package.

Keeps package initialization lightweight so importing ``app.workflow.models``
(for example from ``app.persistence.serializer``) does not eagerly import
``app.workflow.graph`` or ``app.workflow.nodes``. Graph and node exports remain
available via ``from app.workflow import ...`` through PEP 562 ``__getattr__``.
"""

from typing import TYPE_CHECKING

from app.workflow.intent import (
    ProposalEvidenceCheck,
    compute_proposal_fingerprint,
    generate_application_idempotency_key,
    has_explicit_proposal_intent,
    validate_proposal_against_collected_data,
)
from app.workflow.models import (
    EvaluationDecision,
    PlannedAction,
    ProposalOutcome,
    ProposalStatus,
    ResponseCategory,
    ToolCallRecord,
    WorkflowError,
    WorkflowLimits,
    WorkflowRequest,
    WorkflowResponse,
    WorkflowResumeRequest,
    WorkflowStage,
    WorkflowStatus,
    WorkflowStatusSummary,
)
from app.workflow.state import AgentWorkflowState

if TYPE_CHECKING:
    from app.workflow.graph import AgentWorkflow, build_agent_workflow_graph
    from app.workflow.nodes import WorkflowNodes

__all__ = [
    "AgentWorkflow",
    "AgentWorkflowState",
    "EvaluationDecision",
    "PlannedAction",
    "ProposalEvidenceCheck",
    "ProposalOutcome",
    "ProposalStatus",
    "ResponseCategory",
    "ToolCallRecord",
    "WorkflowError",
    "WorkflowLimits",
    "WorkflowNodes",
    "WorkflowRequest",
    "WorkflowResponse",
    "WorkflowResumeRequest",
    "WorkflowStage",
    "WorkflowStatus",
    "WorkflowStatusSummary",
    "build_agent_workflow_graph",
    "compute_proposal_fingerprint",
    "generate_application_idempotency_key",
    "has_explicit_proposal_intent",
    "validate_proposal_against_collected_data",
]


def __getattr__(name: str) -> object:
    if name in {"AgentWorkflow", "build_agent_workflow_graph"}:
        from app.workflow import graph

        return getattr(graph, name)
    if name == "WorkflowNodes":
        from app.workflow.nodes import WorkflowNodes

        return WorkflowNodes
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
