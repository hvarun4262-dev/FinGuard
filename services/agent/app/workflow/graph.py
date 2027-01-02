"""LangGraph ``StateGraph`` assembly and Stage 5C/5D workflow runner.

Supports two compatible modes:
1. Stateless Stage 5C mode (``checkpointer=None``):
   ``handle_proposal -> generate_response -> END`` (zero persistence).
2. Durable Stage 5D mode (``checkpointer`` + ``workflow_store`` attached):
   - Compiles the graph with the official LangGraph ``SqliteSaver``.
   - Pauses durably via ``interrupt()`` at ``await_human_review`` when a
     proposal awaits human review, hits an uncertain outcome, or explicitly
     requests ``pause_before_proposal``.
   - Resumes via ``Command(resume=...)`` after ownership, expiry, transition,
     and atomic CAS concurrency checks.
   - Reconciles Scenario C/D ``dispatching``/``uncertain`` states read-only
     via ``list_payments`` without ever re-submitting ``propose_payment``.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, Literal
import uuid

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command
from pydantic import SecretStr

from app.llm import ToolSelectionModel
from app.persistence.errors import (
    CheckpointStorageError,
    CorruptCheckpointError,
)
from app.persistence.lifecycle import validate_workflow_id
from app.tools import ToolExecutor, ToolRegistry
from app.tracing import TraceEvent, TraceStore
from app.workflow.models import (
    ProposalOutcome,
    WorkflowError,
    WorkflowLimits,
    WorkflowRequest,
    WorkflowResponse,
    WorkflowStatusSummary,
)
from app.workflow.nodes import WorkflowNodes
from app.workflow.state import AgentWorkflowState

if TYPE_CHECKING:
    from app.persistence.store import WorkflowRecord, WorkflowStore


def _route_after_request_processing(
    state: AgentWorkflowState,
) -> Literal["plan", "generate_response"]:
    if state.get("request_valid", False):
        return "plan"
    return "generate_response"


def _route_after_planning(
    state: AgentWorkflowState,
) -> Literal["execute_tool", "evaluate_results", "generate_response"]:
    status = state.get("status", "failed")
    if status in {"failed", "invalid_request", "proposal_blocked", "max_iterations_reached"}:
        return "generate_response"
    plan = state.get("current_plan")
    if plan is None or plan.action_type == "blocked":
        return "generate_response"
    if plan.action_type == "final_message":
        return "evaluate_results"
    if plan.produces_financial_proposal:
        return "evaluate_results"
    return "execute_tool"


def _route_after_tool_execution(
    state: AgentWorkflowState,
) -> Literal["evaluate_results", "generate_response"]:
    if state.get("status") == "running":
        return "evaluate_results"
    return "generate_response"


def _make_evaluation_router(
    *,
    durable_pause_enabled: bool,
):
    def _route_after_evaluation(
        state: AgentWorkflowState,
    ) -> Literal["plan", "handle_proposal", "await_human_review", "generate_response"]:
        evaluation = state.get("evaluation")
        if evaluation is None:
            return "generate_response"
        if evaluation.outcome == "need_more_info":
            return "plan"
        if evaluation.outcome == "paused_for_decision" and durable_pause_enabled:
            return "await_human_review"
        if evaluation.outcome == "ready_for_proposal":
            return "handle_proposal"
        return "generate_response"

    return _route_after_evaluation


def _make_proposal_router(
    *,
    durable_pause_enabled: bool,
):
    def _route_after_proposal(
        state: AgentWorkflowState,
    ) -> Literal["await_human_review", "generate_response"]:
        if (
            durable_pause_enabled
            and state.get("pause_on_review", False)
            and state.get("status") in {"awaiting_human_review", "paused"}
        ):
            return "await_human_review"
        return "generate_response"

    return _route_after_proposal


def _route_after_human_review_resume(
    state: AgentWorkflowState,
) -> Literal["handle_proposal", "check_payment_status"]:
    # If paused prior to proposal dispatch, proceed once resumed.
    if (
        state.get("proposal_state", "none") == "none"
        and state.get("pending_proposal_plan") is not None
    ):
        return "handle_proposal"
    return "check_payment_status"


def _route_after_status_check(
    state: AgentWorkflowState,
) -> Literal["await_human_review", "generate_response"]:
    if state.get("status") in {"awaiting_human_review", "paused"} and state.get("resume_eligible", False):
        return "await_human_review"
    return "generate_response"


def _extract_workflow_id_hint(raw_request: Any) -> str:
    candidate: object = None
    if isinstance(raw_request, WorkflowRequest):
        candidate = raw_request.workflow_id or raw_request.request_id
    elif isinstance(raw_request, dict):
        candidate = raw_request.get("workflow_id") or raw_request.get("request_id")
    validated = validate_workflow_id(candidate)
    return validated if validated is not None else str(uuid.uuid4())


def _record_to_status_summary(record: WorkflowRecord) -> WorkflowStatusSummary:
    return WorkflowStatusSummary(
        workflow_id=record.workflow_id,
        status=record.status,  # type: ignore[arg-type]
        proposal_state=record.proposal_state,
        bank_status=record.proposal_bank_status,
        payment_id=record.proposal_payment_id,
        payment_reference=record.proposal_payment_reference,
        pause_reason=record.pause_reason,
        resume_eligible=record.resume_eligible,
        last_completed_operation=record.last_completed_operation,
        error_category=record.error_category,
        created_at=record.created_at,
        updated_at=record.updated_at,
        expires_at=record.expires_at,
    )


def build_agent_workflow_graph(
    *,
    llm_model: ToolSelectionModel,
    tool_registry: ToolRegistry,
    tool_executor: ToolExecutor,
    limits: WorkflowLimits | None = None,
    redacted_secrets: Iterable[SecretStr] = (),
    checkpointer: Any = None,
    workflow_store: WorkflowStore | None = None,
    trace_store: TraceStore | None = None,
    pause_on_review: bool = False,
) -> tuple[Any, WorkflowNodes, WorkflowLimits]:
    """Compile the Stage 5C/5D LangGraph ``StateGraph`` (optionally durable)."""
    if not isinstance(llm_model, ToolSelectionModel):
        raise TypeError("llm_model must implement the ToolSelectionModel protocol.")
    if not isinstance(tool_registry, ToolRegistry):
        raise TypeError("tool_registry must be a ToolRegistry instance.")
    if not isinstance(tool_executor, ToolExecutor):
        raise TypeError("tool_executor must be a ToolExecutor instance.")

    active_limits = limits if limits is not None else WorkflowLimits()
    durable_pause_enabled = checkpointer is not None and pause_on_review
    nodes = WorkflowNodes(
        llm_model=llm_model,
        tool_registry=tool_registry,
        tool_executor=tool_executor,
        limits=active_limits,
        redacted_secrets=redacted_secrets,
        workflow_store=workflow_store,
        trace_store=trace_store,
        pause_on_review=durable_pause_enabled,
        strip_prompt_in_checkpoint=checkpointer is not None,
    )

    graph = StateGraph(AgentWorkflowState)
    graph.add_node("process_request", nodes.process_request)
    graph.add_node("plan", nodes.plan)
    graph.add_node("execute_tool", nodes.execute_tool)
    graph.add_node("evaluate_results", nodes.evaluate_results)
    graph.add_node("handle_proposal", nodes.handle_proposal)
    graph.add_node("generate_response", nodes.generate_response)

    graph.add_edge(START, "process_request")
    graph.add_conditional_edges(
        "process_request",
        _route_after_request_processing,
        {
            "plan": "plan",
            "generate_response": "generate_response",
        },
    )
    graph.add_conditional_edges(
        "plan",
        _route_after_planning,
        {
            "execute_tool": "execute_tool",
            "evaluate_results": "evaluate_results",
            "generate_response": "generate_response",
        },
    )
    graph.add_conditional_edges(
        "execute_tool",
        _route_after_tool_execution,
        {
            "evaluate_results": "evaluate_results",
            "generate_response": "generate_response",
        },
    )

    if durable_pause_enabled:
        graph.add_node("await_human_review", nodes.await_human_review)
        graph.add_node("check_payment_status", nodes.check_payment_status)
        graph.add_conditional_edges(
            "evaluate_results",
            _make_evaluation_router(durable_pause_enabled=True),
            {
                "plan": "plan",
                "handle_proposal": "handle_proposal",
                "await_human_review": "await_human_review",
                "generate_response": "generate_response",
            },
        )
        graph.add_conditional_edges(
            "handle_proposal",
            _make_proposal_router(durable_pause_enabled=True),
            {
                "await_human_review": "await_human_review",
                "generate_response": "generate_response",
            },
        )
        graph.add_conditional_edges(
            "await_human_review",
            _route_after_human_review_resume,
            {
                "handle_proposal": "handle_proposal",
                "check_payment_status": "check_payment_status",
            },
        )
        graph.add_conditional_edges(
            "check_payment_status",
            _route_after_status_check,
            {
                "await_human_review": "await_human_review",
                "generate_response": "generate_response",
            },
        )
    else:
        graph.add_conditional_edges(
            "evaluate_results",
            _make_evaluation_router(durable_pause_enabled=False),
            {
                "plan": "plan",
                "handle_proposal": "handle_proposal",
                "await_human_review": "generate_response",
                "generate_response": "generate_response",
            },
        )
        graph.add_edge("handle_proposal", "generate_response")

    graph.add_edge("generate_response", END)

    compiled = (
        graph.compile(checkpointer=checkpointer)
        if checkpointer is not None
        else graph.compile()
    )
    return compiled, nodes, active_limits


class AgentWorkflow:
    """Runner wrapping the compiled Stage 5C/5D LangGraph ``StateGraph``."""

    def __init__(
        self,
        *,
        llm_model: ToolSelectionModel,
        tool_registry: ToolRegistry,
        tool_executor: ToolExecutor,
        limits: WorkflowLimits | None = None,
        redacted_secrets: Iterable[SecretStr] = (),
        workflow_store: WorkflowStore | None = None,
        trace_store: TraceStore | None = None,
        pause_on_review: bool = False,
    ) -> None:
        checkpointer = workflow_store.checkpointer if workflow_store is not None else None
        effective_pause = bool(pause_on_review and workflow_store is not None)
        compiled, nodes, active_limits = build_agent_workflow_graph(
            llm_model=llm_model,
            tool_registry=tool_registry,
            tool_executor=tool_executor,
            limits=limits,
            redacted_secrets=redacted_secrets,
            checkpointer=checkpointer,
            workflow_store=workflow_store,
            trace_store=trace_store,
            pause_on_review=effective_pause,
        )
        self._graph = compiled
        self._nodes = nodes
        self._limits = active_limits
        self._workflow_store = workflow_store
        self._trace_store = trace_store
        self._pause_on_review = effective_pause

    @property
    def limits(self) -> WorkflowLimits:
        return self._limits

    @property
    def nodes(self) -> WorkflowNodes:
        return self._nodes

    def _trace(
        self,
        *,
        workflow_id: str,
        run_id: str,
        event_type: str,
        execution_status: str,
        node_name: str | None = None,
        error_category: str | None = None,
    ) -> None:
        if self._trace_store is None:
            return
        try:
            self._trace_store.record(
                TraceEvent(
                    workflow_id=workflow_id,
                    run_id=run_id,
                    node_name=node_name,
                    event_type=event_type,  # type: ignore[arg-type]
                    execution_status=execution_status,  # type: ignore[arg-type]
                    error_category=error_category,
                )
            )
        except Exception:
            pass

    def _attach_record_metadata(
        self,
        response: WorkflowResponse,
        record: WorkflowRecord,
    ) -> WorkflowResponse:
        return response.model_copy(
            update={
                "workflow_id": record.workflow_id,
                "pause_reason": record.pause_reason,
                "resume_eligible": record.resume_eligible,
                "last_completed_operation": record.last_completed_operation or response.last_completed_operation,
                "created_at": record.created_at,
                "updated_at": record.updated_at,
                "expires_at": record.expires_at,
            }
        )

    def _build_response_from_state(self, state: AgentWorkflowState) -> WorkflowResponse:
        existing = state.get("final_response")
        if isinstance(existing, WorkflowResponse):
            return existing
        return self._nodes.generate_response(state)["final_response"]

    def run(
        self,
        raw_request: Any,
        *,
        owner_id: str = "local-dev-default",
    ) -> WorkflowResponse:
        """Execute one bounded workflow run (optionally checkpointed and pausable)."""
        run_id = str(uuid.uuid4())
        if self._workflow_store is None:
            try:
                final_state = self._graph.invoke(
                    {"raw_input": raw_request, "owner_id": owner_id, "run_id": run_id},
                    config={"recursion_limit": self._limits.recursion_limit},
                )
                response = final_state.get("final_response")
                if isinstance(response, WorkflowResponse):
                    return response
                fallback_state: AgentWorkflowState = {
                    **final_state,
                    "status": "failed",
                    "errors": (
                        *final_state.get("errors", ()),
                        WorkflowError(
                            code="INVALID_WORKFLOW_STATE",
                            message="Workflow terminated without producing a final response.",
                            stage="response_generation",
                        ),
                    ),
                }
                return self._nodes.generate_response(fallback_state)["final_response"]
            finally:
                self._nodes.clear_transient_prompt(run_id)

        workflow_id = _extract_workflow_id_hint(raw_request)
        # Reject reusing an existing workflow_id (prevents re-executing completed workflows!).
        self._workflow_store.create_workflow(
            workflow_id=workflow_id,
            owner_id=owner_id,
            run_id=run_id,
        )
        invoke_config = {
            "configurable": {"thread_id": workflow_id},
            "recursion_limit": self._limits.recursion_limit,
        }
        try:
            final_state = self._graph.invoke(
                {
                    "raw_input": raw_request,
                    "workflow_id": workflow_id,
                    "owner_id": owner_id,
                    "run_id": run_id,
                    "pause_on_review": self._pause_on_review,
                },
                config=invoke_config,
            )
            interrupted = "__interrupt__" in final_state
            response = self._build_response_from_state(final_state)
            if interrupted:
                persisted_status = final_state.get("status", "awaiting_human_review")
                if persisted_status not in {"paused", "awaiting_human_review"}:
                    persisted_status = "awaiting_human_review"
                record = self._workflow_store.finalize_run_state(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    status=persisted_status,
                    pause_reason=final_state.get("pause_reason") or "awaiting_human_review",
                    resume_eligible=True,
                    last_completed_operation=final_state.get("last_completed_operation"),
                    error_category=final_state.get("last_error_category"),
                )
                self._trace(
                    workflow_id=workflow_id,
                    run_id=run_id,
                    event_type="checkpoint_saved",
                    execution_status="saved",
                    node_name="await_human_review",
                )
                self._trace(
                    workflow_id=workflow_id,
                    run_id=run_id,
                    event_type="workflow_paused",
                    execution_status="paused",
                    node_name="await_human_review",
                    error_category=final_state.get("last_error_category"),
                )
                return self._attach_record_metadata(response, record)

            final_status = response.status
            err_category = response.errors[-1].code if response.errors else final_state.get("last_error_category")
            record = self._workflow_store.finalize_run_state(
                workflow_id=workflow_id,
                owner_id=owner_id,
                status=final_status,
                pause_reason=None,
                resume_eligible=False,
                last_completed_operation=final_state.get("last_completed_operation"),
                error_category=err_category,
            )
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="checkpoint_saved",
                execution_status="saved",
                node_name="generate_response",
            )
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="workflow_completed" if final_status == "completed" else "workflow_failed",
                execution_status="completed" if final_status == "completed" else "failed",
                node_name="generate_response",
                error_category=err_category if final_status != "completed" else None,
            )
            return self._attach_record_metadata(response, record)
        except Exception as exc:
            err_code = getattr(exc, "code", "CHECKPOINT_STORAGE_ERROR")
            try:
                self._workflow_store.finalize_run_state(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    status="failed",
                    pause_reason=None,
                    resume_eligible=False,
                    error_category=err_code,
                )
            except Exception:
                pass
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="workflow_failed",
                execution_status="failed",
                error_category=err_code,
            )
            raise
        finally:
            self._nodes.clear_transient_prompt(run_id)

    def resume(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        note: str | None = None,
    ) -> WorkflowResponse:
        """Safely resume a paused workflow after auth, expiry, and CAS lease checks."""
        if self._workflow_store is None:
            raise CheckpointStorageError("Durable checkpoint store is not configured.")

        run_id = str(uuid.uuid4())
        # Atomic ownership + expiry + transition + concurrency lease acquisition.
        record = self._workflow_store.acquire_resume_lease(
            workflow_id=workflow_id,
            owner_id=owner_id,
            run_id=run_id,
        )
        invoke_config = {
            "configurable": {"thread_id": workflow_id},
            "recursion_limit": self._limits.recursion_limit,
        }
        try:
            if record.proposal_state in {"dispatching", "uncertain"}:
                raw_channel_values: dict[str, Any] = {}
                has_parked_interrupt = False
                try:
                    ckpt_tuple = self._workflow_store.verify_checkpoint_tuple(workflow_id)
                    raw_channel_values = (
                        ckpt_tuple.checkpoint.get("channel_values", {})
                        if hasattr(ckpt_tuple, "checkpoint") and isinstance(ckpt_tuple.checkpoint, dict)
                        else {}
                    )
                    pending_writes = getattr(ckpt_tuple, "pending_writes", None) or ()
                    has_parked_interrupt = any(
                        isinstance(item, tuple) and len(item) >= 2 and item[1] == "__interrupt__"
                        for item in pending_writes
                    ) or bool(getattr(ckpt_tuple, "checkpoint", {}).get("pending_sends"))
                except CorruptCheckpointError as exc:
                    if "missing" not in exc.message.lower():
                        raise
            else:
                ckpt_tuple = self._workflow_store.verify_checkpoint_tuple(workflow_id)
                raw_channel_values = (
                    ckpt_tuple.checkpoint.get("channel_values", {})
                    if hasattr(ckpt_tuple, "checkpoint") and isinstance(ckpt_tuple.checkpoint, dict)
                    else {}
                )
                pending_writes = getattr(ckpt_tuple, "pending_writes", None) or ()
                has_parked_interrupt = any(
                    isinstance(item, tuple) and len(item) >= 2 and item[1] == "__interrupt__"
                    for item in pending_writes
                ) or bool(getattr(ckpt_tuple, "checkpoint", {}).get("pending_sends"))

            # Scenario C/D recovery: if durable metadata shows dispatching/uncertain
            # without a clean interrupt boundary, reconcile strictly read-only via
            # list_payments rather than ever re-executing propose_payment.
            if record.proposal_state in {"dispatching", "uncertain"} and not has_parked_interrupt:
                recovery_state: AgentWorkflowState = {
                    **raw_channel_values,
                    "workflow_id": workflow_id,
                    "owner_id": owner_id,
                    "run_id": run_id,
                    "proposal_state": record.proposal_state,
                    "proposal_idempotency_key": record.proposal_idempotency_key,
                    "proposal_payment_id": record.proposal_payment_id,
                    "proposal_invoice_id": record.proposal_invoice_id,
                    "proposal_beneficiary_id": record.proposal_beneficiary_id,
                    "proposal_source_account_id": record.proposal_source_account_id,
                    "proposal_outcome": ProposalOutcome(
                        status="uncertain",
                        attempted=True,
                        idempotency_key=record.proposal_idempotency_key,
                        outcome_certainty="uncertain",
                    ),
                }
                check_updates = self._nodes.check_payment_status(recovery_state)
                merged_state: AgentWorkflowState = {**recovery_state, **check_updates}
                response = self._build_response_from_state(merged_state)
                still_paused = merged_state.get("status") in {"awaiting_human_review", "paused"} and bool(
                    merged_state.get("resume_eligible", False)
                )
                updated_record = self._workflow_store.finalize_run_state(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    status=merged_state.get("status", "paused"),
                    pause_reason=merged_state.get("pause_reason"),
                    resume_eligible=still_paused,
                    last_completed_operation=merged_state.get("last_completed_operation"),
                    error_category=merged_state.get("last_error_category"),
                )
                if merged_state.get("proposal_state") == "created":
                    self._workflow_store.update_proposal_outcome(
                        workflow_id=workflow_id,
                        owner_id=owner_id,
                        proposal_state="created",
                        payment_id=merged_state.get("proposal_payment_id"),
                        payment_reference=merged_state.get("proposal_payment_reference"),
                        bank_status=merged_state.get("proposal_bank_status"),
                    )
                self._trace(
                    workflow_id=workflow_id,
                    run_id=run_id,
                    event_type="workflow_paused" if still_paused else "workflow_completed",
                    execution_status="paused" if still_paused else "completed",
                    node_name="check_payment_status",
                    error_category=merged_state.get("last_error_category"),
                )
                return self._attach_record_metadata(response, updated_record)

            # Standard LangGraph Command(resume=...) continuation.
            safe_resume_payload = {"note": note[:255] if isinstance(note, str) else None}
            result_state = self._graph.invoke(
                Command(resume=safe_resume_payload),
                config=invoke_config,
            )
            interrupted = "__interrupt__" in result_state
            response = self._build_response_from_state(result_state)
            if interrupted:
                persisted_status = result_state.get("status", "awaiting_human_review")
                if persisted_status not in {"paused", "awaiting_human_review"}:
                    persisted_status = "awaiting_human_review"
                updated_record = self._workflow_store.finalize_run_state(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    status=persisted_status,
                    pause_reason=result_state.get("pause_reason") or "awaiting_human_review",
                    resume_eligible=True,
                    last_completed_operation=result_state.get("last_completed_operation"),
                    error_category=result_state.get("last_error_category"),
                )
                self._trace(
                    workflow_id=workflow_id,
                    run_id=run_id,
                    event_type="checkpoint_saved",
                    execution_status="saved",
                    node_name="await_human_review",
                )
                self._trace(
                    workflow_id=workflow_id,
                    run_id=run_id,
                    event_type="workflow_paused",
                    execution_status="paused",
                    node_name="await_human_review",
                    error_category=result_state.get("last_error_category"),
                )
                return self._attach_record_metadata(response, updated_record)

            final_status = response.status
            err_category = response.errors[-1].code if response.errors else result_state.get("last_error_category")
            updated_record = self._workflow_store.finalize_run_state(
                workflow_id=workflow_id,
                owner_id=owner_id,
                status=final_status,
                pause_reason=None,
                resume_eligible=False,
                last_completed_operation=result_state.get("last_completed_operation"),
                error_category=err_category,
            )
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="checkpoint_saved",
                execution_status="saved",
                node_name="generate_response",
            )
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="workflow_completed" if final_status == "completed" else "workflow_failed",
                execution_status="completed" if final_status == "completed" else "failed",
                node_name="generate_response",
                error_category=err_category if final_status != "completed" else None,
            )
            return self._attach_record_metadata(response, updated_record)
        except CorruptCheckpointError:
            try:
                self._workflow_store.finalize_run_state(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    status="failed",
                    pause_reason="corrupt_checkpoint",
                    resume_eligible=False,
                    error_category="CORRUPT_CHECKPOINT",
                )
            except Exception:
                pass
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="workflow_failed",
                execution_status="failed",
                error_category="CORRUPT_CHECKPOINT",
            )
            raise
        except Exception as exc:
            err_code = getattr(exc, "code", "CHECKPOINT_STORAGE_ERROR")
            try:
                self._workflow_store.finalize_run_state(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    status="paused",
                    pause_reason="resume_error",
                    resume_eligible=True,
                    error_category=err_code,
                )
            except Exception:
                pass
            self._trace(
                workflow_id=workflow_id,
                run_id=run_id,
                event_type="workflow_failed",
                execution_status="failed",
                error_category=err_code,
            )
            raise
        finally:
            self._nodes.clear_transient_prompt(run_id)
            self._workflow_store.release_resume_lock(workflow_id)

    def get_status(self, *, workflow_id: str, owner_id: str) -> WorkflowStatusSummary:
        """Return minimal owner-scoped workflow status without exposing checkpoint blobs."""
        if self._workflow_store is None:
            raise CheckpointStorageError("Durable checkpoint store is not configured.")
        record = self._workflow_store.get_workflow_for_owner(
            workflow_id=workflow_id,
            owner_id=owner_id,
        )
        return _record_to_status_summary(record)

    def cancel(self, *, workflow_id: str, owner_id: str) -> WorkflowStatusSummary:
        """Cancel an Agent workflow tracking record (does not cancel Bank payments)."""
        if self._workflow_store is None:
            raise CheckpointStorageError("Durable checkpoint store is not configured.")
        record = self._workflow_store.cancel_workflow(
            workflow_id=workflow_id,
            owner_id=owner_id,
        )
        self._trace(
            workflow_id=workflow_id,
            run_id=str(uuid.uuid4()),
            event_type="workflow_cancelled",
            execution_status="cancelled",
        )
        return _record_to_status_summary(record)
