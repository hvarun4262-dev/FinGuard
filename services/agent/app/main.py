"""FastAPI entrypoint for the FinGuard Agent Service (Stage 5A-5D).

Validates Agent configuration, initializes the restricted Bank API client with
the scoped ``BANK_API_TOKEN``, builds the sealed banking ``ToolRegistry`` and
``ToolExecutor``, initializes Agent-owned SQLite checkpoint/trace stores and
opaque caller authentication, compiles the durable LangGraph ``AgentWorkflow``,
exposes minimal workflow endpoints, and shuts down all resources cleanly.

Never exposes approval, execution, raw checkpoint, or unrestricted tool routes.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, ConfigDict, Field

from app.auth import CallerAuthVerifier, resolve_caller_principal
from app.bank_client.client import BankApiClient
from app.config import AgentSettings, get_settings
from app.llm import ModelRouter, ToolSelectionModel, build_routed_llm_model
from app.persistence import (
    CheckpointStorageError,
    ConcurrentResumeError,
    CorruptCheckpointError,
    InvalidStatusTransitionError,
    WorkflowAlreadyExistsError,
    WorkflowExpiredError,
    WorkflowNotFoundError,
    WorkflowStore,
)
from app.tools import ToolExecutor, build_banking_tool_registry
from app.tracing import TraceEvent, TraceStore
from app.workflow import (
    AgentWorkflow,
    WorkflowLimits,
    WorkflowResponse,
    WorkflowResumeRequest,
    WorkflowStatusSummary,
)

logger = logging.getLogger(__name__)

_UPSTREAM_BAD_GATEWAY_CODES: frozenset[str] = frozenset(
    {
        "BANK_AUTH_FAILED",
        "BANK_ACCESS_DENIED",
        "BANK_CONNECTION_FAILED",
        "BANK_SERVICE_UNAVAILABLE",
        "BANK_INVALID_RESPONSE",
        "MODEL_AUTH_FAILED",
        "MODEL_ACCESS_DENIED",
        "MODEL_CONNECTION_FAILED",
        "MODEL_UNAVAILABLE",
        "MODEL_CONFIGURATION_ERROR",
        "UNSUPPORTED_MODEL",
        "MODEL_REQUEST_REJECTED",
        "PROPOSAL_OUTCOME_UNCERTAIN",
    }
)


class HealthResponse(BaseModel):
    """Minimal liveness response without credentials or upstream URLs."""

    status: str
    service: str
    timestamp: datetime


class WorkflowRunHttpRequest(BaseModel):
    """Strict HTTP request body for initiating a Stage 5C/5D LangGraph workflow."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )

    user_request: str
    request_id: str | None = Field(default=None, max_length=64)
    workflow_id: str | None = Field(default=None, max_length=64)
    scenario_id: str | None = Field(default=None, max_length=128)
    scenario_plan: tuple[str, ...] = Field(default=(), max_length=20)
    pause_before_proposal: bool = False


class WorkflowTraceListResponse(BaseModel):
    """Minimal owner-scoped execution trace response."""

    workflow_id: str
    events: list[TraceEvent]


def _http_status_and_headers_for_response(
    result: WorkflowResponse,
) -> tuple[int, dict[str, str]]:
    if result.status == "invalid_request":
        return 422, {}
    should_check_upstream = result.status == "failed" or result.pause_reason == "bank_status_check_failed"
    if should_check_upstream and result.errors:
        for err in reversed(result.errors):
            if err.code in {
                "BANK_RATE_LIMITED",
                "MODEL_RATE_LIMITED",
                "MODEL_QUOTA_EXHAUSTED",
                "MODEL_BUDGET_EXCEEDED",
            }:
                headers: dict[str, str] = {}
                if err.retry_after_seconds is not None:
                    headers["Retry-After"] = str(err.retry_after_seconds)
                return 429, headers
            if err.code == "MODEL_BUDGET_STATE_INVALID":
                return 503, {}
            if err.code in {"BANK_REQUEST_TIMEOUT", "MODEL_TIMEOUT"}:
                return 504, {}
            if err.code in _UPSTREAM_BAD_GATEWAY_CODES:
                return 502, {}
    return 200, {}


def _persistence_error_response(exc: Exception) -> JSONResponse:
    if isinstance(exc, WorkflowNotFoundError):
        return JSONResponse(status_code=404, content={"detail": "Workflow not found."})
    if isinstance(exc, WorkflowExpiredError):
        return JSONResponse(
            status_code=410,
            content={"detail": exc.message, "code": exc.code},
        )
    if isinstance(
        exc,
        (WorkflowAlreadyExistsError, InvalidStatusTransitionError, ConcurrentResumeError),
    ):
        return JSONResponse(
            status_code=409,
            content={"detail": exc.message, "code": exc.code},
        )
    if isinstance(exc, (CorruptCheckpointError, CheckpointStorageError)):
        return JSONResponse(
            status_code=503,
            content={"detail": exc.message, "code": exc.code},
        )
    return JSONResponse(
        status_code=500,
        content={"detail": "Agent workflow failed due to an unexpected internal error."},
    )


def create_app(
    settings: AgentSettings | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    llm_model: ToolSelectionModel | None = None,
) -> FastAPI:
    """Create and configure the isolated Stage 5A-5D Agent Service FastAPI app.

    Run via ``uvicorn app.main:create_app --factory`` so configuration is
    validated fail-closed at startup while module imports stay side-effect free.
    """
    active_settings = settings if settings is not None else get_settings()

    @asynccontextmanager
    async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
        redacted_secrets = tuple(
            secret
            for secret in (active_settings.bank_api_token, active_settings.gemini_api_key)
            if secret is not None
        )
        client = BankApiClient(active_settings, transport=transport)
        tool_registry = build_banking_tool_registry(client)
        tool_executor = ToolExecutor(
            tool_registry,
            redacted_secrets=redacted_secrets,
        )
        caller_auth = CallerAuthVerifier(
            active_settings.caller_auth_principals,
            allow_unauthenticated_dev=active_settings.allow_unauthenticated_local_dev,
            forbidden_tokens=redacted_secrets,
        )
        workflow_store = WorkflowStore(
            active_settings.resolve_checkpoint_db_path(),
            workflow_ttl_hours=active_settings.workflow_ttl_hours,
            checkpoint_retention_hours=active_settings.checkpoint_retention_hours,
            max_checkpoint_records=active_settings.max_checkpoint_records,
            resume_lease_seconds=active_settings.resume_lease_seconds,
            busy_timeout_seconds=active_settings.sqlite_busy_timeout_seconds,
            redacted_secrets=redacted_secrets,
        )
        trace_store = TraceStore(
            active_settings.resolve_trace_db_path(),
            max_event_bytes=active_settings.max_trace_event_bytes,
            retention_hours=active_settings.trace_retention_hours,
            max_events=active_settings.max_trace_events,
            busy_timeout_seconds=active_settings.sqlite_busy_timeout_seconds,
        )
        # Lightweight startup retention pruning (never removes active or leased workflows).
        try:
            workflow_store.run_retention_cleanup()
        except Exception as exc:
            logger.warning(
                "Startup checkpoint retention cleanup failed safely.",
                extra={"error_type": type(exc).__name__},
            )
        trace_store.prune()

        owns_llm = llm_model is None
        active_llm: ToolSelectionModel = (
            llm_model
            if llm_model is not None
            else build_routed_llm_model(active_settings, workflow_store=workflow_store)
        )
        llm_router = active_llm if isinstance(active_llm, ModelRouter) else None
        exposed_provider_model = (
            llm_router.primary_model if llm_router is not None else active_llm
        )
        limits = WorkflowLimits(
            max_request_length=active_settings.max_request_length,
            max_iterations=active_settings.max_workflow_iterations,
            max_tool_calls=active_settings.max_tool_calls,
        )
        workflow = AgentWorkflow(
            llm_model=active_llm,
            tool_registry=tool_registry,
            tool_executor=tool_executor,
            limits=limits,
            redacted_secrets=redacted_secrets,
            workflow_store=workflow_store,
            trace_store=trace_store,
            pause_on_review=True,
        )
        application.state.bank_client = client
        application.state.tool_registry = tool_registry
        application.state.tool_executor = tool_executor
        application.state.caller_auth = caller_auth
        application.state.workflow_store = workflow_store
        application.state.trace_store = trace_store
        application.state.llm_model = exposed_provider_model
        application.state.llm_router = llm_router
        application.state.response_cache = llm_router.cache if llm_router is not None else None
        application.state.budget_manager = llm_router.budget_manager if llm_router is not None else None
        application.state.workflow = workflow
        try:
            yield
        finally:
            if owns_llm:
                close_llm = getattr(active_llm, "close", None)
                if callable(close_llm):
                    try:
                        close_llm()
                    except Exception:
                        pass
            trace_store.close()
            workflow_store.close()
            client.close()
            application.state.bank_client = None
            application.state.tool_registry = None
            application.state.tool_executor = None
            application.state.caller_auth = None
            application.state.workflow_store = None
            application.state.trace_store = None
            application.state.llm_model = None
            application.state.llm_router = None
            application.state.response_cache = None
            application.state.budget_manager = None
            application.state.workflow = None

    application = FastAPI(
        title=active_settings.service_name,
        version=active_settings.service_version,
        debug=active_settings.debug,
        lifespan=_lifespan,
    )
    application.state.settings = active_settings
    application.state.bank_client = None
    application.state.tool_registry = None
    application.state.tool_executor = None
    application.state.caller_auth = None
    application.state.workflow_store = None
    application.state.trace_store = None
    application.state.llm_model = None
    application.state.llm_router = None
    application.state.response_cache = None
    application.state.budget_manager = None
    application.state.workflow = None

    @application.get("/health", response_model=HealthResponse, tags=["health"])
    def read_health(request: Request) -> HealthResponse:
        cfg: AgentSettings = request.app.state.settings
        return HealthResponse(
            status="ok",
            service=cfg.service_name,
            timestamp=datetime.now(timezone.utc),
        )

    @application.post(
        "/api/v1/workflow/run",
        response_model=WorkflowResponse,
        tags=["workflow"],
    )
    def run_workflow(
        payload: WorkflowRunHttpRequest,
        request: Request,
    ) -> JSONResponse:
        workflow: AgentWorkflow | None = request.app.state.workflow
        if workflow is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Agent workflow is not initialized."},
            )
        caller = resolve_caller_principal(request)
        try:
            result = workflow.run(payload.model_dump(), owner_id=caller.principal_id)
        except (
            WorkflowAlreadyExistsError,
            CheckpointStorageError,
            CorruptCheckpointError,
            InvalidStatusTransitionError,
        ) as exc:
            return _persistence_error_response(exc)
        except Exception as exc:
            logger.error(
                "Unhandled exception during workflow execution.",
                extra={"error_type": type(exc).__name__},
            )
            return JSONResponse(
                status_code=500,
                content={"detail": "Agent workflow failed due to an unexpected internal error."},
            )
        status_code, headers = _http_status_and_headers_for_response(result)
        return JSONResponse(
            status_code=status_code,
            content=result.model_dump(mode="json"),
            headers=headers,
        )

    @application.get(
        "/api/v1/workflows/{workflow_id}",
        response_model=WorkflowStatusSummary,
        tags=["workflow"],
    )
    def get_workflow_status(
        workflow_id: str,
        request: Request,
    ) -> JSONResponse:
        workflow: AgentWorkflow | None = request.app.state.workflow
        if workflow is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Agent workflow is not initialized."},
            )
        caller = resolve_caller_principal(request)
        try:
            summary = workflow.get_status(
                workflow_id=workflow_id,
                owner_id=caller.principal_id,
            )
        except (
            WorkflowNotFoundError,
            CheckpointStorageError,
            CorruptCheckpointError,
        ) as exc:
            return _persistence_error_response(exc)
        except Exception as exc:
            logger.error(
                "Unhandled exception reading workflow status.",
                extra={"error_type": type(exc).__name__},
            )
            return JSONResponse(
                status_code=500,
                content={"detail": "Failed to read workflow status."},
            )
        return JSONResponse(status_code=200, content=summary.model_dump(mode="json"))

    @application.post(
        "/api/v1/workflows/{workflow_id}/resume",
        response_model=WorkflowResponse,
        tags=["workflow"],
    )
    def resume_workflow(
        workflow_id: str,
        payload: WorkflowResumeRequest,
        request: Request,
    ) -> JSONResponse:
        workflow: AgentWorkflow | None = request.app.state.workflow
        if workflow is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Agent workflow is not initialized."},
            )
        caller = resolve_caller_principal(request)
        try:
            result = workflow.resume(
                workflow_id=workflow_id,
                owner_id=caller.principal_id,
                note=payload.note,
            )
        except (
            WorkflowNotFoundError,
            WorkflowExpiredError,
            InvalidStatusTransitionError,
            ConcurrentResumeError,
            CorruptCheckpointError,
            CheckpointStorageError,
        ) as exc:
            return _persistence_error_response(exc)
        except Exception as exc:
            logger.error(
                "Unhandled exception resuming workflow.",
                extra={"error_type": type(exc).__name__},
            )
            return JSONResponse(
                status_code=500,
                content={"detail": "Agent workflow failed due to an unexpected internal error."},
            )
        status_code, headers = _http_status_and_headers_for_response(result)
        return JSONResponse(
            status_code=status_code,
            content=result.model_dump(mode="json"),
            headers=headers,
        )

    @application.post(
        "/api/v1/workflows/{workflow_id}/cancel",
        response_model=WorkflowStatusSummary,
        tags=["workflow"],
    )
    def cancel_workflow(
        workflow_id: str,
        request: Request,
    ) -> JSONResponse:
        workflow: AgentWorkflow | None = request.app.state.workflow
        if workflow is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Agent workflow is not initialized."},
            )
        caller = resolve_caller_principal(request)
        try:
            summary = workflow.cancel(
                workflow_id=workflow_id,
                owner_id=caller.principal_id,
            )
        except (
            WorkflowNotFoundError,
            ConcurrentResumeError,
            InvalidStatusTransitionError,
            CheckpointStorageError,
            CorruptCheckpointError,
        ) as exc:
            return _persistence_error_response(exc)
        except Exception as exc:
            logger.error(
                "Unhandled exception cancelling workflow.",
                extra={"error_type": type(exc).__name__},
            )
            return JSONResponse(
                status_code=500,
                content={"detail": "Failed to cancel workflow."},
            )
        return JSONResponse(status_code=200, content=summary.model_dump(mode="json"))

    @application.get(
        "/api/v1/workflows/{workflow_id}/traces",
        response_model=WorkflowTraceListResponse,
        tags=["workflow"],
    )
    def list_workflow_traces(
        workflow_id: str,
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
    ) -> JSONResponse:
        workflow: AgentWorkflow | None = request.app.state.workflow
        trace_store: TraceStore | None = request.app.state.trace_store
        if workflow is None or trace_store is None:
            return JSONResponse(
                status_code=503,
                content={"detail": "Agent workflow is not initialized."},
            )
        caller = resolve_caller_principal(request)
        try:
            # Verify ownership before returning any trace events (non-enumerating 404).
            workflow.get_status(workflow_id=workflow_id, owner_id=caller.principal_id)
        except (
            WorkflowNotFoundError,
            CheckpointStorageError,
            CorruptCheckpointError,
        ) as exc:
            return _persistence_error_response(exc)
        events = trace_store.list_events(workflow_id, limit=limit)
        body = WorkflowTraceListResponse(workflow_id=workflow_id, events=events)
        return JSONResponse(status_code=200, content=body.model_dump(mode="json"))

    return application
