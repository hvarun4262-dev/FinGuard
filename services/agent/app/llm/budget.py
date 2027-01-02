"""Deterministic Token Budget Manager with optional durable SQLite accounting.

Uses a lightweight, zero-dependency conservative input-token estimator (never
installs a heavyweight tokenizer or local model) and clearly distinguishes
estimated usage from provider-reported usage.

Supports:
- Stateless in-memory mode (bounded ``OrderedDict`` for Stage 5C / unit tests).
- Durable Stage 5D/5F mode backed by ``WorkflowStore`` SQLite tables
  (``workflow_budgets`` + ``budget_ledger``) inside ``BEGIN IMMEDIATE``
  transactions so call counts, reserved tokens, and consumed tokens survive
  pause/resume and container restarts and resist duplicate/concurrent updates.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
import json
import math
import threading
from typing import Any
import uuid

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.llm.base import (
    ModelBudgetExceededError,
    ModelBudgetStateError,
    ProviderTokenUsage,
    ToolSelectionRequest,
)
from app.persistence.errors import PersistenceError

_MAX_IN_MEMORY_WORKFLOWS = 1024
_ESTIMATE_CHARS_PER_TOKEN = 4.0
_PER_MESSAGE_OVERHEAD_TOKENS = 4


class WorkflowBudgetSnapshot(BaseModel):
    """Minimized, validated token-budget accounting snapshot (zero prompts/secrets)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
    )

    workflow_id: str = Field(min_length=1, max_length=64)
    max_tokens_per_workflow: int = Field(ge=1)
    max_calls_per_workflow: int = Field(ge=1)
    tokens_used: int = Field(ge=0)
    tokens_reserved: int = Field(ge=0)
    tokens_remaining: int = Field(ge=0)
    model_calls_used: int = Field(ge=0)
    estimated_tokens_total: int = Field(ge=0)
    reported_tokens_total: int = Field(ge=0)
    last_provider: str | None = Field(default=None, max_length=64)
    last_model_name: str | None = Field(default=None, max_length=128)

    @field_validator(
        "max_tokens_per_workflow",
        "max_calls_per_workflow",
        "tokens_used",
        "tokens_reserved",
        "tokens_remaining",
        "model_calls_used",
        "estimated_tokens_total",
        "reported_tokens_total",
        mode="before",
    )
    @classmethod
    def _reject_bool_ints(cls, value: object) -> object:
        if isinstance(value, bool) or type(value) is not int:
            raise ValueError("Budget field must be an exact integer.")
        return value

    @model_validator(mode="after")
    def _validate_invariants(self) -> "WorkflowBudgetSnapshot":
        if self.tokens_used > self.max_tokens_per_workflow:
            raise ValueError("tokens_used exceeds max_tokens_per_workflow.")
        if self.tokens_used + self.tokens_reserved > self.max_tokens_per_workflow:
            raise ValueError("tokens_used + tokens_reserved exceeds max_tokens_per_workflow.")
        if self.model_calls_used > self.max_calls_per_workflow:
            raise ValueError("model_calls_used exceeds max_calls_per_workflow.")
        expected_remaining = max(
            0,
            self.max_tokens_per_workflow - self.tokens_used - self.tokens_reserved,
        )
        if self.tokens_remaining != expected_remaining:
            raise ValueError("tokens_remaining is inconsistent with used/reserved totals.")
        return self


@dataclass(frozen=True, slots=True)
class BudgetReservation:
    """Immutable write-ahead reservation handle settled after a provider call."""

    reservation_id: str
    workflow_id: str
    owner_id: str
    provider: str
    model_name: str | None
    estimated_tokens: int
    already_existed: bool
    snapshot: WorkflowBudgetSnapshot


def estimate_input_tokens(
    request: ToolSelectionRequest,
    *,
    multiplier: float = 1.25,
) -> int:
    """Return a conservative estimated input-token count for ``request``.

    Approximation only (~4 chars/token plus framing overhead scaled by
    ``multiplier``); never claimed to be an exact provider tokenizer count.
    """
    if not isinstance(request, ToolSelectionRequest):
        raise TypeError("request must be a ToolSelectionRequest instance.")
    if isinstance(multiplier, bool) or not isinstance(multiplier, (int, float)):
        raise ValueError("multiplier must be a finite number >= 1.0.")
    mult = float(multiplier)
    if not math.isfinite(mult) or mult < 1.0 or mult > 5.0:
        raise ValueError("multiplier must be finite and within [1.0, 5.0].")

    total_chars = len(request.scenario_id or "")
    for msg in request.messages:
        total_chars += len(msg.content)
        total_chars += len(msg.tool_name or "")
    if request.available_tools:
        serialized_tools = json.dumps(
            [tool.model_dump(mode="json") for tool in request.available_tools],
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        total_chars += len(serialized_tools)

    overhead = _PER_MESSAGE_OVERHEAD_TOKENS * max(1, len(request.messages))
    raw_estimate = math.ceil((total_chars / _ESTIMATE_CHARS_PER_TOKEN) + overhead)
    return max(1, math.ceil(raw_estimate * mult))


def validate_budget_snapshot(raw: object) -> WorkflowBudgetSnapshot:
    """Strictly validate a persisted budget snapshot dictionary; fail closed."""
    if not isinstance(raw, Mapping):
        raise ModelBudgetStateError("Persisted budget state must be a mapping/object.")
    try:
        return WorkflowBudgetSnapshot.model_validate(dict(raw))
    except ValidationError:
        raise ModelBudgetStateError(
            "Persisted token-budget state failed integrity validation."
        ) from None


def _snapshot_from_row(data: Mapping[str, Any]) -> WorkflowBudgetSnapshot:
    max_tokens = data.get("max_tokens_per_workflow")
    tokens_used = data.get("tokens_used")
    tokens_reserved = data.get("tokens_reserved")
    if (
        type(max_tokens) is int
        and type(tokens_used) is int
        and type(tokens_reserved) is int
    ):
        remaining = max(0, max_tokens - tokens_used - tokens_reserved)
    else:
        raise ModelBudgetStateError("Persisted token-budget row contains invalid integer types.")
    return validate_budget_snapshot(
        {
            "workflow_id": data.get("workflow_id"),
            "max_tokens_per_workflow": max_tokens,
            "max_calls_per_workflow": data.get("max_calls_per_workflow"),
            "tokens_used": tokens_used,
            "tokens_reserved": tokens_reserved,
            "tokens_remaining": remaining,
            "model_calls_used": data.get("model_calls_used"),
            "estimated_tokens_total": data.get("estimated_tokens_total"),
            "reported_tokens_total": data.get("reported_tokens_total"),
            "last_provider": data.get("last_provider"),
            "last_model_name": data.get("last_model_name"),
        }
    )


class _InMemoryBudgetState:
    __slots__ = (
        "owner_id",
        "max_tokens_per_workflow",
        "max_calls_per_workflow",
        "tokens_used",
        "tokens_reserved",
        "model_calls_used",
        "estimated_tokens_total",
        "reported_tokens_total",
        "last_provider",
        "last_model_name",
    )

    def __init__(
        self,
        *,
        owner_id: str,
        max_tokens_per_workflow: int,
        max_calls_per_workflow: int,
    ) -> None:
        self.owner_id = owner_id
        self.max_tokens_per_workflow = max_tokens_per_workflow
        self.max_calls_per_workflow = max_calls_per_workflow
        self.tokens_used = 0
        self.tokens_reserved = 0
        self.model_calls_used = 0
        self.estimated_tokens_total = 0
        self.reported_tokens_total = 0
        self.last_provider: str | None = None
        self.last_model_name: str | None = None

    def snapshot(self, workflow_id: str) -> WorkflowBudgetSnapshot:
        remaining = max(
            0,
            self.max_tokens_per_workflow - self.tokens_used - self.tokens_reserved,
        )
        return WorkflowBudgetSnapshot(
            workflow_id=workflow_id,
            max_tokens_per_workflow=self.max_tokens_per_workflow,
            max_calls_per_workflow=self.max_calls_per_workflow,
            tokens_used=self.tokens_used,
            tokens_reserved=self.tokens_reserved,
            tokens_remaining=remaining,
            model_calls_used=self.model_calls_used,
            estimated_tokens_total=self.estimated_tokens_total,
            reported_tokens_total=self.reported_tokens_total,
            last_provider=self.last_provider,
            last_model_name=self.last_model_name,
        )


class _InMemoryReservation:
    __slots__ = ("workflow_id", "owner_id", "estimated_tokens", "state")

    def __init__(self, workflow_id: str, owner_id: str, estimated_tokens: int) -> None:
        self.workflow_id = workflow_id
        self.owner_id = owner_id
        self.estimated_tokens = estimated_tokens
        self.state = "reserved"


class TokenBudgetManager:
    """Enforces per-request, per-workflow, and call-count budgets deterministically."""

    def __init__(
        self,
        *,
        max_tokens_per_request: int = 8192,
        max_tokens_per_workflow: int = 32_768,
        max_calls_per_workflow: int = 5,
        estimate_multiplier: float = 1.25,
        workflow_store: Any = None,
        max_in_memory_workflows: int = _MAX_IN_MEMORY_WORKFLOWS,
    ) -> None:
        for label, value in (
            ("max_tokens_per_request", max_tokens_per_request),
            ("max_tokens_per_workflow", max_tokens_per_workflow),
            ("max_calls_per_workflow", max_calls_per_workflow),
            ("max_in_memory_workflows", max_in_memory_workflows),
        ):
            if isinstance(value, bool) or type(value) is not int or value < 1:
                raise ValueError(f"{label} must be a positive integer.")
        if max_tokens_per_request > max_tokens_per_workflow:
            raise ValueError(
                "max_tokens_per_request must not exceed max_tokens_per_workflow."
            )
        if isinstance(estimate_multiplier, bool) or not isinstance(
            estimate_multiplier, (int, float)
        ):
            raise ValueError("estimate_multiplier must be numeric.")
        mult = float(estimate_multiplier)
        if not math.isfinite(mult) or mult < 1.0 or mult > 5.0:
            raise ValueError("estimate_multiplier must be finite and within [1.0, 5.0].")

        self._max_tokens_per_request = max_tokens_per_request
        self._max_tokens_per_workflow = max_tokens_per_workflow
        self._max_calls_per_workflow = max_calls_per_workflow
        self._estimate_multiplier = mult
        self._workflow_store = workflow_store
        self._max_in_memory_workflows = max_in_memory_workflows
        self._lock = threading.Lock()
        self._states: OrderedDict[str, _InMemoryBudgetState] = OrderedDict()
        self._reservations: OrderedDict[str, _InMemoryReservation] = OrderedDict()

    def __repr__(self) -> str:
        return (
            f"TokenBudgetManager(max_tokens_per_request={self._max_tokens_per_request!r}, "
            f"max_tokens_per_workflow={self._max_tokens_per_workflow!r}, "
            f"max_calls_per_workflow={self._max_calls_per_workflow!r}, "
            f"durable={self._workflow_store is not None!r})"
        )

    @property
    def max_tokens_per_request(self) -> int:
        return self._max_tokens_per_request

    @property
    def max_tokens_per_workflow(self) -> int:
        return self._max_tokens_per_workflow

    @property
    def max_calls_per_workflow(self) -> int:
        return self._max_calls_per_workflow

    @property
    def estimate_multiplier(self) -> float:
        return self._estimate_multiplier

    def estimate_tokens(self, request: ToolSelectionRequest) -> int:
        return estimate_input_tokens(request, multiplier=self._estimate_multiplier)

    def get_snapshot(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        persisted_snapshot: Mapping[str, Any] | None = None,
    ) -> WorkflowBudgetSnapshot | None:
        """Return validated current budget snapshot for ``workflow_id`` if tracked."""
        checkpoint_snap = (
            validate_budget_snapshot(persisted_snapshot)
            if persisted_snapshot is not None
            else None
        )
        if checkpoint_snap is not None and checkpoint_snap.workflow_id != workflow_id:
            raise ModelBudgetStateError(
                "Persisted budget snapshot workflow_id does not match active workflow."
            )

        if self._workflow_store is not None:
            try:
                raw = self._workflow_store.get_llm_budget_snapshot(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                )
            except PersistenceError as exc:
                raise ModelBudgetStateError(exc.message) from None
            if raw is None:
                if checkpoint_snap is not None:
                    raise ModelBudgetStateError(
                        "Checkpoint reports prior token usage missing from durable budget store."
                    )
                return None
            db_snap = _snapshot_from_row(raw)
            if checkpoint_snap is not None and (
                checkpoint_snap.tokens_used > db_snap.tokens_used + db_snap.tokens_reserved
                or checkpoint_snap.model_calls_used > db_snap.model_calls_used
            ):
                raise ModelBudgetStateError(
                    "Durable token-budget state regressed relative to checkpoint snapshot."
                )
            return db_snap

        with self._lock:
            state = self._states.get(workflow_id)
            if state is None:
                return checkpoint_snap
            if state.owner_id != owner_id:
                raise ModelBudgetStateError(
                    "Budget state owner does not match requesting caller."
                )
            return state.snapshot(workflow_id)

    def reserve(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        provider: str,
        model_name: str | None,
        estimated_tokens: int,
        reservation_id: str | None = None,
        persisted_snapshot: Mapping[str, Any] | None = None,
    ) -> BudgetReservation:
        """Validate limits and atomically record a write-ahead budget reservation."""
        if isinstance(estimated_tokens, bool) or type(estimated_tokens) is not int or estimated_tokens < 1:
            raise ModelBudgetStateError("Estimated token count must be a positive integer.")

        checkpoint_snap = (
            validate_budget_snapshot(persisted_snapshot)
            if persisted_snapshot is not None
            else None
        )
        if checkpoint_snap is not None and checkpoint_snap.workflow_id != workflow_id:
            raise ModelBudgetStateError(
                "Persisted budget snapshot workflow_id does not match active workflow."
            )

        if estimated_tokens > self._max_tokens_per_request:
            raise ModelBudgetExceededError(
                f"Estimated request tokens ({estimated_tokens}) exceed per-request limit "
                f"({self._max_tokens_per_request}).",
                provider=provider,
                model_name=model_name,
            )

        res_id = reservation_id or f"{workflow_id}:{uuid.uuid4().hex}"

        if self._workflow_store is not None:
            try:
                result = self._workflow_store.reserve_llm_budget(
                    reservation_id=res_id,
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    provider=provider,
                    model_name=model_name,
                    estimated_tokens=estimated_tokens,
                    max_tokens_per_request=self._max_tokens_per_request,
                    max_tokens_per_workflow=self._max_tokens_per_workflow,
                    max_calls_per_workflow=self._max_calls_per_workflow,
                    checkpoint_tokens_used=checkpoint_snap.tokens_used if checkpoint_snap else 0,
                    checkpoint_calls_used=checkpoint_snap.model_calls_used if checkpoint_snap else 0,
                )
            except PersistenceError as exc:
                if exc.code == "MODEL_BUDGET_EXCEEDED":
                    raise ModelBudgetExceededError(
                        exc.message,
                        provider=provider,
                        model_name=model_name,
                    ) from None
                raise ModelBudgetStateError(
                    exc.message,
                    provider=provider,
                    model_name=model_name,
                ) from None
            snapshot = _snapshot_from_row(result["snapshot"])
            return BudgetReservation(
                reservation_id=res_id,
                workflow_id=workflow_id,
                owner_id=owner_id,
                provider=provider,
                model_name=model_name,
                estimated_tokens=int(result["estimated_tokens"]),
                already_existed=bool(result["already_existed"]),
                snapshot=snapshot,
            )

        with self._lock:
            existing_res = self._reservations.get(res_id)
            if existing_res is not None:
                existing_state = self._states.get(existing_res.workflow_id)
                if existing_state is None or existing_res.owner_id != owner_id:
                    raise ModelBudgetStateError("Inconsistent duplicate budget reservation.")
                return BudgetReservation(
                    reservation_id=res_id,
                    workflow_id=existing_res.workflow_id,
                    owner_id=owner_id,
                    provider=provider,
                    model_name=model_name,
                    estimated_tokens=existing_res.estimated_tokens,
                    already_existed=True,
                    snapshot=existing_state.snapshot(existing_res.workflow_id),
                )

            state = self._states.get(workflow_id)
            if state is None:
                state = _InMemoryBudgetState(
                    owner_id=owner_id,
                    max_tokens_per_workflow=self._max_tokens_per_workflow,
                    max_calls_per_workflow=self._max_calls_per_workflow,
                )
                if checkpoint_snap is not None:
                    state.max_tokens_per_workflow = min(
                        state.max_tokens_per_workflow,
                        checkpoint_snap.max_tokens_per_workflow,
                    )
                    state.max_calls_per_workflow = min(
                        state.max_calls_per_workflow,
                        checkpoint_snap.max_calls_per_workflow,
                    )
                    state.tokens_used = checkpoint_snap.tokens_used
                    state.tokens_reserved = checkpoint_snap.tokens_reserved
                    state.model_calls_used = checkpoint_snap.model_calls_used
                    state.estimated_tokens_total = checkpoint_snap.estimated_tokens_total
                    state.reported_tokens_total = checkpoint_snap.reported_tokens_total
                    state.last_provider = checkpoint_snap.last_provider
                    state.last_model_name = checkpoint_snap.last_model_name
                while len(self._states) >= self._max_in_memory_workflows:
                    self._states.popitem(last=False)
                self._states[workflow_id] = state
            else:
                if state.owner_id != owner_id:
                    raise ModelBudgetStateError(
                        "Budget state owner does not match requesting caller."
                    )
                if checkpoint_snap is not None and (
                    checkpoint_snap.tokens_used > state.tokens_used + state.tokens_reserved
                    or checkpoint_snap.model_calls_used > state.model_calls_used
                ):
                    raise ModelBudgetStateError(
                        "In-memory token-budget state regressed relative to checkpoint snapshot."
                    )
                self._states.move_to_end(workflow_id, last=True)

            effective_max_tokens = min(state.max_tokens_per_workflow, self._max_tokens_per_workflow)
            effective_max_calls = min(state.max_calls_per_workflow, self._max_calls_per_workflow)
            if state.model_calls_used + 1 > effective_max_calls:
                raise ModelBudgetExceededError(
                    f"Workflow model call limit ({effective_max_calls}) reached.",
                    provider=provider,
                    model_name=model_name,
                )
            if state.tokens_used + state.tokens_reserved + estimated_tokens > effective_max_tokens:
                remaining = max(0, effective_max_tokens - state.tokens_used - state.tokens_reserved)
                raise ModelBudgetExceededError(
                    f"Workflow token budget exceeded (estimated {estimated_tokens}, "
                    f"remaining {remaining}).",
                    provider=provider,
                    model_name=model_name,
                )

            state.max_tokens_per_workflow = effective_max_tokens
            state.max_calls_per_workflow = effective_max_calls
            state.tokens_reserved += estimated_tokens
            state.model_calls_used += 1
            state.last_provider = provider
            state.last_model_name = model_name

            while len(self._reservations) >= self._max_in_memory_workflows * 10:
                self._reservations.popitem(last=False)
            self._reservations[res_id] = _InMemoryReservation(
                workflow_id=workflow_id,
                owner_id=owner_id,
                estimated_tokens=estimated_tokens,
            )
            snapshot = state.snapshot(workflow_id)
        return BudgetReservation(
            reservation_id=res_id,
            workflow_id=workflow_id,
            owner_id=owner_id,
            provider=provider,
            model_name=model_name,
            estimated_tokens=estimated_tokens,
            already_existed=False,
            snapshot=snapshot,
        )

    def settle(
        self,
        reservation: BudgetReservation,
        *,
        usage: ProviderTokenUsage | None = None,
        ambiguous: bool = False,
    ) -> WorkflowBudgetSnapshot:
        """Idempotently settle a reservation using reported usage or conservative estimate."""
        reported_tokens = (
            usage.total_tokens
            if isinstance(usage, ProviderTokenUsage) and usage.source == "provider_reported"
            else None
        )
        usage_source = (
            "provider_reported" if reported_tokens is not None else "estimated_conservative"
        )
        final_state = "ambiguous" if (ambiguous and reported_tokens is None) else "settled"

        if self._workflow_store is not None:
            try:
                raw = self._workflow_store.settle_llm_budget(
                    reservation_id=reservation.reservation_id,
                    workflow_id=reservation.workflow_id,
                    owner_id=reservation.owner_id,
                    reported_tokens=reported_tokens,
                    usage_source=usage_source,
                    target_state=final_state,
                )
            except PersistenceError as exc:
                raise ModelBudgetStateError(
                    exc.message,
                    provider=reservation.provider,
                    model_name=reservation.model_name,
                ) from None
            return _snapshot_from_row(raw)

        with self._lock:
            mem_res = self._reservations.get(reservation.reservation_id)
            state = self._states.get(reservation.workflow_id)
            if mem_res is None or state is None:
                raise ModelBudgetStateError("Cannot settle missing budget reservation.")
            if mem_res.state != "reserved":
                return state.snapshot(reservation.workflow_id)

            charge = reported_tokens if reported_tokens is not None else mem_res.estimated_tokens
            if charge < 0:
                raise ModelBudgetStateError("Reported token usage cannot be negative.")
            state.tokens_reserved = max(0, state.tokens_reserved - mem_res.estimated_tokens)
            # Clamp consumed tokens at max_tokens_per_workflow so remaining is never negative.
            state.tokens_used = min(
                state.max_tokens_per_workflow,
                state.tokens_used + charge,
            )
            if reported_tokens is not None:
                state.reported_tokens_total += reported_tokens
            else:
                state.estimated_tokens_total += mem_res.estimated_tokens
            mem_res.state = final_state
            return state.snapshot(reservation.workflow_id)
