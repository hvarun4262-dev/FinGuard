"""Deterministic Model Router coordinating Cache and Token Budget Manager.

Sits cleanly behind the existing ``ToolSelectionModel`` protocol so LangGraph
nodes, ``ToolRegistry``, ``ToolExecutor``, and ``BankApiClient`` require zero
structural rewrites.

Execution order (§7):
1. Validate request shape.
2. Resolve configured provider and model deterministically (fail closed if
   invalid, unconfigured, or fallback requested).
3. Determine cache eligibility (fail-closed bypass for dynamic/financial data).
4. Check bounded in-memory Response Cache; on hit, return validated copy with
   zero provider call and zero budget consumption.
5. On miss or bypass, reserve budget atomically before calling provider.
6. Call selected provider and validate via ``parse_tool_selection_response()``.
7. Settle budget idempotently (provider-reported usage or conservative estimate;
   ambiguous failures keep conservative charge and never refund).
8. Cache ONLY explicitly eligible, validated, non-financial responses.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import logging
import threading
import time
from typing import Any
import uuid

from pydantic import SecretStr

from app.llm.base import (
    ModelAdapterError,
    ModelBudgetExceededError,
    ModelBudgetStateError,
    ModelConfigurationError,
    ProviderTokenUsage,
    ToolSelectionModel,
    ToolSelectionRequest,
    ToolSelectionResponse,
    parse_tool_selection_response,
)
from app.llm.budget import TokenBudgetManager, WorkflowBudgetSnapshot
from app.llm.cache import (
    CacheBypassReason,
    ResponseCache,
    build_cache_key,
    evaluate_cache_eligibility,
)

logger = logging.getLogger(__name__)

_ALLOWED_PROVIDER_KEYS: frozenset[str] = frozenset({"mock", "gemini"})


@dataclass(frozen=True, slots=True)
class RoutingCallMetadata:
    """Safe, metadata-only summary of one routed planning step for tracing."""

    provider: str | None
    model_name: str | None
    cache_status: str | None = None
    cache_bypass_reason: str | None = None
    estimated_tokens: int | None = None
    reported_tokens: int | None = None
    budget_remaining: int | None = None
    model_call_count: int | None = None
    retry_count: int = 0
    duration_ms: float | None = None
    usage_source: str | None = None
    error_category: str | None = None
    budget_snapshot: WorkflowBudgetSnapshot | None = None


def _resolve_provider_labels(
    provider_key: str,
    model: ToolSelectionModel,
) -> tuple[str, str]:
    raw_provider = getattr(model, "provider_name", None)
    if isinstance(raw_provider, str) and raw_provider.strip():
        provider_label = raw_provider.strip()
    elif provider_key == "mock":
        provider_label = "mock_deterministic"
    else:
        provider_label = provider_key

    raw_model = getattr(model, "model_name", None)
    if isinstance(raw_model, str) and raw_model.strip():
        model_label = raw_model.strip()
    elif provider_key == "mock":
        model_label = "mock-deterministic-v1"
    else:
        model_label = f"{provider_key}-configured"
    return provider_label, model_label


class ModelRouter:
    """Deterministic configuration-driven router implementing ``ToolSelectionModel``."""

    def __init__(
        self,
        *,
        providers: Mapping[str, ToolSelectionModel],
        primary_provider: str = "mock",
        fallback_enabled: bool = False,
        cache: ResponseCache | None = None,
        budget_manager: TokenBudgetManager | None = None,
        prompt_version: str = "finguard-planner-v1",
        redacted_secrets: Iterable[SecretStr] = (),
        owns_providers: bool = False,
    ) -> None:
        if type(primary_provider) is not str:
            raise ModelConfigurationError("Primary LLM provider must be a string.")
        normalized_primary = primary_provider.strip().lower()
        if normalized_primary not in _ALLOWED_PROVIDER_KEYS:
            raise ModelConfigurationError(
                f"Unsupported primary LLM provider {normalized_primary!r}; expected 'mock' or 'gemini'."
            )
        if fallback_enabled:
            raise ModelConfigurationError(
                "Automatic fallback from Gemini to Mock or unconfigured providers is disabled."
            )

        stored: dict[str, ToolSelectionModel] = {}
        for key, provider in providers.items():
            if type(key) is not str:
                raise ModelConfigurationError("Provider registry keys must be strings.")
            norm_key = key.strip().lower()
            if norm_key not in _ALLOWED_PROVIDER_KEYS:
                raise ModelConfigurationError(
                    f"Unsupported provider key {norm_key!r}; expected 'mock' or 'gemini'."
                )
            if not isinstance(provider, ToolSelectionModel):
                raise TypeError(
                    f"Provider {norm_key!r} must implement the ToolSelectionModel protocol."
                )
            stored[norm_key] = provider

        if normalized_primary not in stored:
            raise ModelConfigurationError(
                f"Primary LLM provider {normalized_primary!r} is not configured.",
                provider=normalized_primary,
            )

        self._providers = stored
        self._primary_provider = normalized_primary
        self._fallback_enabled = False
        self._cache = cache
        self._budget_manager = budget_manager
        self._prompt_version = prompt_version
        self._redacted_secrets: tuple[SecretStr, ...] = tuple(
            s for s in redacted_secrets if isinstance(s, SecretStr) and s.get_secret_value()
        )
        self._owns_providers = bool(owns_providers)
        self._thread_local = threading.local()

    def __repr__(self) -> str:
        return (
            f"ModelRouter(primary_provider={self._primary_provider!r}, "
            f"configured={sorted(self._providers.keys())!r}, "
            f"fallback_enabled={self._fallback_enabled!r}, "
            f"cache_enabled={self._cache.enabled if self._cache else False!r}, "
            f"budget_enabled={self._budget_manager is not None!r})"
        )

    @property
    def primary_provider(self) -> str:
        return self._primary_provider

    @property
    def primary_model(self) -> ToolSelectionModel:
        """Return the underlying configured primary ``ToolSelectionModel``."""
        return self._providers[self._primary_provider]

    @property
    def provider_name(self) -> str:
        model = self._providers[self._primary_provider]
        return _resolve_provider_labels(self._primary_provider, model)[0]

    @property
    def model_name(self) -> str:
        model = self._providers[self._primary_provider]
        return _resolve_provider_labels(self._primary_provider, model)[1]

    @property
    def cache(self) -> ResponseCache | None:
        return self._cache

    @property
    def budget_manager(self) -> TokenBudgetManager | None:
        return self._budget_manager

    @property
    def last_retry_count(self) -> int:
        meta = self.last_routing_metadata
        return meta.retry_count if meta is not None else 0

    @property
    def last_duration_ms(self) -> float | None:
        meta = self.last_routing_metadata
        return meta.duration_ms if meta is not None else None

    @property
    def last_routing_metadata(self) -> RoutingCallMetadata | None:
        return getattr(self._thread_local, "last_metadata", None)

    def _set_metadata(self, meta: RoutingCallMetadata) -> None:
        self._thread_local.last_metadata = meta

    def select_tool(self, request: ToolSelectionRequest) -> ToolSelectionResponse:
        """Satisfy ``ToolSelectionModel`` using deterministic routing, cache, and budget."""
        return self.select_tool_for_workflow(
            request,
            workflow_id="default-router-scope",
            owner_id="local-dev-default",
            run_id="standalone",
        )

    def select_tool_for_workflow(
        self,
        request: ToolSelectionRequest,
        *,
        workflow_id: str,
        owner_id: str,
        run_id: str,
        step_id: int | str | None = None,
        reservation_id: str | None = None,
        explicit_proposal_intent: bool = False,
        has_tool_results: bool = False,
        allow_cache: bool = True,
        persisted_budget_snapshot: Mapping[str, Any] | None = None,
    ) -> ToolSelectionResponse:
        """Route one planning call with cache eligibility and durable budget checks."""
        if not isinstance(request, ToolSelectionRequest):
            raise TypeError("request must be a ToolSelectionRequest instance.")

        started = time.perf_counter()
        provider_model = self._providers.get(self._primary_provider)
        if provider_model is None:
            err = ModelConfigurationError(
                f"Primary LLM provider {self._primary_provider!r} is not configured.",
                provider=self._primary_provider,
            )
            self._set_metadata(
                RoutingCallMetadata(
                    provider=self._primary_provider,
                    model_name=None,
                    duration_ms=(time.perf_counter() - started) * 1000.0,
                    error_category=err.code,
                )
            )
            raise err

        provider_label, model_label = _resolve_provider_labels(
            self._primary_provider,
            provider_model,
        )

        # Step 3: Cache eligibility (strictly fail-closed).
        cache_status: str | None = None
        cache_bypass_reason: CacheBypassReason | None = None
        cache_key: str | None = None
        cache_eligible = False

        if self._cache is None:
            cache_status = "bypass"
            cache_bypass_reason = "cache_disabled"
        else:
            eligibility = evaluate_cache_eligibility(
                request,
                cache_enabled=self._cache.enabled,
                allow_cache=allow_cache,
                explicit_proposal_intent=explicit_proposal_intent,
                has_tool_results=has_tool_results,
                redacted_secrets=self._redacted_secrets,
            )
            if not eligibility.eligible:
                cache_status = "bypass"
                cache_bypass_reason = eligibility.bypass_reason
                self._cache.record_bypass()
            else:
                cache_eligible = True
                try:
                    cache_key = build_cache_key(
                        request,
                        provider=provider_label,
                        model_name=model_label,
                        schema_version=self._cache.schema_version,
                        prompt_version=self._prompt_version,
                    )
                    # Step 4: Check cache.
                    cached = self._cache.get(cache_key)
                except Exception as exc:
                    cache_status = "error"
                    cache_bypass_reason = "cache_error"
                    cache_eligible = False
                    cache_key = None
                    cached = None
                    logger.warning(
                        "Response cache lookup failed safely; bypassing cache.",
                        extra={
                            "error_category": "CACHE_ERROR",
                            "error_type": type(exc).__name__,
                        },
                    )
                if cached is not None:
                    # Step 5: Valid cache hit consumes zero provider tokens and skips provider call.
                    current_snap: WorkflowBudgetSnapshot | None = None
                    if self._budget_manager is not None:
                        current_snap = self._budget_manager.get_snapshot(
                            workflow_id=workflow_id,
                            owner_id=owner_id,
                            persisted_snapshot=persisted_budget_snapshot,
                        )
                    duration_ms = (time.perf_counter() - started) * 1000.0
                    self._set_metadata(
                        RoutingCallMetadata(
                            provider=provider_label,
                            model_name=model_label,
                            cache_status="hit",
                            cache_bypass_reason=None,
                            estimated_tokens=0,
                            reported_tokens=0,
                            budget_remaining=(
                                current_snap.tokens_remaining
                                if current_snap is not None
                                else (
                                    self._budget_manager.max_tokens_per_workflow
                                    if self._budget_manager is not None
                                    else None
                                )
                            ),
                            model_call_count=(
                                current_snap.model_calls_used
                                if current_snap is not None
                                else 0
                            ),
                            retry_count=0,
                            duration_ms=duration_ms,
                            usage_source="cache_hit",
                            budget_snapshot=current_snap,
                        )
                    )
                    return cached
                if cache_status is None:
                    cache_status = "miss"

        # Step 6: Cache miss or bypass -> enforce token & call budget BEFORE calling provider.
        estimated_tokens: int | None = None
        reservation = None
        if self._budget_manager is not None:
            estimated_tokens = self._budget_manager.estimate_tokens(request)
            effective_res_id = (
                reservation_id
                if reservation_id is not None
                else f"{workflow_id}:{run_id}:{step_id if step_id is not None else 's'}:{uuid.uuid4().hex[:12]}"
            )
            try:
                reservation = self._budget_manager.reserve(
                    workflow_id=workflow_id,
                    owner_id=owner_id,
                    provider=provider_label,
                    model_name=model_label,
                    estimated_tokens=estimated_tokens,
                    reservation_id=effective_res_id,
                    persisted_snapshot=persisted_budget_snapshot,
                )
            except (ModelBudgetExceededError, ModelBudgetStateError) as exc:
                duration_ms = (time.perf_counter() - started) * 1000.0
                snap_after: WorkflowBudgetSnapshot | None = None
                try:
                    snap_after = self._budget_manager.get_snapshot(
                        workflow_id=workflow_id,
                        owner_id=owner_id,
                    )
                except Exception:
                    snap_after = None
                self._set_metadata(
                    RoutingCallMetadata(
                        provider=provider_label,
                        model_name=model_label,
                        cache_status=cache_status,
                        cache_bypass_reason=cache_bypass_reason,
                        estimated_tokens=estimated_tokens,
                        reported_tokens=None,
                        budget_remaining=(
                            snap_after.tokens_remaining if snap_after is not None else None
                        ),
                        model_call_count=(
                            snap_after.model_calls_used if snap_after is not None else None
                        ),
                        retry_count=0,
                        duration_ms=duration_ms,
                        usage_source="estimated_conservative",
                        error_category=exc.code,
                        budget_snapshot=snap_after,
                    )
                )
                raise

        # Step 7: Call the explicitly selected provider (never silently switch providers).
        try:
            raw_response = provider_model.select_tool(request)
            response = (
                raw_response
                if isinstance(raw_response, ToolSelectionResponse)
                else parse_tool_selection_response(raw_response)
            )
        except ModelAdapterError as exc:
            duration_ms = (time.perf_counter() - started) * 1000.0
            raw_usage = getattr(provider_model, "last_token_usage", None)
            settled_snap: WorkflowBudgetSnapshot | None = None
            reported_tokens: int | None = None
            usage_source = "estimated_conservative"
            if reservation is not None and self._budget_manager is not None:
                if raw_usage is not None and getattr(raw_usage, "source", None) == "provider_reported":
                    reported_tokens = int(raw_usage.total_tokens)
                    usage_source = "provider_reported"
                settled_snap = self._budget_manager.settle(
                    reservation,
                    usage=raw_usage,
                    ambiguous=True,
                )
            self._set_metadata(
                RoutingCallMetadata(
                    provider=exc.provider or provider_label,
                    model_name=exc.model_name or model_label,
                    cache_status=cache_status,
                    cache_bypass_reason=cache_bypass_reason,
                    estimated_tokens=estimated_tokens,
                    reported_tokens=reported_tokens,
                    budget_remaining=(
                        settled_snap.tokens_remaining if settled_snap is not None else None
                    ),
                    model_call_count=(
                        settled_snap.model_calls_used if settled_snap is not None else None
                    ),
                    retry_count=exc.retry_count,
                    duration_ms=duration_ms,
                    usage_source=usage_source,
                    error_category=exc.code,
                    budget_snapshot=settled_snap,
                )
            )
            raise
        except Exception as exc:
            duration_ms = (time.perf_counter() - started) * 1000.0
            settled_snap = None
            if reservation is not None and self._budget_manager is not None:
                settled_snap = self._budget_manager.settle(
                    reservation,
                    usage=None,
                    ambiguous=True,
                )
            raw_retries = getattr(provider_model, "last_retry_count", 0)
            safe_retries = raw_retries if type(raw_retries) is int and raw_retries >= 0 else 0
            wrapped = ModelAdapterError(
                "Routed LLM provider failed due to an unexpected internal error.",
                retryable=False,
                retry_count=safe_retries,
                provider=provider_label,
                model_name=model_label,
                redacted_secrets=self._redacted_secrets,
            )
            logger.error(
                "Unexpected exception in routed LLM provider.",
                extra={
                    "provider": provider_label,
                    "error_category": wrapped.code,
                    "error_type": type(exc).__name__,
                },
            )
            self._set_metadata(
                RoutingCallMetadata(
                    provider=provider_label,
                    model_name=model_label,
                    cache_status=cache_status,
                    cache_bypass_reason=cache_bypass_reason,
                    estimated_tokens=estimated_tokens,
                    reported_tokens=None,
                    budget_remaining=(
                        settled_snap.tokens_remaining if settled_snap is not None else None
                    ),
                    model_call_count=(
                        settled_snap.model_calls_used if settled_snap is not None else None
                    ),
                    retry_count=safe_retries,
                    duration_ms=duration_ms,
                    usage_source="estimated_conservative",
                    error_category=wrapped.code,
                    budget_snapshot=settled_snap,
                )
            )
            raise wrapped from None

        # Step 8: Settle usage accounting with reported metadata or conservative estimate.
        raw_usage = getattr(provider_model, "last_token_usage", None)
        reported_tokens = (
            int(raw_usage.total_tokens)
            if raw_usage is not None and getattr(raw_usage, "source", None) == "provider_reported"
            else None
        )
        usage_source = (
            "provider_reported" if reported_tokens is not None else "estimated_conservative"
        )
        settled_snap = None
        if reservation is not None and self._budget_manager is not None:
            settled_snap = self._budget_manager.settle(
                reservation,
                usage=raw_usage,
                ambiguous=False,
            )

        # Step 9: Cache ONLY explicitly eligible, validated, non-financial responses.
        if cache_eligible and cache_key is not None and self._cache is not None:
            try:
                self._cache.put(
                    cache_key,
                    response,
                    redacted_secrets=self._redacted_secrets,
                )
            except Exception as exc:
                logger.warning(
                    "Response cache write failed safely.",
                    extra={
                        "error_category": "CACHE_ERROR",
                        "error_type": type(exc).__name__,
                    },
                )

        raw_retries = getattr(provider_model, "last_retry_count", 0)
        safe_retries = raw_retries if type(raw_retries) is int and raw_retries >= 0 else 0
        duration_ms = (time.perf_counter() - started) * 1000.0
        self._set_metadata(
            RoutingCallMetadata(
                provider=response.provider or provider_label,
                model_name=response.model_name or model_label,
                cache_status=cache_status,
                cache_bypass_reason=cache_bypass_reason,
                estimated_tokens=estimated_tokens,
                reported_tokens=reported_tokens,
                budget_remaining=(
                    settled_snap.tokens_remaining if settled_snap is not None else None
                ),
                model_call_count=(
                    settled_snap.model_calls_used if settled_snap is not None else None
                ),
                retry_count=safe_retries,
                duration_ms=duration_ms,
                usage_source=usage_source,
                budget_snapshot=settled_snap,
            )
        )
        return response

    def close(self) -> None:
        """Close owned underlying provider adapters cleanly."""
        if not self._owns_providers:
            return
        for provider in self._providers.values():
            close_fn = getattr(provider, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
