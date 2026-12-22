"""Shared FastAPI dependencies and query-filter helpers for Bank Service API routes."""

from typing import Any, TypeVar

from fastapi import Header, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ValidationError

from app.auth import Principal
from app.policy.configuration import PolicyConfiguration
from app.schemas.common import ActorContext
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig

TFilter = TypeVar("TFilter", bound=BaseModel)


def get_correlation_id(
    x_correlation_id: str | None = Header(default=None, max_length=64),
) -> str | None:
    """Extract and normalize an optional correlation identifier header."""
    if x_correlation_id is None:
        return None
    stripped = x_correlation_id.strip()
    return stripped if stripped else None


def build_actor_context(
    principal: Principal,
    correlation_id: str | None = None,
) -> ActorContext:
    """Construct a verified ActorContext strictly from the authenticated Principal."""
    return ActorContext.from_principal(principal, correlation_id=correlation_id)


def get_policy_configuration(request: Request) -> PolicyConfiguration | None:
    """Retrieve server-loaded PolicyConfiguration from application state.

    Never reads policy parameters from request payloads, query params, or
    headers, and never reloads environment variables per request. Returns ``None``
    when unconfigured or invalid so downstream Gateway evaluation fails closed.
    """
    policy_config = getattr(request.app.state, "policy_config", None)
    if isinstance(policy_config, PolicyConfiguration):
        return policy_config
    return None


def get_policy_configuration_status(request: Request) -> str:
    """Return internal policy configuration load status ('configured', 'missing', 'invalid')."""
    status = getattr(request.app.state, "policy_config_status", None)
    if status in {"configured", "missing", "invalid"}:
        return status
    return (
        "configured"
        if isinstance(getattr(request.app.state, "policy_config", None), PolicyConfiguration)
        else "missing"
    )


def get_proposal_rate_limit_config(
    request: Request,
) -> ProposalRateLimitConfig | None:
    """Retrieve server-loaded per-principal proposal-attempt limit config."""
    cfg = getattr(request.app.state, "proposal_rate_limit_config", None)
    if isinstance(cfg, ProposalRateLimitConfig):
        return cfg
    return None


def build_filter_model(
    filter_cls: type[TFilter],
    request: Request,
    **values: Any,
) -> TFilter:
    """Build and validate a strict filter schema while forbidding unknown query keys."""
    allowed_keys = frozenset(filter_cls.model_fields.keys())
    extra_keys = sorted(set(request.query_params.keys()) - allowed_keys)
    if extra_keys:
        raise RequestValidationError(
            [
                {
                    "type": "extra_forbidden",
                    "loc": ("query", key),
                    "msg": "Extra inputs are not permitted",
                    "input": request.query_params.get(key),
                }
                for key in extra_keys
            ]
        )

    try:
        return filter_cls(**values)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors()) from None
