"""FastAPI application entrypoint for the FinGuard Bank Service."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from pydantic import ValidationError

from app.api import (
    accounts_router,
    approvals_router,
    audit_router,
    beneficiaries_router,
    health_router,
    invoices_router,
    ledger_router,
    payments_router,
    register_exception_handlers,
    transactions_router,
)
from app.approvals import ApprovalKeyring
from app.config import Settings, get_settings
from app.db import create_db_engine, create_session_factory
from app.db_security import verify_runtime_database_privileges
from app.exceptions import ApprovalKeyUnavailableError
from app.policy.configuration import PolicyConfiguration, load_policy_configuration_from_env
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig

logger = logging.getLogger(__name__)


class _UnsetPolicyConfig:
    """Private marker distinguishing omitted policy_config from explicit None."""

    __slots__ = ()


_UNSET_POLICY_CONFIG = _UnsetPolicyConfig()


def _is_unset_policy_config(value: object) -> bool:
    """Return True for the internal unset sentinel across importlib.reload(app.main)."""
    if value is _UNSET_POLICY_CONFIG:
        return True
    value_type = type(value)
    return (
        value_type.__module__ == __name__
        and value_type.__name__ == "_UnsetPolicyConfig"
    )


def _resolve_initial_policy_configuration(
    policy_config: object,
) -> tuple[PolicyConfiguration | None, str]:
    """Load and validate server-side PolicyConfiguration without inventing defaults."""
    if not _is_unset_policy_config(policy_config):
        if policy_config is None:
            return None, "missing"
        if not isinstance(policy_config, PolicyConfiguration):
            raise TypeError(
                "policy_config must be a PolicyConfiguration instance or None."
            )
        return policy_config, "configured"

    try:
        loaded = load_policy_configuration_from_env()
    except ValidationError:
        logger.warning(
            "Policy environment configuration failed validation; policy evaluation will fail closed."
        )
        return None, "invalid"

    if loaded is None:
        return None, "missing"
    return loaded, "configured"


class _UnsetApprovalKeyring:
    """Private marker distinguishing omitted approval_keyring from explicit None."""

    __slots__ = ()


_UNSET_APPROVAL_KEYRING = _UnsetApprovalKeyring()


def _is_unset_approval_keyring(value: object) -> bool:
    if value is _UNSET_APPROVAL_KEYRING:
        return True
    value_type = type(value)
    return (
        value_type.__module__ == __name__
        and value_type.__name__ == "_UnsetApprovalKeyring"
    )


def _resolve_initial_approval_keyring(
    settings: Settings,
    approval_keyring: object,
) -> tuple[ApprovalKeyring | None, str]:
    """Load and validate server-side ApprovalKeyring fail-closed without breaking /health."""
    if not _is_unset_approval_keyring(approval_keyring):
        if approval_keyring is None:
            return None, "missing"
        if not isinstance(approval_keyring, ApprovalKeyring):
            raise TypeError(
                "approval_keyring must be an ApprovalKeyring instance or None."
            )
        return approval_keyring, "configured"

    if not settings.approval_signing_keys and settings.approval_signing_active_key_id is None:
        return None, "missing"

    try:
        keyring = ApprovalKeyring.from_settings(settings)
    except (ApprovalKeyUnavailableError, ValidationError):
        logger.warning(
            "Approval signing keyring configuration failed validation; approval operations will fail closed."
        )
        return None, "invalid"

    return keyring, "configured"


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Verify runtime DB privileges on startup when a database URL is configured."""
    active_settings: Settings = application.state.settings
    if active_settings.database_url is None:
        yield
        return

    engine = getattr(application.state, "db_engine", None)
    owns_engine = engine is None
    if engine is None:
        engine = create_db_engine(active_settings)
        application.state.db_engine = engine
        application.state.session_factory = create_session_factory(engine)

    try:
        verify_runtime_database_privileges(engine)
    except Exception:
        if owns_engine:
            engine.dispose()
            application.state.db_engine = None
            application.state.session_factory = None
        raise

    try:
        yield
    finally:
        if owns_engine:
            engine.dispose()
            application.state.db_engine = None
            application.state.session_factory = None


def create_app(
    settings: Settings | None = None,
    *,
    policy_config: PolicyConfiguration | None | object = _UNSET_POLICY_CONFIG,
    approval_keyring: ApprovalKeyring | None | object = _UNSET_APPROVAL_KEYRING,
) -> FastAPI:
    """Create and configure the Bank Service FastAPI application.

    No database connections are opened during ``create_app()``; when a runtime
    database URL is configured, privilege verification runs in app lifespan
    startup before requests are served.
    """
    active_settings = settings if settings is not None else get_settings()
    resolved_policy_config, policy_config_status = _resolve_initial_policy_configuration(
        policy_config
    )
    resolved_approval_keyring, approval_keyring_status = (
        _resolve_initial_approval_keyring(active_settings, approval_keyring)
    )

    application = FastAPI(
        title=active_settings.service_name,
        version=active_settings.service_version,
        debug=active_settings.debug,
        lifespan=_lifespan,
    )
    # Attach settings and policy configuration to app.state so handlers and tests
    # avoid shared mutable global state and per-request env reloading.
    application.state.settings = active_settings
    application.state.policy_config = resolved_policy_config
    application.state.policy_config_status = policy_config_status
    application.state.approval_keyring = resolved_approval_keyring
    application.state.approval_keyring_status = approval_keyring_status
    application.state.proposal_rate_limit_config = (
        ProposalRateLimitConfig.from_settings(active_settings)
    )
    register_exception_handlers(application)
    application.include_router(health_router)
    application.include_router(accounts_router)
    application.include_router(beneficiaries_router)
    application.include_router(invoices_router)
    application.include_router(payments_router)
    application.include_router(approvals_router)
    application.include_router(transactions_router)
    application.include_router(ledger_router)
    application.include_router(audit_router)
    return application


app = create_app()
