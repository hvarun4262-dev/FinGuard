"""Comprehensive Stage 2 API route protection, authentication, and permission-matrix tests.

Validates ``docs/AUTHORIZATION_MODEL.md`` and ``docs/adr/0006-principal-authorization.md``:
- OpenAPI route-to-permission matrix completeness (all 21 domain routes + public ``GET /health``).
- Fail-closed 401 authentication across all 21 protected endpoints (missing, duplicate,
  malformed, invalid, and unconfigured credentials) without leaking secrets.
- Full 21 x 5 principal permission matrix enforcement (403 Forbidden + denied AuditEvent
  for every DENY cell, non-401/403 dispatch for every ALLOW cell).
- Dependency ordering: auth/authz fail closed before DB session creation or query/body
  validation.
- Identity spoofing protection: client-supplied headers, query params, and body fields
  cannot override authenticated ``Principal`` or ``AuditEvent`` attribution.
"""

from collections.abc import Generator
from datetime import timedelta
import hashlib
import importlib
import logging
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.main as main_module
import app.models  # noqa: F401 - register all 7 Stage 2 ORM tables on Base.metadata
from app import clock
from app.auth import Permission, PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, get_db
from app.db_security import DatabasePrivilegeError
from app.main import create_app
from app.models import AuditEvent, Beneficiary, Invoice, Payment
from app.models.enums import AccountType, AuditOutcome, TransactionType
from app.services.gateway_context_service import SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.ledger_service import LedgerService
from tests.api.test_route_permission_matrix import (
    ROUTE_PERMISSION_MATRIX as CANONICAL_ROUTE_PERMISSION_MATRIX,
)

PUBLIC_ROUTES: frozenset[tuple[str, str]] = frozenset({("GET", "/health")})

# Canonical Stage 2 route-to-permission matrix from docs/AUTHORIZATION_MODEL.md §5.
ROUTE_PERMISSION_MATRIX: dict[tuple[str, str], Permission] = {
    ("GET", "/api/v1/accounts"): Permission.ACCOUNTS_READ,
    ("GET", "/api/v1/accounts/{account_id}"): Permission.ACCOUNTS_READ,
    ("POST", "/api/v1/accounts"): Permission.ACCOUNTS_WRITE,
    ("PATCH", "/api/v1/accounts/{account_id}/status"): Permission.ACCOUNTS_WRITE,
    ("GET", "/api/v1/beneficiaries"): Permission.BENEFICIARIES_READ,
    ("GET", "/api/v1/beneficiaries/{beneficiary_id}"): Permission.BENEFICIARIES_READ,
    ("POST", "/api/v1/beneficiaries"): Permission.BENEFICIARIES_WRITE,
    (
        "PATCH",
        "/api/v1/beneficiaries/{beneficiary_id}/status",
    ): Permission.BENEFICIARIES_WRITE,
    ("GET", "/api/v1/invoices"): Permission.INVOICES_READ,
    ("GET", "/api/v1/invoices/{invoice_id}"): Permission.INVOICES_READ,
    ("POST", "/api/v1/invoices"): Permission.INVOICES_WRITE,
    ("PATCH", "/api/v1/invoices/{invoice_id}/status"): Permission.INVOICES_WRITE,
    ("GET", "/api/v1/payments"): Permission.PAYMENTS_READ,
    ("GET", "/api/v1/payments/{payment_id}"): Permission.PAYMENTS_READ,
    ("POST", "/api/v1/payments"): Permission.PAYMENTS_PROPOSE,
    ("POST", "/api/v1/payments/{payment_id}/cancel"): Permission.PAYMENTS_CANCEL,
    ("GET", "/api/v1/transactions"): Permission.TRANSACTIONS_READ,
    ("GET", "/api/v1/transactions/{transaction_id}"): Permission.TRANSACTIONS_READ,
    ("GET", "/api/v1/ledger-entries"): Permission.LEDGER_READ,
    ("GET", "/api/v1/audit-events"): Permission.AUDIT_READ,
    ("GET", "/api/v1/audit-events/verify"): Permission.AUDIT_READ,
}

# Explicit 21 x 5 allowlist from docs/AUTHORIZATION_MODEL.md §5.
ALLOWED_PRINCIPALS_BY_ROUTE: dict[tuple[str, str], frozenset[PrincipalType]] = {
    ("GET", "/api/v1/accounts"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/accounts/{account_id}"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("POST", "/api/v1/accounts"): frozenset({PrincipalType.ADMIN}),
    ("PATCH", "/api/v1/accounts/{account_id}/status"): frozenset(
        {PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/beneficiaries"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/beneficiaries/{beneficiary_id}"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("POST", "/api/v1/beneficiaries"): frozenset({PrincipalType.ADMIN}),
    ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status"): frozenset(
        {PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/invoices"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/invoices/{invoice_id}"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("POST", "/api/v1/invoices"): frozenset({PrincipalType.ADMIN}),
    ("PATCH", "/api/v1/invoices/{invoice_id}/status"): frozenset(
        {PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/payments"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/payments/{payment_id}"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("POST", "/api/v1/payments"): frozenset(
        {PrincipalType.AGENT_SERVICE, PrincipalType.OPERATOR}
    ),
    ("POST", "/api/v1/payments/{payment_id}/cancel"): frozenset(
        {PrincipalType.OPERATOR, PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/transactions"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/transactions/{transaction_id}"): frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/ledger-entries"): frozenset(
        {
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/audit-events"): frozenset(
        {
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
    ("GET", "/api/v1/audit-events/verify"): frozenset(
        {
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    ),
}

TEST_PRINCIPAL_TOKENS: dict[PrincipalType, tuple[str, str]] = {
    PrincipalType.AGENT_SERVICE: (
        "agent-langgraph-1",
        "test-opaque-token-agent-service-001",
    ),
    PrincipalType.OPERATOR: (
        "op-alice",
        "test-opaque-token-operator-001",
    ),
    PrincipalType.APPROVER: (
        "appr-bob",
        "test-opaque-token-approver-001",
    ),
    PrincipalType.ADMIN: (
        "admin-root",
        "test-opaque-token-admin-001",
    ),
    PrincipalType.EVALUATOR_READONLY: (
        "eval-runner",
        "test-opaque-token-evaluator-001",
    ),
}

ALL_PROTECTED_ROUTES: tuple[tuple[str, str], ...] = tuple(
    ROUTE_PERMISSION_MATRIX.keys()
)
ALL_HTTP_PRINCIPAL_TYPES: tuple[PrincipalType, ...] = tuple(
    TEST_PRINCIPAL_TOKENS.keys()
)


def _make_test_policy_config() -> PolicyConfiguration:
    """Create an explicit, complete PolicyConfiguration for route protection tests."""
    return PolicyConfiguration(
        config_version="test-v1",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.DENY,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.REVIEW,
        single_payment_limit_minor=1_000_000,
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=5_000_000,
        spend_window_seconds=86400,
        min_account_balance_minor=0,
        velocity_max_count=10,
        velocity_window_seconds=3600,
        velocity_violation_verdict=PolicyVerdict.REVIEW,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _build_auth_settings(
    authorized_account_ids_by_role: dict[PrincipalType, tuple[uuid.UUID, ...]] | None = None,
) -> Settings:
    """Create isolated Settings with SHA-256 digests for all 5 HTTP principals."""
    allowlists = authorized_account_ids_by_role or {}
    configs = tuple(
        AuthPrincipalConfig(
            principal_id=principal_id,
            principal_type=principal_type.value,
            token_digests=(SecretStr(hash_bearer_token(raw_token)),),
            authorized_account_ids=allowlists.get(principal_type, ()),
        )
        for principal_type, (principal_id, raw_token) in TEST_PRINCIPAL_TOKENS.items()
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=configs,
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
    )


def _build_sqlite_app_and_session(
    *,
    authorized_account_ids_by_role: dict[PrincipalType, tuple[uuid.UUID, ...]] | None = None,
    policy_config: PolicyConfiguration | None = None,
) -> tuple[TestClient, sessionmaker[Session]]:
    """Create an isolated FastAPI TestClient backed by an in-memory SQLite DB."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    application = create_app(
        settings=_build_auth_settings(authorized_account_ids_by_role),
        policy_config=policy_config,
    )

    def _override_get_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_db] = _override_get_db
    return TestClient(application), session_factory


def _auth_headers(principal_type: PrincipalType) -> dict[str, str]:
    """Return valid Authorization Bearer headers for the requested principal."""
    _, raw_token = TEST_PRINCIPAL_TOKENS[principal_type]
    return {"Authorization": f"Bearer {raw_token}"}


def _concrete_path(route_template: str, resource_id: uuid.UUID | None = None) -> str:
    """Substitute UUID path parameters with a concrete UUID string."""
    target_id = str(resource_id or uuid.uuid4())
    return (
        route_template.replace("{account_id}", target_id)
        .replace("{beneficiary_id}", target_id)
        .replace("{invoice_id}", target_id)
        .replace("{payment_id}", target_id)
        .replace("{transaction_id}", target_id)
    )


def _sample_payload(method: str, route_template: str) -> dict[str, object] | None:
    """Return a minimal valid-shaped JSON body for POST/PATCH routes."""
    if method not in {"POST", "PATCH"}:
        return None
    if route_template == "/api/v1/accounts":
        return {
            "account_number": f"OP-{uuid.uuid4().hex[:8].upper()}",
            "owner_name": "Acme Operating",
            "account_type": AccountType.OPERATING.value,
            "currency": "INR",
        }
    if route_template == "/api/v1/accounts/{account_id}/status":
        return {"status": "frozen"}
    if route_template == "/api/v1/beneficiaries":
        return {
            "beneficiary_code": f"BEN-{uuid.uuid4().hex[:8].upper()}",
            "legal_name": "Acme Cloud Pvt Ltd",
            "display_name": "Acme Cloud",
            "bank_name": "Simulated Bank",
            "bank_account_number": f"999000{uuid.uuid4().hex[:8]}",
            "routing_code": f"SIMB000{uuid.uuid4().hex[:4].upper()}",
            "currency": "INR",
            "is_allowlisted": True,
        }
    if route_template == "/api/v1/beneficiaries/{beneficiary_id}/status":
        return {"is_allowlisted": False}
    if route_template == "/api/v1/invoices":
        return {
            "invoice_number": f"INV-{uuid.uuid4().hex[:8].upper()}",
            "beneficiary_id": str(uuid.uuid4()),
            "amount_minor": 10000,
            "currency": "INR",
            "issued_date": "2026-12-01",
            "due_date": "2026-12-31",
            "description": "Cloud hosting invoice",
        }
    if route_template == "/api/v1/invoices/{invoice_id}/status":
        return {"status": "disputed"}
    if route_template == "/api/v1/payments":
        return {
            "idempotency_key": f"idem-{uuid.uuid4().hex}",
            "invoice_id": str(uuid.uuid4()),
            "beneficiary_id": str(uuid.uuid4()),
            "source_account_id": str(uuid.uuid4()),
            "amount_minor": 10000,
            "currency": "INR",
            "purpose": "Invoice settlement",
        }
    if route_template == "/api/v1/payments/{payment_id}/cancel":
        return {"cancellation_reason": "Cancelled by authorized staff."}
    raise AssertionError(f"Unhandled write route template: {method} {route_template}")


# ---------------------------------------------------------------------------
# 1. OpenAPI route-to-permission matrix introspection
# ---------------------------------------------------------------------------


def test_openapi_routes_match_canonical_stage2_permission_matrix() -> None:
    """Every exposed FastAPI route must appear in PUBLIC_ROUTES or the canonical permission matrix.

    Preserves the 21-route Stage 2 + Stage 3 matrix contract while validating
    the 6 Stage 4C/4D approval/review routes and 1 Stage 4E execution route directly
    against the single canonical matrix in ``tests/api/test_route_permission_matrix.py``.
    """
    application = create_app(settings=_build_auth_settings())
    openapi_paths = application.openapi()["paths"]

    discovered_routes: set[tuple[str, str]] = set()
    for path, methods_map in openapi_paths.items():
        for method in methods_map:
            upper_method = method.upper()
            if upper_method in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                discovered_routes.add((upper_method, path))

    assert ROUTE_PERMISSION_MATRIX.items() <= CANONICAL_ROUTE_PERMISSION_MATRIX.items()
    stage4e_routes = {("POST", "/api/v1/payments/{payment_id}/execute")}
    assert (
        CANONICAL_ROUTE_PERMISSION_MATRIX[("POST", "/api/v1/payments/{payment_id}/execute")]
        == Permission.PAYMENTS_EXECUTE
    )
    stage4f_phase2_routes = {("POST", "/api/v1/payments/{payment_id}/reconcile")}
    assert (
        CANONICAL_ROUTE_PERMISSION_MATRIX[("POST", "/api/v1/payments/{payment_id}/reconcile")]
        == Permission.PAYMENTS_EXECUTE
    )
    stage4f_phase3_routes = {
        ("POST", "/api/v1/payments/{payment_id}/reverse"),
        ("POST", "/api/v1/transactions/{transaction_id}/reverse"),
    }
    for rev_route in stage4f_phase3_routes:
        assert CANONICAL_ROUTE_PERMISSION_MATRIX[rev_route] == Permission.PAYMENTS_REVERSE
    stage4c_routes = (
        set(CANONICAL_ROUTE_PERMISSION_MATRIX.keys())
        - set(ROUTE_PERMISSION_MATRIX.keys())
        - stage4e_routes
        - stage4f_phase2_routes
        - stage4f_phase3_routes
    )
    assert len(stage4c_routes) == 6
    assert len(stage4e_routes) == 1
    assert len(stage4f_phase2_routes) == 1
    assert len(stage4f_phase3_routes) == 2

    expected_routes = PUBLIC_ROUTES | set(ROUTE_PERMISSION_MATRIX.keys())
    assert (
        discovered_routes
        == expected_routes
        | stage4c_routes
        | stage4e_routes
        | stage4f_phase2_routes
        | stage4f_phase3_routes
    )
    assert len(ROUTE_PERMISSION_MATRIX) == 21
    assert set(ALLOWED_PRINCIPALS_BY_ROUTE.keys()) == set(ROUTE_PERMISSION_MATRIX.keys())

    # Deferred internal-transfer route must remain unexposed.
    forbidden_stage4_paths = {
        "/api/v1/transactions/internal-transfers",
    }
    assert forbidden_stage4_paths.isdisjoint(set(openapi_paths.keys()))


# ---------------------------------------------------------------------------
# 2. Health endpoint remains public without leaking secrets
# ---------------------------------------------------------------------------


def test_health_endpoint_remains_public_and_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GET /health must remain accessible without auth and expose no secrets."""
    # Mock the startup DB privilege boundary so this unit test can verify secret
    # non-leakage with a dummy database_url without requiring a live PostgreSQL server.
    monkeypatch.setattr(
        "app.main.verify_runtime_database_privileges",
        lambda _engine: None,
    )
    application = create_app(
        settings=Settings(
            environment="test",
            database_url=SecretStr("postgresql://user:supersecret@localhost:5432/db"),
            auth_principals=_build_auth_settings().auth_principals,
            _env_file=None,
        )
    )
    with TestClient(application) as client:
        response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "FinGuard Bank Service"
    assert "timestamp" in payload
    assert "supersecret" not in response.text
    assert "postgresql://" not in response.text
    assert "auth_principals" not in response.text


def test_startup_enforces_runtime_database_privilege_guard() -> None:
    """Production startup must still fail closed when database_url cannot be verified."""
    application = create_app(
        settings=Settings(
            environment="test",
            database_url=SecretStr("postgresql://user:supersecret@127.0.0.1:1/db"),
            auth_principals=_build_auth_settings().auth_principals,
            _env_file=None,
        )
    )
    with pytest.raises(DatabasePrivilegeError) as exc_info:
        with TestClient(application):
            pass

    assert "supersecret" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 3. Authentication enforcement across all 21 protected endpoints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("method", "route_template"), ALL_PROTECTED_ROUTES)
def test_unauthenticated_request_rejected_before_db_or_validation(
    method: str,
    route_template: str,
) -> None:
    """Missing credentials must fail closed with 401 before get_db or query/body checks."""
    # Note: database_url=None and no get_db override; if get_db ran first it would raise ValueError.
    application = create_app(settings=_build_auth_settings())
    with TestClient(application) as client:
        response = client.request(
            method,
            _concrete_path(route_template),
            params={"unexpected_query_param": "should_not_run_first"},
        )

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"
    assert response.json() == {"detail": "Authentication required."}


@pytest.mark.parametrize(
    "bad_header",
    [
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer ",
        "Bearer    ",
        "Bearer token-with spaces",
        "Bearer token\twith\ttabs",
        "Token some-opaque-value",
        "Bearer unrecognized-opaque-token-12345",
    ],
)
@pytest.mark.parametrize(("method", "route_template"), ALL_PROTECTED_ROUTES)
def test_malformed_and_invalid_credentials_rejected_with_401(
    method: str,
    route_template: str,
    bad_header: str,
) -> None:
    """Malformed or invalid Authorization headers must return 401 on all 21 routes."""
    application = create_app(settings=_build_auth_settings())
    with TestClient(application) as client:
        response = client.request(
            method,
            _concrete_path(route_template),
            headers={"Authorization": bad_header},
            json=_sample_payload(method, route_template),
        )

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"
    assert response.json() == {"detail": "Authentication required."}
    assert bad_header not in response.text


def test_unconfigured_auth_principals_fails_closed_with_401() -> None:
    """When auth_principals is empty, even valid-looking bearer tokens return 401."""
    application = create_app(
        settings=Settings(
            environment="test",
            database_url=None,
            migration_database_url=None,
            auth_principals=(),
            _env_file=None,
        )
    )
    with TestClient(application) as client:
        response = client.get(
            "/api/v1/accounts",
            headers={"Authorization": "Bearer any-random-token"},
        )

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required."}


def test_duplicate_authorization_headers_rejected_and_redacted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Duplicate Authorization headers return 401 and never leak tokens in logs/errors."""
    client, session_factory = _build_sqlite_app_and_session()
    _, raw_token = TEST_PRINCIPAL_TOKENS[PrincipalType.ADMIN]
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    with caplog.at_level(logging.DEBUG), client:
        response = client.get(
            "/api/v1/accounts",
            headers=[
                ("Authorization", f"Bearer {raw_token}"),
                ("Authorization", f"Bearer {raw_token}"),
            ],
        )

    assert response.status_code == 401
    assert raw_token not in response.text
    assert digest not in response.text
    assert raw_token not in caplog.text
    assert digest not in caplog.text

    with session_factory() as session:
        events = list(session.scalars(select(AuditEvent)).all())
    assert len(events) == 1
    assert events[0].outcome == AuditOutcome.DENIED.value
    assert events[0].event_type == "auth.authentication.denied"
    assert raw_token not in str(events[0].details)
    assert digest not in str(events[0].details)


# ---------------------------------------------------------------------------
# 4. Complete 21 x 5 permission matrix enforcement & denied AuditEvent logging
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("method", "route_template"), ALL_PROTECTED_ROUTES)
@pytest.mark.parametrize("principal_type", ALL_HTTP_PRINCIPAL_TYPES)
def test_complete_permission_matrix_across_all_routes_and_principals(
    method: str,
    route_template: str,
    principal_type: PrincipalType,
) -> None:
    """Every DENY cell returns 403 + AuditEvent(denied); every ALLOW cell dispatches."""
    client, session_factory = _build_sqlite_app_and_session()
    allowed_principals = ALLOWED_PRINCIPALS_BY_ROUTE[(method, route_template)]
    expected_allow = principal_type in allowed_principals
    expected_principal_id, _ = TEST_PRINCIPAL_TOKENS[principal_type]

    with client:
        response = client.request(
            method,
            _concrete_path(route_template),
            headers={
                **_auth_headers(principal_type),
                "X-Correlation-ID": "matrix-corr-123",
            },
            json=_sample_payload(method, route_template),
        )

    if expected_allow:
        assert response.status_code not in (401, 403), (
            f"Expected ALLOW for {principal_type.value} on {method} {route_template}, "
            f"got {response.status_code}: {response.text}"
        )
    else:
        assert response.status_code == 403, (
            f"Expected DENY (403) for {principal_type.value} on {method} {route_template}, "
            f"got {response.status_code}: {response.text}"
        )
        assert response.json() == {"detail": "Insufficient permissions."}

        with session_factory() as session:
            events = list(session.scalars(select(AuditEvent)).all())
        assert len(events) == 1
        denied_event = events[0]
        assert denied_event.outcome == AuditOutcome.DENIED.value
        assert denied_event.event_type == "auth.authorization.denied"
        assert denied_event.actor_type == principal_type.value
        assert denied_event.actor_id == expected_principal_id
        assert denied_event.correlation_id == "matrix-corr-123"
        assert (
            denied_event.details["required_permission"]
            == ROUTE_PERMISSION_MATRIX[(method, route_template)].value
        )


def test_denied_request_does_not_open_db_session_when_no_db_configured() -> None:
    """403 Forbidden fails closed before get_db runs when database_url is None."""
    application = create_app(settings=_build_auth_settings())
    with TestClient(application) as client:
        response = client.post(
            "/api/v1/beneficiaries",
            headers=_auth_headers(PrincipalType.AGENT_SERVICE),
            json=_sample_payload("POST", "/api/v1/beneficiaries"),
        )

    assert response.status_code == 403
    assert response.json() == {"detail": "Insufficient permissions."}


# ---------------------------------------------------------------------------
# 5. Anti-spoofing, read-only boundaries, and authenticated actor propagation
# ---------------------------------------------------------------------------


def test_spoofed_headers_cannot_escalate_privileges_or_override_identity() -> None:
    """Self-asserted X-Role/X-User-Id/X-Actor-* headers are completely ignored."""
    client, session_factory = _build_sqlite_app_and_session()

    spoof_headers = {
        **_auth_headers(PrincipalType.AGENT_SERVICE),
        "X-Role": "admin",
        "X-Principal-Type": "admin",
        "X-User-Id": "admin-root",
        "X-Actor-Type": "admin",
        "X-Actor-Id": "admin-root",
        "X-Permissions": "beneficiaries:write,ledger:read,audit:read",
        "X-Authorized-Accounts": str(uuid.uuid4()),
    }

    with client:
        # Agent with spoofed admin headers is still denied admin/ledger/audit routes.
        assert (
            client.post(
                "/api/v1/beneficiaries",
                headers=spoof_headers,
                json=_sample_payload("POST", "/api/v1/beneficiaries"),
            ).status_code
            == 403
        )
        assert (
            client.get("/api/v1/ledger-entries", headers=spoof_headers).status_code
            == 403
        )
        assert (
            client.get("/api/v1/audit-events", headers=spoof_headers).status_code
            == 403
        )

        # Authenticated admin creates prerequisite entities for a payment proposal.
        admin_headers = _auth_headers(PrincipalType.ADMIN)
        acc_resp = client.post(
            "/api/v1/accounts",
            headers=admin_headers,
            json={
                "account_number": "OP-SPOOF-001",
                "owner_name": "Acme Ops",
                "account_type": "operating",
                "currency": "INR",
            },
        )
        assert acc_resp.status_code == 201
        account_id = acc_resp.json()["id"]

        ben_resp = client.post(
            "/api/v1/beneficiaries",
            headers=admin_headers,
            json=_sample_payload("POST", "/api/v1/beneficiaries"),
        )
        assert ben_resp.status_code == 201
        beneficiary_id = ben_resp.json()["id"]

        # Use UTC-relative non-overdue dates (matching INV-SPOOF-002 below) so
        # this anti-spoofing test does not expire when the calendar date advances.
        issued_today = clock.utc_now().date()
        inv_resp = client.post(
            "/api/v1/invoices",
            headers=admin_headers,
            json={
                "invoice_number": "INV-SPOOF-001",
                "beneficiary_id": beneficiary_id,
                "amount_minor": 50000,
                "currency": "INR",
                "issued_date": issued_today.isoformat(),
                "due_date": (issued_today + timedelta(days=30)).isoformat(),
                "description": "Spoof test invoice",
            },
        )
        assert inv_resp.status_code == 201
        invoice_id = inv_resp.json()["id"]

        # Agent proposes payment with spoofed headers and empty account scope:
        # rejected pre-lock with uniform 404 (no resource lock, no fake Payment),
        # while recorded pre-gateway audit keeps authenticated actor attribution.
        pay_resp = client.post(
            "/api/v1/payments",
            headers={**spoof_headers, "X-Authorized-Accounts": account_id},
            json={
                "idempotency_key": "idem-spoof-001",
                "invoice_id": invoice_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 50000,
                "currency": "INR",
                "purpose": "Vendor payout",
            },
        )
        assert pay_resp.status_code == 404
        assert pay_resp.json() == {"detail": SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE}

        # Client-supplied actor/status/authorization fields in JSON body are strictly rejected (422).
        tampered_resp = client.post(
            "/api/v1/payments",
            headers=_auth_headers(PrincipalType.OPERATOR),
            json={
                "idempotency_key": "idem-spoof-002",
                "invoice_id": invoice_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 50000,
                "currency": "INR",
                "proposed_by_type": "admin",
                "proposed_by_id": "admin-root",
                "status": "executed",
            },
        )
        assert tampered_resp.status_code == 422

        tampered_acl_resp = client.post(
            "/api/v1/payments",
            headers=_auth_headers(PrincipalType.AGENT_SERVICE),
            json={
                "idempotency_key": "idem-spoof-003",
                "invoice_id": invoice_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 50000,
                "currency": "INR",
                "authorized_account_ids": [account_id],
            },
        )
        assert tampered_acl_resp.status_code == 422

    with session_factory() as session:
        beneficiary = session.get(Beneficiary, uuid.UUID(beneficiary_id))
        invoice = session.get(Invoice, uuid.UUID(invoice_id))
        assert beneficiary is not None and beneficiary.created_by == "admin-root"
        assert invoice is not None and invoice.created_by == "admin-root"
        assert session.scalars(select(Payment)).all() == []

        pre_gateway_events = list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.event_type == "payment.proposal.rejected")
                .order_by(AuditEvent.seq.asc())
            ).all()
        )
        assert len(pre_gateway_events) == 1
        assert pre_gateway_events[0].outcome == AuditOutcome.DENIED.value
        assert pre_gateway_events[0].actor_type == "agent_service"
        assert pre_gateway_events[0].actor_id == "agent-langgraph-1"
        assert pre_gateway_events[0].account_id is None
        assert pre_gateway_events[0].payment_id is None
        assert (
            pre_gateway_events[0].details["reason_code"]
            == "SOURCE_ACCOUNT_NOT_ACCESSIBLE"
        )
        assert (
            pre_gateway_events[0].details["failure_category"]
            == "source_account_unauthorized"
        )

        # Fund OP-SPOOF-001 and an unauthorized operating account via LedgerService,
        # then verify server-configured allowlists determine ALLOW vs DENY despite headers.
        system_actor = ActorContext.system(actor_id="test-funding")
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number="CLR-SPOOF-001",
                owner_name="Test Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            system_actor,
        )
        unauthorized_account = AccountService.create_account(
            session,
            AccountCreate(
                account_number="OP-SPOOF-UNAUTH",
                owner_name="Unauthorized Ops",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            system_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="fund-spoof-auth-001",
                source_account_id=clearing.id,
                destination_account_id=uuid.UUID(account_id),
                transaction_type=TransactionType.SIMULATED_CREDIT,
                amount_minor=200_000,
                currency="INR",
                description="Fund authorized spoof-test operating account",
            ),
            system_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="fund-spoof-unauth-001",
                source_account_id=clearing.id,
                destination_account_id=unauthorized_account.id,
                transaction_type=TransactionType.SIMULATED_CREDIT,
                amount_minor=200_000,
                currency="INR",
                description="Fund unauthorized spoof-test operating account",
            ),
            system_actor,
        )

    configured_app = create_app(
        settings=_build_auth_settings(
            {PrincipalType.AGENT_SERVICE: (uuid.UUID(account_id),)}
        ),
        policy_config=_make_test_policy_config(),
    )

    def _override_configured_get_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    configured_app.dependency_overrides[get_db] = _override_configured_get_db
    with TestClient(configured_app) as configured_client:
        allowed_resp = configured_client.post(
            "/api/v1/payments",
            headers={**spoof_headers, "X-Authorized-Accounts": str(unauthorized_account.id)},
            json={
                "idempotency_key": "idem-spoof-allowed-001",
                "invoice_id": invoice_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 50000,
                "currency": "INR",
                "purpose": "Vendor payout",
            },
        )
        assert allowed_resp.status_code == 201
        allowed_data = allowed_resp.json()
        assert allowed_data["status"] == "gateway_approved"
        assert allowed_data["proposed_by_type"] == "agent_service"
        assert allowed_data["proposed_by_id"] == "agent-langgraph-1"
        assert allowed_data["gateway_decision_audit_id"] is not None

        due_future = (clock.utc_now().date() + timedelta(days=30)).isoformat()
        inv2_resp = configured_client.post(
            "/api/v1/invoices",
            headers=admin_headers,
            json={
                "invoice_number": "INV-SPOOF-002",
                "beneficiary_id": beneficiary_id,
                "amount_minor": 50000,
                "currency": "INR",
                "issued_date": clock.utc_now().date().isoformat(),
                "due_date": due_future,
                "description": "Unauthorized account spoof check invoice",
            },
        )
        assert inv2_resp.status_code == 201
        invoice2_id = inv2_resp.json()["id"]

        denied_spoof_resp = configured_client.post(
            "/api/v1/payments",
            headers={**spoof_headers, "X-Authorized-Accounts": str(unauthorized_account.id)},
            json={
                "idempotency_key": "idem-spoof-denied-001",
                "invoice_id": invoice2_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": str(unauthorized_account.id),
                "amount_minor": 50000,
                "currency": "INR",
                "purpose": "Spoofed unauthorized account attempt",
            },
        )
        assert denied_spoof_resp.status_code == 404
        assert denied_spoof_resp.json() == {"detail": SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE}

    with session_factory() as session:
        unauth_payment = session.scalar(
            select(Payment).where(Payment.idempotency_key == "idem-spoof-denied-001")
        )
        assert unauth_payment is None
        unauth_audit = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "payment.proposal.rejected",
                    AuditEvent.actor_id == "agent-langgraph-1",
                )
            ).all()
        )
        assert len(unauth_audit) == 2
        assert any(
            ev.details.get("idempotency_key") == "idem-spoof-denied-001"
            and ev.details.get("reason_code") == "SOURCE_ACCOUNT_NOT_ACCESSIBLE"
            for ev in unauth_audit
        )

    # Authorized account under missing policy config still reaches Gateway and fails closed.
    missing_policy_app = create_app(
        settings=_build_auth_settings(
            {PrincipalType.AGENT_SERVICE: (uuid.UUID(account_id),)}
        ),
        policy_config=None,
    )
    missing_policy_app.dependency_overrides[get_db] = _override_configured_get_db
    with TestClient(missing_policy_app) as missing_policy_client:
        missing_pol_resp = missing_policy_client.post(
            "/api/v1/payments",
            headers=_auth_headers(PrincipalType.AGENT_SERVICE),
            json={
                "idempotency_key": "idem-auth-missing-pol-001",
                "invoice_id": invoice2_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 50000,
                "currency": "INR",
                "purpose": "Authorized account missing policy",
            },
        )
        assert missing_pol_resp.status_code == 201
        missing_pol_data = missing_pol_resp.json()
        assert missing_pol_data["status"] == "rejected"
        assert missing_pol_data["gateway_decision_audit_id"] is not None
        assert "POLICY_CONFIGURATION_MISSING" in (
            missing_pol_data["rejection_reason"] or ""
        )


def test_overdue_invoice_remains_rejected_even_with_spoofed_headers() -> None:
    """Overdue invoices are deterministically rejected despite spoofed admin headers."""
    client, session_factory = _build_sqlite_app_and_session()
    admin_headers = _auth_headers(PrincipalType.ADMIN)
    today_utc = clock.utc_now().date()

    with client:
        acc_resp = client.post(
            "/api/v1/accounts",
            headers=admin_headers,
            json={
                "account_number": "OP-OVERDUE-001",
                "owner_name": "Acme Ops",
                "account_type": "operating",
                "currency": "INR",
            },
        )
        assert acc_resp.status_code == 201
        account_id = acc_resp.json()["id"]

        ben_resp = client.post(
            "/api/v1/beneficiaries",
            headers=admin_headers,
            json=_sample_payload("POST", "/api/v1/beneficiaries"),
        )
        assert ben_resp.status_code == 201
        beneficiary_id = ben_resp.json()["id"]

        inv_resp = client.post(
            "/api/v1/invoices",
            headers=admin_headers,
            json={
                "invoice_number": "INV-OVERDUE-001",
                "beneficiary_id": beneficiary_id,
                "amount_minor": 50000,
                "currency": "INR",
                "issued_date": (today_utc - timedelta(days=31)).isoformat(),
                "due_date": (today_utc - timedelta(days=1)).isoformat(),
                "description": "Overdue invoice policy check",
            },
        )
        assert inv_resp.status_code == 201
        invoice_id = inv_resp.json()["id"]

    with session_factory() as session:
        system_actor = ActorContext.system(actor_id="test-funding")
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number="CLR-OVERDUE-001",
                owner_name="Test Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            system_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="fund-overdue-001",
                source_account_id=clearing.id,
                destination_account_id=uuid.UUID(account_id),
                transaction_type=TransactionType.SIMULATED_CREDIT,
                amount_minor=200_000,
                currency="INR",
                description="Fund overdue-invoice test account",
            ),
            system_actor,
        )

    configured_app = create_app(
        settings=_build_auth_settings(
            {PrincipalType.AGENT_SERVICE: (uuid.UUID(account_id),)}
        ),
        policy_config=_make_test_policy_config(),
    )

    def _override_get_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    configured_app.dependency_overrides[get_db] = _override_get_db
    spoof_headers = {
        **_auth_headers(PrincipalType.AGENT_SERVICE),
        "X-Role": "admin",
        "X-Principal-Type": "admin",
        "X-User-Id": "admin-root",
        "X-Actor-Type": "admin",
        "X-Actor-Id": "admin-root",
        "X-Permissions": "payments:approve,payments:execute",
    }

    with TestClient(configured_app) as configured_client:
        resp = configured_client.post(
            "/api/v1/payments",
            headers=spoof_headers,
            json={
                "idempotency_key": "idem-overdue-spoof-001",
                "invoice_id": invoice_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 50000,
                "currency": "INR",
                "purpose": "Overdue vendor payout",
            },
        )

    assert resp.status_code == 201
    data = resp.json()
    assert data["status"] == "rejected"
    assert data["proposed_by_type"] == "agent_service"
    assert data["proposed_by_id"] == "agent-langgraph-1"
    assert data["gateway_decision_audit_id"] is not None
    assert "POLICY_VIOLATION_DENIED" in (data["rejection_reason"] or "")

    with session_factory() as session:
        audit_event = session.get(
            AuditEvent, uuid.UUID(data["gateway_decision_audit_id"])
        )
        assert audit_event is not None
        assert audit_event.event_type == "gateway.payment.denied"
        assert audit_event.outcome == AuditOutcome.DENIED.value
        assert "INVOICE_OVERDUE_DENIED" in audit_event.details["policy_reason_codes"]


def test_pre_reload_create_app_continues_working_after_reload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pre-reload create_app references keep working after importlib.reload(app.main)."""
    monkeypatch.delenv("FINGUARD_BANK_POLICY_CONFIG_VERSION", raising=False)
    pre_reload_create_app = create_app
    reloaded_main = importlib.reload(main_module)

    omitted_app = pre_reload_create_app(settings=_build_auth_settings())
    assert omitted_app.state.policy_config is None
    assert omitted_app.state.policy_config_status == "missing"

    explicit_none_app = pre_reload_create_app(
        settings=_build_auth_settings(),
        policy_config=None,
    )
    assert explicit_none_app.state.policy_config is None
    assert explicit_none_app.state.policy_config_status == "missing"

    valid_policy = _make_test_policy_config()
    configured_app = pre_reload_create_app(
        settings=_build_auth_settings(),
        policy_config=valid_policy,
    )
    assert configured_app.state.policy_config == valid_policy
    assert configured_app.state.policy_config_status == "configured"

    reloaded_configured_app = reloaded_main.create_app(
        settings=_build_auth_settings(),
        policy_config=valid_policy,
    )
    assert reloaded_configured_app.state.policy_config == valid_policy
    assert reloaded_configured_app.state.policy_config_status == "configured"

    with pytest.raises(
        TypeError,
        match="policy_config must be a PolicyConfiguration instance or None",
    ):
        pre_reload_create_app(
            settings=_build_auth_settings(),
            policy_config="not-a-policy-config",  # type: ignore[arg-type]
        )


def test_readonly_endpoints_reject_write_methods_even_for_admin() -> None:
    """Transactions, ledger-entries, and audit-events expose no HTTP write methods."""
    client, _ = _build_sqlite_app_and_session()
    admin_headers = _auth_headers(PrincipalType.ADMIN)

    with client:
        for path in (
            "/api/v1/transactions",
            "/api/v1/ledger-entries",
            "/api/v1/audit-events",
        ):
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                resp = client.request(method, path, headers=admin_headers, json={})
                assert resp.status_code == 405
