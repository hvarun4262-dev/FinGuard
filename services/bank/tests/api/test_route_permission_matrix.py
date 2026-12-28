"""Full application route-introspection and permission-matrix tests (AUTHORIZATION_MODEL.md §5 & §7)."""

from collections.abc import Generator, Iterator, Mapping
from typing import Any, Protocol
import uuid

from fastapi import APIRouter, Depends, FastAPI
from fastapi import routing as fastapi_routing
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app.auth import (
    HTTP_PRINCIPAL_TYPES,
    PRINCIPAL_TYPE_PERMISSIONS,
    Permission,
    Principal,
    PrincipalType,
    get_current_principal,
    hash_bearer_token,
)
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory, get_db
from app.main import create_app
from app.models import AuditEvent
from app.models.enums import AuditOutcome

# FastAPI's built-in documentation/schema endpoints (intentionally excluded from API matrix).
_FASTAPI_INTERNAL_DOC_PATHS: frozenset[str] = frozenset(
    {
        "/openapi.json",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
    }
)

# Sole intentionally unauthenticated public liveness route.
PUBLIC_ROUTES: frozenset[tuple[str, str]] = frozenset({("GET", "/health")})

# Canonical Stage 2 + Stage 3 + Stage 4C-4E route-to-permission contract from docs/AUTHORIZATION_MODEL.md §5.
ROUTE_PERMISSION_MATRIX: dict[tuple[str, str], Permission] = {
    ("GET", "/api/v1/accounts"): Permission.ACCOUNTS_READ,
    ("GET", "/api/v1/accounts/{account_id}"): Permission.ACCOUNTS_READ,
    ("POST", "/api/v1/accounts"): Permission.ACCOUNTS_WRITE,
    ("PATCH", "/api/v1/accounts/{account_id}/status"): Permission.ACCOUNTS_WRITE,
    ("GET", "/api/v1/approvals/{approval_id}"): Permission.PAYMENTS_READ,
    ("POST", "/api/v1/approvals/{approval_id}/revoke"): Permission.PAYMENTS_APPROVE,
    ("GET", "/api/v1/beneficiaries"): Permission.BENEFICIARIES_READ,
    ("GET", "/api/v1/beneficiaries/{beneficiary_id}"): Permission.BENEFICIARIES_READ,
    ("POST", "/api/v1/beneficiaries"): Permission.BENEFICIARIES_WRITE,
    ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status"): Permission.BENEFICIARIES_WRITE,
    ("GET", "/api/v1/invoices"): Permission.INVOICES_READ,
    ("GET", "/api/v1/invoices/{invoice_id}"): Permission.INVOICES_READ,
    ("POST", "/api/v1/invoices"): Permission.INVOICES_WRITE,
    ("PATCH", "/api/v1/invoices/{invoice_id}/status"): Permission.INVOICES_WRITE,
    ("GET", "/api/v1/payments"): Permission.PAYMENTS_READ,
    ("GET", "/api/v1/payments/{payment_id}"): Permission.PAYMENTS_READ,
    ("POST", "/api/v1/payments"): Permission.PAYMENTS_PROPOSE,
    ("POST", "/api/v1/payments/{payment_id}/cancel"): Permission.PAYMENTS_CANCEL,
    ("POST", "/api/v1/payments/{payment_id}/approve"): Permission.PAYMENTS_APPROVE,
    ("POST", "/api/v1/payments/{payment_id}/reject"): Permission.PAYMENTS_APPROVE,
    ("GET", "/api/v1/payments/{payment_id}/review-package"): Permission.PAYMENTS_REVIEW,
    ("POST", "/api/v1/payments/{payment_id}/review"): Permission.PAYMENTS_REVIEW,
    ("POST", "/api/v1/payments/{payment_id}/execute"): Permission.PAYMENTS_EXECUTE,
    ("POST", "/api/v1/payments/{payment_id}/reconcile"): Permission.PAYMENTS_EXECUTE,
    ("POST", "/api/v1/payments/{payment_id}/reverse"): Permission.PAYMENTS_REVERSE,
    ("GET", "/api/v1/transactions"): Permission.TRANSACTIONS_READ,
    ("GET", "/api/v1/transactions/{transaction_id}"): Permission.TRANSACTIONS_READ,
    ("POST", "/api/v1/transactions/{transaction_id}/reverse"): Permission.PAYMENTS_REVERSE,
    ("GET", "/api/v1/ledger-entries"): Permission.LEDGER_READ,
    ("GET", "/api/v1/audit-events"): Permission.AUDIT_READ,
    ("GET", "/api/v1/audit-events/verify"): Permission.AUDIT_READ,
}

# Explicit expected ALLOW principals per route from docs/AUTHORIZATION_MODEL.md §5.
_EXPECTED_ALLOWED_PRINCIPALS: dict[tuple[str, str], frozenset[PrincipalType]] = {
    ("GET", "/api/v1/accounts"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("GET", "/api/v1/accounts/{account_id}"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("POST", "/api/v1/accounts"): frozenset({PrincipalType.ADMIN}),
    ("PATCH", "/api/v1/accounts/{account_id}/status"): frozenset({PrincipalType.ADMIN}),
    ("GET", "/api/v1/approvals/{approval_id}"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("POST", "/api/v1/approvals/{approval_id}/revoke"): frozenset(
        {PrincipalType.APPROVER}
    ),
    ("GET", "/api/v1/beneficiaries"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("GET", "/api/v1/beneficiaries/{beneficiary_id}"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("POST", "/api/v1/beneficiaries"): frozenset({PrincipalType.ADMIN}),
    ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status"): frozenset(
        {PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/invoices"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("GET", "/api/v1/invoices/{invoice_id}"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("POST", "/api/v1/invoices"): frozenset({PrincipalType.ADMIN}),
    ("PATCH", "/api/v1/invoices/{invoice_id}/status"): frozenset(
        {PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/payments"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("GET", "/api/v1/payments/{payment_id}"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("POST", "/api/v1/payments"): frozenset(
        {PrincipalType.AGENT_SERVICE, PrincipalType.OPERATOR}
    ),
    ("POST", "/api/v1/payments/{payment_id}/cancel"): frozenset(
        {PrincipalType.OPERATOR, PrincipalType.ADMIN}
    ),
    ("POST", "/api/v1/payments/{payment_id}/approve"): frozenset(
        {PrincipalType.APPROVER}
    ),
    ("POST", "/api/v1/payments/{payment_id}/reject"): frozenset(
        {PrincipalType.APPROVER}
    ),
    ("GET", "/api/v1/payments/{payment_id}/review-package"): frozenset(
        {PrincipalType.APPROVER}
    ),
    ("POST", "/api/v1/payments/{payment_id}/review"): frozenset(
        {PrincipalType.APPROVER}
    ),
    ("POST", "/api/v1/payments/{payment_id}/execute"): frozenset(
        {PrincipalType.OPERATOR, PrincipalType.ADMIN}
    ),
    ("POST", "/api/v1/payments/{payment_id}/reconcile"): frozenset(
        {PrincipalType.OPERATOR, PrincipalType.ADMIN}
    ),
    ("POST", "/api/v1/payments/{payment_id}/reverse"): frozenset(
        {PrincipalType.ADMIN}
    ),
    ("GET", "/api/v1/transactions"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("GET", "/api/v1/transactions/{transaction_id}"): frozenset(HTTP_PRINCIPAL_TYPES),
    ("POST", "/api/v1/transactions/{transaction_id}/reverse"): frozenset(
        {PrincipalType.ADMIN}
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

_TEST_TOKENS: dict[PrincipalType, str] = {
    PrincipalType.AGENT_SERVICE: "matrix-agent-token-0123456789abcdef",
    PrincipalType.OPERATOR: "matrix-operator-token-0123456789abc",
    PrincipalType.APPROVER: "matrix-approver-token-0123456789abc",
    PrincipalType.ADMIN: "matrix-admin-root-token-0123456789ab",
    PrincipalType.EVALUATOR_READONLY: "matrix-eval-ro-token-0123456789ab",
}


class _IntrospectedRoute(Protocol):
    """Minimal structural interface shared by APIRoute and FastAPI RouteContext."""

    @property
    def path(self) -> str | None: ...

    @property
    def methods(self) -> set[str] | None: ...

    @property
    def dependant(self) -> Dependant: ...


def _iter_dependants(dependant: Dependant) -> Iterator[Dependant]:
    """Yield a Dependant and all nested sub-dependants."""
    yield dependant
    for sub_dep in dependant.dependencies:
        yield from _iter_dependants(sub_dep)


def _raise_if_unwrapped_http_route(route_path: object, target_route: object) -> None:
    """Fail if an HTTP route bypasses APIRoute dependency/permission inspection."""
    if (
        isinstance(route_path, str)
        and route_path not in _FASTAPI_INTERNAL_DOC_PATHS
        and getattr(target_route, "methods", None)
    ):
        raise AssertionError(
            f"Non-APIRoute HTTP route registered without FastAPI security dependencies: {route_path!r}"
        )


def _iter_effective_api_routes(application: FastAPI) -> Iterator[_IntrospectedRoute]:
    """Yield effective APIRoute/RouteContext entries across direct and included routers."""
    iter_contexts = getattr(fastapi_routing, "iter_route_contexts", None)
    if callable(iter_contexts):
        for route_ctx in iter_contexts(application.routes):
            original = getattr(route_ctx, "original_route", route_ctx)
            if isinstance(original, APIRoute):
                yield route_ctx
                continue
            _raise_if_unwrapped_http_route(getattr(route_ctx, "path", None), original)
        return

    for route in application.routes:
        if isinstance(route, APIRoute):
            yield route
            continue
        _raise_if_unwrapped_http_route(getattr(route, "path", None), route)


def collect_app_routes(application: FastAPI) -> dict[tuple[str, str], _IntrospectedRoute]:
    """Inspect ``application.routes`` (including included routers) and return all API routes."""
    discovered: dict[tuple[str, str], _IntrospectedRoute] = {}
    for route in _iter_effective_api_routes(application):
        route_path = route.path
        assert route_path, "Discovered APIRoute has an empty or missing path."
        if route_path in _FASTAPI_INTERNAL_DOC_PATHS:
            continue
        methods = sorted(route.methods or ())
        assert methods, f"Route {route_path!r} exposes no HTTP methods."
        for method in methods:
            key = (method.upper(), route_path)
            assert key not in discovered, f"Duplicate route registered: {key!r}"
            discovered[key] = route
    return discovered


def assert_app_route_permission_matrix(
    application: FastAPI,
    *,
    matrix: Mapping[tuple[str, str], Permission] | None = None,
) -> None:
    """Verify every registered route on ``application`` has explicit auth & matrix coverage."""
    active_matrix = ROUTE_PERMISSION_MATRIX if matrix is None else matrix
    discovered = collect_app_routes(application)
    expected_all = set(PUBLIC_ROUTES) | set(active_matrix.keys())
    actual_all = set(discovered.keys())

    missing_from_matrix = sorted(actual_all - expected_all)
    stale_in_matrix = sorted(expected_all - actual_all)
    assert not missing_from_matrix, (
        f"Unclassified route(s) registered without permission matrix coverage: {missing_from_matrix}"
    )
    assert not stale_in_matrix, (
        f"Expected route(s) missing from FastAPI application: {stale_in_matrix}"
    )

    for key, route in discovered.items():
        dependants = list(_iter_dependants(route.dependant))
        has_auth = any(dep.call is get_current_principal for dep in dependants)
        declared_permissions = {
            getattr(dep.call, "_required_permission")
            for dep in dependants
            if getattr(dep.call, "_required_permission", None) is not None
        }

        if key in PUBLIC_ROUTES:
            assert not has_auth, f"Public route {key!r} must not require authentication."
            assert not declared_permissions, (
                f"Public route {key!r} must not declare permissions."
            )
            continue

        expected_permission = active_matrix[key]
        assert has_auth, f"Protected route {key!r} does not depend on get_current_principal."
        assert declared_permissions == {expected_permission}, (
            f"Protected route {key!r} declared permissions {declared_permissions!r}, "
            f"expected {{{expected_permission!r}}}."
        )


def _build_matrix_settings() -> Settings:
    principals = tuple(
        AuthPrincipalConfig(
            principal_id=f"matrix-{ptype.value}",
            principal_type=ptype.value,
            token_digests=(SecretStr(hash_bearer_token(token)),),
        )
        for ptype, token in _TEST_TOKENS.items()
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=principals,
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
    )


@pytest.fixture
def matrix_env() -> Generator[tuple[FastAPI, TestClient, sessionmaker[Session]], None, None]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    application = create_app(settings=_build_matrix_settings())

    def _override_get_db() -> Generator[Session, None, None]:
        session = session_factory()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    application.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(application) as client:
            yield application, client, session_factory
    finally:
        application.dependency_overrides.clear()
        engine.dispose()


def _concrete_path_and_payload(method: str, path: str) -> tuple[str, dict[str, Any] | None]:
    sample_id = str(uuid.uuid4())
    concrete_path = (
        path.replace("{account_id}", sample_id)
        .replace("{approval_id}", sample_id)
        .replace("{beneficiary_id}", sample_id)
        .replace("{invoice_id}", sample_id)
        .replace("{payment_id}", sample_id)
        .replace("{transaction_id}", sample_id)
    )
    if method == "POST" and path == "/api/v1/accounts":
        return concrete_path, {
            "account_number": f"OP-MAT-{uuid.uuid4().hex[:8]}",
            "owner_name": "Matrix Test Owner",
            "account_type": "operating",
            "currency": "INR",
        }
    if method == "PATCH" and path == "/api/v1/accounts/{account_id}/status":
        return concrete_path, {"status": "frozen"}
    if method == "POST" and path == "/api/v1/beneficiaries":
        suffix = uuid.uuid4().hex[:8]
        return concrete_path, {
            "beneficiary_code": f"BEN-MAT-{suffix}",
            "legal_name": "Matrix Vendor Pvt Ltd",
            "display_name": "Matrix Vendor",
            "bank_name": "Simulated Bank",
            "bank_account_number": f"9911{suffix}",
            "routing_code": f"SIMB{suffix}",
            "currency": "INR",
            "is_allowlisted": True,
        }
    if method == "PATCH" and path == "/api/v1/beneficiaries/{beneficiary_id}/status":
        return concrete_path, {"status": "suspended"}
    if method == "POST" and path == "/api/v1/invoices":
        return concrete_path, {
            "invoice_number": f"INV-MAT-{uuid.uuid4().hex[:8]}",
            "beneficiary_id": str(uuid.uuid4()),
            "amount_minor": 10_000,
            "currency": "INR",
            "issued_date": "2026-12-01",
            "due_date": "2026-12-31",
            "description": "Matrix invoice",
        }
    if method == "PATCH" and path == "/api/v1/invoices/{invoice_id}/status":
        return concrete_path, {"status": "disputed"}
    if method == "POST" and path == "/api/v1/payments":
        return concrete_path, {
            "idempotency_key": f"idem-mat-{uuid.uuid4().hex[:10]}",
            "invoice_id": str(uuid.uuid4()),
            "beneficiary_id": str(uuid.uuid4()),
            "source_account_id": str(uuid.uuid4()),
            "amount_minor": 10_000,
            "currency": "INR",
        }
    if method == "POST" and path == "/api/v1/payments/{payment_id}/cancel":
        return concrete_path, {"cancellation_reason": "Matrix cancellation check"}
    if method == "POST" and path == "/api/v1/payments/{payment_id}/approve":
        return concrete_path, {}
    if method == "POST" and path == "/api/v1/payments/{payment_id}/reject":
        return concrete_path, {"rejection_reason": "Matrix rejection check"}
    if method == "POST" and path == "/api/v1/payments/{payment_id}/review":
        return concrete_path, {
            "decision": "rejected",
            "decision_reason": "Matrix Gate A review check",
        }
    if method == "POST" and path == "/api/v1/payments/{payment_id}/execute":
        return concrete_path, {
            "execution_idempotency_key": f"exec-mat-{uuid.uuid4().hex[:10]}",
        }
    if method == "POST" and path == "/api/v1/payments/{payment_id}/reconcile":
        return concrete_path, {}
    if method == "POST" and path == "/api/v1/payments/{payment_id}/reverse":
        return concrete_path, {
            "idempotency_key": f"rev-pay-mat-{uuid.uuid4().hex[:10]}",
            "reversal_reason": "Matrix payment reversal check",
        }
    if method == "POST" and path == "/api/v1/transactions/{transaction_id}/reverse":
        return concrete_path, {
            "idempotency_key": f"rev-tx-mat-{uuid.uuid4().hex[:10]}",
            "reversal_reason": "Matrix transaction reversal check",
        }
    if method == "POST" and path == "/api/v1/approvals/{approval_id}/revoke":
        return concrete_path, {"revocation_reason": "Matrix revocation check"}
    return concrete_path, None


def test_full_app_route_introspection_and_matrix_consistency() -> None:
    """Every registered FastAPI route is explicitly classified with auth and exact Permission."""
    application = create_app(settings=_build_matrix_settings())
    assert_app_route_permission_matrix(application)

    assert set(_EXPECTED_ALLOWED_PRINCIPALS.keys()) == set(ROUTE_PERMISSION_MATRIX.keys())
    for route_key, perm in ROUTE_PERMISSION_MATRIX.items():
        derived_allowed = frozenset(
            ptype
            for ptype in HTTP_PRINCIPAL_TYPES
            if perm in PRINCIPAL_TYPE_PERMISSIONS[ptype]
        )
        assert _EXPECTED_ALLOWED_PRINCIPALS[route_key] == derived_allowed


def test_unclassified_and_unpermissioned_routes_fail_matrix_audit() -> None:
    """Adding a route without matrix coverage or without require_permission fails detection."""
    app_with_unclassified = create_app(settings=_build_matrix_settings())

    @app_with_unclassified.get("/api/v1/unclassified-hidden", include_in_schema=False)
    def _hidden_route() -> dict[str, bool]:
        return {"ok": True}

    with pytest.raises(AssertionError, match="Unclassified route"):
        assert_app_route_permission_matrix(app_with_unclassified)

    # Router-included unclassified routes must also be detected via route-context expansion.
    unclassified_router = APIRouter(prefix="/api/v1/unclassified-router")

    @unclassified_router.get("/probe")
    def _router_probe() -> dict[str, bool]:
        return {"ok": True}

    app_with_router_unclassified = create_app(settings=_build_matrix_settings())
    app_with_router_unclassified.include_router(unclassified_router)
    with pytest.raises(AssertionError, match="Unclassified route"):
        assert_app_route_permission_matrix(app_with_router_unclassified)

    # Even if a route path were present in a matrix, missing require_permission fails.
    app_without_perm = create_app(settings=_build_matrix_settings())

    @app_without_perm.get("/api/v1/auth-only-probe")
    def _auth_only_route(
        _principal: Principal = Depends(get_current_principal),
    ) -> dict[str, bool]:
        return {"ok": True}

    extended_matrix = {
        **ROUTE_PERMISSION_MATRIX,
        ("GET", "/api/v1/auth-only-probe"): Permission.ACCOUNTS_READ,
    }
    with pytest.raises(AssertionError, match="declared permissions"):
        assert_app_route_permission_matrix(app_without_perm, matrix=extended_matrix)


def test_public_route_accessible_and_all_protected_routes_require_auth(
    matrix_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
) -> None:
    """Public /health allows unauthenticated access; all protected routes fail 401."""
    application, client, _ = matrix_env
    discovered = collect_app_routes(application)
    assert set(discovered.keys()) == set(PUBLIC_ROUTES) | set(
        ROUTE_PERMISSION_MATRIX.keys()
    )

    for method, path in discovered:
        concrete_path, payload = _concrete_path_and_payload(method, path)
        if (method, path) in PUBLIC_ROUTES:
            res = client.request(method, concrete_path)
            assert res.status_code == 200
            continue

        missing_res = client.request(method, concrete_path, json=payload)
        assert missing_res.status_code == 401
        assert missing_res.headers["www-authenticate"] == "Bearer"

        bad_res = client.request(
            method,
            concrete_path,
            json=payload,
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert bad_res.status_code == 401
        assert bad_res.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    ("method", "path"),
    sorted(ROUTE_PERMISSION_MATRIX.keys()),
)
@pytest.mark.parametrize(
    "principal_type",
    sorted(HTTP_PRINCIPAL_TYPES, key=lambda p: p.value),
)
def test_route_permission_matrix_across_all_principals(
    matrix_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
    method: str,
    path: str,
    principal_type: PrincipalType,
) -> None:
    """Every (route, principal) cell matches AUTHORIZATION_MODEL.md §5 with audited 403s."""
    _, client, session_factory = matrix_env
    required_perm = ROUTE_PERMISSION_MATRIX[(method, path)]
    should_allow = required_perm in PRINCIPAL_TYPE_PERMISSIONS[principal_type]
    concrete_path, payload = _concrete_path_and_payload(method, path)
    headers = {"Authorization": f"Bearer {_TEST_TOKENS[principal_type]}"}

    response = client.request(method, concrete_path, json=payload, headers=headers)

    if should_allow:
        assert response.status_code not in {401, 403, 405, 422, 500}, (
            f"Expected ALLOW dispatch for {(method, path)} as {principal_type.value}, "
            f"got {response.status_code}: {response.text}"
        )
    else:
        assert response.status_code == 403
        assert response.json() == {"detail": "Insufficient permissions."}

        with session_factory() as session:
            denied_events = list(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type == "auth.authorization.denied",
                        AuditEvent.outcome == AuditOutcome.DENIED.value,
                        AuditEvent.actor_type == principal_type.value,
                    )
                ).all()
            )
            assert any(
                ev.details.get("method") == method
                and ev.details.get("path") == concrete_path
                and ev.details.get("required_permission") == required_perm.value
                for ev in denied_events
            )
