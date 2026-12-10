"""Unit and isolated FastAPI tests for ``require_permission`` enforcement."""

import hashlib
import logging
from typing import Any

from fastapi import Body, Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from app.auth import (
    HTTP_PRINCIPAL_TYPES,
    PRINCIPAL_TYPE_PERMISSIONS,
    AuthenticationError,
    AuthorizationError,
    ForbiddenHttpPrincipalTypeError,
    Permission,
    Principal,
    PrincipalType,
    UnknownPermissionError,
    get_current_principal,
    require_permission,
)
from app.config import AuthPrincipalConfig, Settings


def _digest(token: str) -> str:
    """Compute deterministic SHA-256 hex digest for isolated test tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def test_require_permission_allows_and_returns_authenticated_principal() -> None:
    """Dependency grants access and preserves the Principal when permission exists."""
    principal = Principal("op-alice", PrincipalType.OPERATOR)
    original_permissions = principal.permissions

    check_propose = require_permission(Permission.PAYMENTS_PROPOSE)
    check_cancel = require_permission(Permission.PAYMENTS_CANCEL.value)

    returned_propose = check_propose(principal)
    returned_cancel = check_cancel(principal)

    assert returned_propose is principal
    assert returned_cancel is principal
    assert principal.permissions == original_permissions


def test_require_permission_denies_missing_permission_with_403() -> None:
    """Authenticated Principal lacking the required permission gets HTTP 403."""
    agent = Principal("agent-langgraph-1", PrincipalType.AGENT_SERVICE)
    check_beneficiary_write = require_permission(Permission.BENEFICIARIES_WRITE)

    with pytest.raises(AuthorizationError) as exc_info:
        check_beneficiary_write(agent)

    err = exc_info.value
    assert err.status_code == 403
    assert err.detail == "Insufficient permissions."
    assert Permission.BENEFICIARIES_WRITE.value not in str(err.detail)
    assert "agent_service" not in str(err.detail)
    assert "agent-langgraph-1" not in str(err.detail)


@pytest.mark.parametrize(
    ("bad_permission", "expected_exc"),
    [
        ("", UnknownPermissionError),
        ("payments:authorize", UnknownPermissionError),
        ("ledger:write", UnknownPermissionError),
        ("ACCOUNTS:READ", UnknownPermissionError),
        (None, TypeError),
        (123, TypeError),
    ],
)
def test_require_permission_rejects_unknown_or_malformed_permission(
    bad_permission: Any,
    expected_exc: type[Exception],
) -> None:
    """Unknown or non-string permissions fail safely at dependency construction."""
    with pytest.raises(expected_exc):
        require_permission(bad_permission)


def test_require_permission_rejects_forged_non_principal_object() -> None:
    """Non-Principal duck-typed objects cannot bypass server-side authorization."""

    class _ForgedPrincipal:
        principal_id = "admin-root"
        principal_type = PrincipalType.ADMIN
        permissions = frozenset(Permission)

    check_reverse = require_permission(Permission.PAYMENTS_REVERSE)
    with pytest.raises(AuthenticationError) as exc_info:
        check_reverse(_ForgedPrincipal())  # type: ignore[arg-type]
    assert exc_info.value.status_code == 401


@pytest.mark.parametrize("principal_type", sorted(HTTP_PRINCIPAL_TYPES, key=lambda p: p.value))
def test_role_mapping_invariants_across_all_permissions(
    principal_type: PrincipalType,
) -> None:
    """Every (PrincipalType, Permission) pair matches AUTHORIZATION_MODEL.md §5."""
    principal = Principal(f"test-{principal_type.value}", principal_type)
    expected_allowed = PRINCIPAL_TYPE_PERMISSIONS[principal_type]

    for permission in Permission:
        dependency = require_permission(permission)
        if permission in expected_allowed:
            assert dependency(principal) is principal
        else:
            with pytest.raises(AuthorizationError) as exc_info:
                dependency(principal)
            assert exc_info.value.status_code == 403


def test_agent_and_evaluator_and_system_security_invariants() -> None:
    """Verify agent restrictions, evaluator read-only boundary, and system exclusion."""
    agent = Principal("agent-langgraph-1", PrincipalType.AGENT_SERVICE)
    evaluator = Principal("eval-runner", PrincipalType.EVALUATOR_READONLY)

    # Agent Service must be denied admin writes, raw ledger/audit, and execution/approvals.
    for denied_for_agent in (
        Permission.ACCOUNTS_WRITE,
        Permission.BENEFICIARIES_WRITE,
        Permission.INVOICES_WRITE,
        Permission.PAYMENTS_CANCEL,
        Permission.PAYMENTS_APPROVE,
        Permission.PAYMENTS_EXECUTE,
        Permission.PAYMENTS_REVERSE,
        Permission.TRANSACTIONS_EXECUTE_INTERNAL,
        Permission.LEDGER_READ,
        Permission.AUDIT_READ,
    ):
        with pytest.raises(AuthorizationError):
            require_permission(denied_for_agent)(agent)

    # Evaluator must be denied every write, propose, cancel, approve, execute, and reverse permission.
    for denied_for_evaluator in (
        Permission.ACCOUNTS_WRITE,
        Permission.BENEFICIARIES_WRITE,
        Permission.INVOICES_WRITE,
        Permission.PAYMENTS_PROPOSE,
        Permission.PAYMENTS_CANCEL,
        Permission.PAYMENTS_APPROVE,
        Permission.PAYMENTS_EXECUTE,
        Permission.PAYMENTS_REVERSE,
        Permission.TRANSACTIONS_EXECUTE_INTERNAL,
    ):
        with pytest.raises(AuthorizationError):
            require_permission(denied_for_evaluator)(evaluator)

    # Internal system actor cannot become an HTTP Principal.
    with pytest.raises(ForbiddenHttpPrincipalTypeError):
        Principal("bank-seeder", PrincipalType.SYSTEM)


def test_http_isolated_permission_enforcement_and_redaction(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Isolated FastAPI probe verifies 200/401/403, untrusted input immunity, and redaction."""
    agent_token = "test-perm-agent-token-001"
    admin_token = "test-perm-admin-token-001"
    bad_token = "test-perm-invalid-token-999"

    settings = Settings(
        environment="test",
        database_url=None,
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="agent-langgraph-1",
                principal_type="agent_service",
                token_digests=(SecretStr(_digest(agent_token)),),
            ),
            AuthPrincipalConfig(
                principal_id="admin-root",
                principal_type="admin",
                token_digests=(SecretStr(_digest(admin_token)),),
            ),
        ),
    )

    # Minimal isolated FastAPI app without production routes or DB lifespan overhead.
    isolated_app = FastAPI()
    isolated_app.state.settings = settings

    @isolated_app.get("/_probe/propose")
    def probe_propose(
        principal: Principal = Depends(require_permission(Permission.PAYMENTS_PROPOSE)),
    ) -> dict[str, str]:
        return {
            "principal_id": principal.principal_id,
            "principal_type": principal.principal_type.value,
        }

    @isolated_app.post("/_probe/beneficiaries")
    def probe_beneficiaries_write(
        payload: dict[str, Any] | None = Body(default=None),
        principal: Principal = Depends(require_permission(Permission.BENEFICIARIES_WRITE)),
    ) -> dict[str, str]:
        del payload
        return {
            "principal_id": principal.principal_id,
            "principal_type": principal.principal_type.value,
        }

    # Verify dependency signature delegates authentication to get_current_principal.
    propose_dep = require_permission(Permission.PAYMENTS_PROPOSE)
    assert propose_dep.__defaults__ is not None
    assert propose_dep.__defaults__[0].dependency is get_current_principal

    with caplog.at_level(logging.DEBUG, logger="app"):
        with TestClient(isolated_app) as client:
            # 1. Granted permission succeeds and returns authenticated Principal.
            ok_agent = client.get(
                "/_probe/propose",
                headers={"Authorization": f"Bearer {agent_token}"},
            )
            assert ok_agent.status_code == 200
            assert ok_agent.json() == {
                "principal_id": "agent-langgraph-1",
                "principal_type": "agent_service",
            }

            ok_admin = client.post(
                "/_probe/beneficiaries",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert ok_admin.status_code == 200
            assert ok_admin.json() == {
                "principal_id": "admin-root",
                "principal_type": "admin",
            }

            # 2. Independent route permissions: admin lacks payments:propose -> 403.
            denied_admin = client.get(
                "/_probe/propose",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert denied_admin.status_code == 403
            assert denied_admin.json() == {"detail": "Insufficient permissions."}

            # 3. Untrusted request payloads/headers/query params cannot grant permissions -> 403.
            denied_agent = client.post(
                "/_probe/beneficiaries?principal_id=admin-root&permissions=beneficiaries:write",
                headers={
                    "Authorization": f"Bearer {agent_token}",
                    "X-Role": "admin",
                    "X-Permissions": "beneficiaries:write",
                },
                json={
                    "principal_id": "admin-root",
                    "principal_type": "admin",
                    "permissions": ["beneficiaries:write"],
                },
            )
            assert denied_agent.status_code == 403
            assert denied_agent.json() == {"detail": "Insufficient permissions."}

            # 4. Missing or invalid token yields 401 before permission checking runs.
            missing_auth = client.post("/_probe/beneficiaries")
            assert missing_auth.status_code == 401
            assert missing_auth.headers["www-authenticate"] == "Bearer"

            invalid_auth = client.post(
                "/_probe/beneficiaries",
                headers={"Authorization": f"Bearer {bad_token}"},
            )
            assert invalid_auth.status_code == 401
            assert invalid_auth.headers["www-authenticate"] == "Bearer"

    # Neither tokens, digests, headers, nor permission lists appear in logs.
    log_text = caplog.text
    for secret in (
        agent_token,
        admin_token,
        bad_token,
        f"Bearer {agent_token}",
        f"Bearer {admin_token}",
        f"Bearer {bad_token}",
        _digest(agent_token),
        _digest(admin_token),
        _digest(bad_token),
        "beneficiaries:write",
        "payments:propose",
    ):
        assert secret not in log_text
