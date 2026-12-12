"""Integration tests for FastAPI bearer-token authentication dependency."""

import hashlib
import logging
from typing import Any

from fastapi import Body, Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
import pytest

from app.auth import (
    PRINCIPAL_TYPE_PERMISSIONS,
    BearerTokenVerifier,
    Principal,
    PrincipalType,
    get_current_principal,
)
from app.config import AuthPrincipalConfig, Settings
from app.main import create_app


def _digest(token: str) -> str:
    """Compute deterministic SHA-256 hex digest for isolated test tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _isolated_settings(**overrides: Any) -> Settings:
    """Construct isolated test Settings decoupled from host database env vars."""
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        _env_file=None,
        **overrides,
    )


def _build_test_app_with_probe(settings: Settings) -> FastAPI:
    """Create a Bank Service app instance with an isolated test-only probe route."""
    application = create_app(settings=settings)

    @application.get("/_test/whoami")
    def whoami_get(
        principal: Principal = Depends(get_current_principal),
    ) -> dict[str, Any]:
        return {
            "principal_id": principal.principal_id,
            "principal_type": principal.principal_type.value,
            "permissions": sorted(perm.value for perm in principal.permissions),
        }

    @application.post("/_test/whoami")
    def whoami_post(
        payload: dict[str, Any] | None = Body(default=None),
        principal: Principal = Depends(get_current_principal),
    ) -> dict[str, Any]:
        del payload
        return {
            "principal_id": principal.principal_id,
            "principal_type": principal.principal_type.value,
            "permissions": sorted(perm.value for perm in principal.permissions),
        }

    return application


@pytest.mark.parametrize(
    ("principal_id", "principal_type"),
    [
        ("agent-langgraph-1", PrincipalType.AGENT_SERVICE),
        ("op-alice", PrincipalType.OPERATOR),
        ("appr-bob", PrincipalType.APPROVER),
        ("admin-root", PrincipalType.ADMIN),
        ("eval-runner", PrincipalType.EVALUATOR_READONLY),
    ],
)
def test_dependency_resolves_authenticated_principal_and_permissions(
    principal_id: str,
    principal_type: PrincipalType,
) -> None:
    """Valid bearer token resolves exact Principal identity and mapped permissions."""
    token = f"test-http-token-{principal_type.value}"
    settings = _isolated_settings(
        auth_principals=(
            AuthPrincipalConfig(
                principal_id=principal_id,
                principal_type=principal_type.value,
                token_digests=(SecretStr(_digest(token)),),
            ),
        ),
    )
    application = _build_test_app_with_probe(settings)

    with TestClient(application) as client:
        response = client.get(
            "/_test/whoami",
            headers={"Authorization": f"Bearer {token}"},
        )
        health_response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "principal_id": principal_id,
        "principal_type": principal_type.value,
        "permissions": sorted(
            perm.value for perm in PRINCIPAL_TYPE_PERMISSIONS[principal_type]
        ),
    }
    assert health_response.status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": ""},
        {"Authorization": "   "},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer "},
        {"Authorization": "Bearer    "},
        {"Authorization": "Bearer  test-token"},
        {"Authorization": "Bearer invalid tok"},
        {"Authorization": "Bearer unknown-token-value"},
    ],
)
def test_dependency_rejects_missing_malformed_or_unknown_credentials_with_401(
    headers: dict[str, str],
) -> None:
    """Missing, malformed, empty, or unmatched headers fail closed with HTTP 401."""
    settings = _isolated_settings(
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="op-alice",
                principal_type="operator",
                token_digests=(SecretStr(_digest("test-valid-operator-token")),),
            ),
        ),
    )
    application = _build_test_app_with_probe(settings)

    with TestClient(application) as client:
        response = client.get("/_test/whoami", headers=headers)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Authentication required."}


def test_dependency_rejects_duplicate_authorization_headers_with_401() -> None:
    """Multiple Authorization headers in a single request must fail closed."""
    valid_token = "test-valid-operator-token"
    settings = _isolated_settings(
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="op-alice",
                principal_type="operator",
                token_digests=(SecretStr(_digest(valid_token)),),
            ),
        ),
    )
    application = _build_test_app_with_probe(settings)

    with TestClient(application) as client:
        response = client.get(
            "/_test/whoami",
            headers=[
                ("Authorization", f"Bearer {valid_token}"),
                ("Authorization", f"Bearer {valid_token}"),
            ],
        )

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_dependency_fails_closed_when_no_principals_configured() -> None:
    """Requests fail closed with 401 when auth_principals is empty."""
    application = _build_test_app_with_probe(_isolated_settings())

    with TestClient(application) as client:
        response = client.get(
            "/_test/whoami",
            headers={"Authorization": "Bearer any-token"},
        )

    assert response.status_code == 401
    assert response.json() == {"detail": "Authentication required."}


def test_system_identity_cannot_authenticate_via_http() -> None:
    """Internal system actor cannot be configured or used as an HTTP Principal."""
    with pytest.raises(ValidationError):
        _isolated_settings(
            auth_principals=(
                AuthPrincipalConfig(
                    principal_id="bank-seeder",
                    principal_type="system",
                    token_digests=(SecretStr(_digest("system-seed-token")),),
                ),
            ),
        )


def test_untrusted_request_fields_cannot_override_principal_or_permissions() -> None:
    """Query params, JSON bodies, and custom headers never override Principal/permissions."""
    agent_token = "test-agent-isolated-token"
    settings = _isolated_settings(
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="agent-langgraph-1",
                principal_type="agent_service",
                token_digests=(SecretStr(_digest(agent_token)),),
            ),
        ),
    )
    application = _build_test_app_with_probe(settings)

    with TestClient(application) as client:
        response = client.post(
            "/_test/whoami?principal_id=admin-root&principal_type=admin&permissions=payments:reverse",
            headers={
                "Authorization": f"Bearer {agent_token}",
                "X-Role": "admin",
                "X-Principal-Id": "admin-root",
                "X-Principal-Type": "admin",
                "X-Permissions": "beneficiaries:write,payments:reverse",
            },
            json={
                "principal_id": "admin-root",
                "principal_type": "admin",
                "permissions": ["beneficiaries:write", "payments:reverse", "ledger:read"],
            },
        )

    assert response.status_code == 200
    assert response.json() == {
        "principal_id": "agent-langgraph-1",
        "principal_type": "agent_service",
        "permissions": sorted(
            perm.value
            for perm in PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.AGENT_SERVICE]
        ),
    }


def test_dependency_delegates_to_bearer_token_verifier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_current_principal delegates verification directly to BearerTokenVerifier."""
    token = "test-delegation-check-token"
    settings = _isolated_settings(
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="appr-bob",
                principal_type="approver",
                token_digests=(SecretStr(_digest(token)),),
            ),
        ),
    )
    application = _build_test_app_with_probe(settings)

    seen_headers: list[object] = []
    original_verify = BearerTokenVerifier.verify_authorization_header

    def _spy_verify(self: BearerTokenVerifier, authorization_header: object) -> Principal:
        seen_headers.append(authorization_header)
        return original_verify(self, authorization_header)

    monkeypatch.setattr(
        BearerTokenVerifier,
        "verify_authorization_header",
        _spy_verify,
    )

    with TestClient(application) as client:
        response = client.get(
            "/_test/whoami",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 200
    assert response.json()["principal_id"] == "appr-bob"
    assert seen_headers == [f"Bearer {token}"]
    assert isinstance(application.state.bearer_token_verifier, BearerTokenVerifier)


def test_dependency_redacts_authorization_headers_and_tokens_from_logs_and_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Failed HTTP auth must not expose Authorization headers, tokens, or digests."""
    valid_token = "test-configured-admin-secret-token"
    valid_digest = _digest(valid_token)
    bad_token = "attacker-probe-secret-token-xyz"
    bad_digest = _digest(bad_token)
    bad_header = f"Bearer {bad_token}"
    basic_header = f"Basic {bad_token}"

    settings = _isolated_settings(
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="admin-root",
                principal_type="admin",
                token_digests=(SecretStr(valid_digest),),
            ),
        ),
    )
    application = _build_test_app_with_probe(settings)

    with caplog.at_level(logging.DEBUG):
        with TestClient(application) as client:
            for hdr in (bad_header, basic_header):
                resp = client.get("/_test/whoami", headers={"Authorization": hdr})
                assert resp.status_code == 401
                body_text = resp.text
                assert bad_token not in body_text
                assert bad_digest not in body_text
                assert valid_token not in body_text
                assert valid_digest not in body_text
                assert "admin-root" not in body_text

            missing_resp = client.get("/_test/whoami")
            assert missing_resp.status_code == 401

    log_text = caplog.text
    assert bad_token not in log_text
    assert bad_digest not in log_text
    assert valid_token not in log_text
    assert valid_digest not in log_text
    assert bad_header not in log_text
    assert basic_header not in log_text
    assert "admin-root" not in log_text
