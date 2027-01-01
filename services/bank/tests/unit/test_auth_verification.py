"""Unit tests for configuration-backed opaque bearer-token verification."""

import hashlib
import hmac
import json
import logging
from typing import Any

from pydantic import SecretStr, ValidationError
from pydantic_settings import SettingsError
import pytest

from app import auth as auth_module
from app.auth import (
    PRINCIPAL_TYPE_PERMISSIONS,
    AuthenticationConfigError,
    AuthenticationError,
    BearerTokenVerifier,
    PrincipalType,
    extract_bearer_token,
    hash_bearer_token,
)
from app.config import AuthPrincipalConfig, Settings, get_settings


def _digest(token: str) -> str:
    """Compute deterministic SHA-256 hex digest for test fixtures."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _make_auth_settings(
    entries: list[dict[str, Any]],
) -> Settings:
    """Build isolated Settings containing configured principals and token digests."""
    configs = tuple(AuthPrincipalConfig(**entry) for entry in entries)
    return Settings(environment="test", auth_principals=configs)


def test_env_configuration_loads_principal_digests_and_masks_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FINGUARD_BANK_AUTH_PRINCIPALS loads SHA-256 digests and masks SecretStr values."""
    token_agent = "test-opaque-agent-token-001"
    token_op = "test-opaque-operator-token-001"
    digest_agent = _digest(token_agent)
    digest_op = _digest(token_op)

    payload = json.dumps(
        [
            {
                "principal_id": "agent-langgraph-1",
                "principal_type": "agent_service",
                "token_digests": [digest_agent],
            },
            {
                "principal_id": "op-alice",
                "principal_type": "operator",
                "token_digests": [digest_op],
            },
        ]
    )
    monkeypatch.setenv("FINGUARD_BANK_AUTH_PRINCIPALS", payload)

    settings = get_settings()
    verifier = BearerTokenVerifier.from_settings(settings)

    assert verifier.is_configured is True
    assert digest_agent not in repr(settings)
    assert digest_op not in str(settings)
    assert token_agent not in repr(settings)
    assert token_op not in str(settings)

    agent = verifier.verify_authorization_header(f"Bearer {token_agent}")
    operator = verifier.verify_authorization_header(f"Bearer {token_op}")

    assert agent.principal_id == "agent-langgraph-1"
    assert agent.principal_type is PrincipalType.AGENT_SERVICE
    assert agent.permissions == PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.AGENT_SERVICE]
    assert operator.principal_id == "op-alice"
    assert operator.principal_type is PrincipalType.OPERATOR
    assert operator.permissions == PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.OPERATOR]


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
def test_valid_bearer_token_resolves_principal_and_server_permissions(
    principal_id: str,
    principal_type: PrincipalType,
) -> None:
    """Valid bearer tokens resolve exact principal_id, type, and mapped permissions."""
    raw_token = f"test-token-for-{principal_type.value}-32bytes"
    settings = _make_auth_settings(
        [
            {
                "principal_id": principal_id,
                "principal_type": principal_type.value,
                "token_digests": [_digest(raw_token)],
            }
        ]
    )
    verifier = BearerTokenVerifier.from_settings(settings)

    principal = verifier.verify_authorization_header(f"Bearer {raw_token}")

    assert principal.principal_id == principal_id
    assert principal.principal_type is principal_type
    assert principal.permissions == PRINCIPAL_TYPE_PERMISSIONS[principal_type]


def test_bearer_scheme_is_case_insensitive_for_valid_token() -> None:
    """HTTP Bearer scheme matching accepts lowercase 'bearer' with valid token."""
    raw_token = "test-operator-token-case-check"
    verifier = BearerTokenVerifier.from_settings(
        _make_auth_settings(
            [
                {
                    "principal_id": "op-alice",
                    "principal_type": "operator",
                    "token_digests": [_digest(raw_token)],
                }
            ]
        )
    )

    principal = verifier.verify_authorization_header(f"bearer {raw_token}")
    assert principal.principal_id == "op-alice"


def test_multi_digest_rotation_lifecycle_and_principal_isolation() -> None:
    """Multiple digests support zero-downtime rotation without cross-principal sharing."""
    old_op_token = "test-operator-token-old-v1"
    new_op_token = "test-operator-token-new-v2"
    approver_token = "test-approver-token-v1"

    # Phase 1: Both old and new operator digests active simultaneously.
    both_active_settings = _make_auth_settings(
        [
            {
                "principal_id": "op-alice",
                "principal_type": "operator",
                "token_digests": [_digest(old_op_token), _digest(new_op_token)],
            },
            {
                "principal_id": "appr-bob",
                "principal_type": "approver",
                "token_digests": [_digest(approver_token)],
            },
        ]
    )
    both_verifier = BearerTokenVerifier.from_settings(both_active_settings)

    from_old = both_verifier.verify_authorization_header(f"Bearer {old_op_token}")
    from_new = both_verifier.verify_authorization_header(f"Bearer {new_op_token}")
    from_approver = both_verifier.verify_authorization_header(f"Bearer {approver_token}")

    assert from_old == from_new
    assert from_old.principal_id == "op-alice"
    assert from_old.principal_type is PrincipalType.OPERATOR
    assert from_approver.principal_id == "appr-bob"
    assert from_approver.principal_type is PrincipalType.APPROVER

    # Phase 2: Old digest retired; only new digest remains valid.
    rotated_settings = _make_auth_settings(
        [
            {
                "principal_id": "op-alice",
                "principal_type": "operator",
                "token_digests": [_digest(new_op_token)],
            },
            {
                "principal_id": "appr-bob",
                "principal_type": "approver",
                "token_digests": [_digest(approver_token)],
            },
        ]
    )
    rotated_verifier = BearerTokenVerifier.from_settings(rotated_settings)

    with pytest.raises(AuthenticationError) as old_exc:
        rotated_verifier.verify_authorization_header(f"Bearer {old_op_token}")
    assert old_exc.value.status_code == 401

    still_valid = rotated_verifier.verify_authorization_header(f"Bearer {new_op_token}")
    assert still_valid.principal_id == "op-alice"

    # Approver token cannot resolve as operator or any other principal.
    resolved_approver = rotated_verifier.verify_authorization_header(
        f"Bearer {approver_token}"
    )
    assert resolved_approver.principal_id != "op-alice"
    assert resolved_approver.principal_type is PrincipalType.APPROVER


@pytest.mark.parametrize(
    "bad_header",
    [
        None,
        "",
        "   ",
        "Basic dXNlcjpwYXNz",
        "Token some-token",
        "Bearer",
        "Bearer ",
        "Bearer    ",
        " Bearer test-token",
        "Bearer  test-token",
        "Bearer test token",
        "Bearer\ttest-token",
        "Bearer test\ntoken",
        "Bearer test\x00token",
        123,
    ],
)
def test_missing_or_malformed_authorization_header_fails_closed_401(
    bad_header: Any,
) -> None:
    """Missing or malformed Authorization headers fail closed with HTTP 401."""
    verifier = BearerTokenVerifier.from_settings(
        _make_auth_settings(
            [
                {
                    "principal_id": "op-alice",
                    "principal_type": "operator",
                    "token_digests": [_digest("test-valid-token")],
                }
            ]
        )
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verifier.verify_authorization_header(bad_header)

    assert exc_info.value.status_code == 401
    assert exc_info.value.headers == {"WWW-Authenticate": "Bearer"}


@pytest.mark.parametrize("bad_token", [None, "", "   ", "tok en", "tok\nen", 99])
def test_invalid_or_empty_token_fails_closed_401(bad_token: Any) -> None:
    """Empty, whitespace, non-string, or unmatched tokens fail closed with 401."""
    verifier = BearerTokenVerifier.from_settings(
        _make_auth_settings(
            [
                {
                    "principal_id": "op-alice",
                    "principal_type": "operator",
                    "token_digests": [_digest("test-valid-token")],
                }
            ]
        )
    )

    with pytest.raises(AuthenticationError) as exc_info:
        verifier.verify_token(bad_token)
    assert exc_info.value.status_code == 401

    with pytest.raises(AuthenticationError) as unmatched_exc:
        verifier.verify_token("wrong-token-value")
    assert unmatched_exc.value.status_code == 401


def test_empty_auth_configuration_fails_closed_with_401(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unconfigured/empty auth_principals must fail closed with HTTP 401."""
    monkeypatch.delenv("FINGUARD_BANK_AUTH_PRINCIPALS", raising=False)
    empty_settings = Settings(environment="test", _env_file=None)
    verifier = BearerTokenVerifier.from_settings(empty_settings)

    assert verifier.is_configured is False
    with pytest.raises(AuthenticationError) as exc_info:
        verifier.verify_authorization_header("Bearer any-token-at-all")
    assert exc_info.value.status_code == 401


def test_explicit_empty_auth_principals_ignores_env_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit auth_principals=() stays unconfigured even if env vars are set."""
    raw_token = "test-env-leakage-token-001"
    monkeypatch.setenv(
        "FINGUARD_BANK_AUTH_PRINCIPALS",
        json.dumps(
            [
                {
                    "principal_id": "op-alice",
                    "principal_type": "operator",
                    "token_digests": [_digest(raw_token)],
                }
            ]
        ),
    )

    isolated_settings = Settings(
        environment="test",
        auth_principals=(),
        _env_file=None,
    )
    verifier = BearerTokenVerifier.from_settings(isolated_settings)

    assert verifier.is_configured is False
    with pytest.raises(AuthenticationError) as exc_info:
        verifier.verify_authorization_header(f"Bearer {raw_token}")
    assert exc_info.value.status_code == 401


@pytest.mark.parametrize(
    "bad_digest",
    [
        "plaintext-bearer-token-not-hashed",
        "short-hex",
        "a" * 63,
        "a" * 65,
        "A" * 64,  # uppercase hex rejected; must be lowercase 64-char SHA-256 hex
        "g" * 64,
        " " * 64,
        "",
    ],
)
def test_malformed_or_plaintext_configured_digest_rejected(bad_digest: str) -> None:
    """Plaintext tokens and malformed digests must be rejected in config and verifier."""
    with pytest.raises(ValidationError) as val_exc:
        AuthPrincipalConfig(
            principal_id="op-alice",
            principal_type="operator",
            token_digests=(SecretStr(bad_digest),),
        )
    if bad_digest:
        assert bad_digest not in str(val_exc.value)

    class _BypassConfig:
        principal_id = "op-alice"
        principal_type = "operator"
        token_digests = (bad_digest,)

    with pytest.raises(AuthenticationConfigError) as cfg_exc:
        BearerTokenVerifier([_BypassConfig()])
    if bad_digest:
        assert bad_digest not in str(cfg_exc.value)


def test_invalid_principal_configs_and_shared_digests_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown types, system principal, empty digests, duplicates, and extra fields fail."""
    valid_digest = _digest("test-token-1")
    other_digest = _digest("test-token-2")

    # system cannot be configured for HTTP authentication.
    with pytest.raises(ValidationError):
        AuthPrincipalConfig(
            principal_id="bank-seeder",
            principal_type="system",
            token_digests=(SecretStr(valid_digest),),
        )

    # Unknown principal type rejected.
    with pytest.raises(ValidationError):
        AuthPrincipalConfig(
            principal_id="mystery-1",
            principal_type="superuser",
            token_digests=(SecretStr(valid_digest),),
        )

    # Empty token_digests rejected.
    with pytest.raises(ValidationError):
        AuthPrincipalConfig(
            principal_id="op-alice",
            principal_type="operator",
            token_digests=(),
        )

    # Untrusted extra fields such as permissions cannot be supplied in config.
    with pytest.raises(ValidationError):
        AuthPrincipalConfig(  # type: ignore[call-arg]
            principal_id="agent-langgraph-1",
            principal_type="agent_service",
            token_digests=(SecretStr(valid_digest),),
            permissions=["payments:reverse", "beneficiaries:write"],
        )

    # Duplicate digest within the same principal rejected.
    with pytest.raises(ValidationError):
        AuthPrincipalConfig(
            principal_id="op-alice",
            principal_type="operator",
            token_digests=(SecretStr(valid_digest), SecretStr(valid_digest)),
        )

    # Shared digest across distinct principals rejected.
    with pytest.raises(ValidationError):
        Settings(
            environment="test",
            auth_principals=(
                AuthPrincipalConfig(
                    principal_id="op-alice",
                    principal_type="operator",
                    token_digests=(SecretStr(valid_digest),),
                ),
                AuthPrincipalConfig(
                    principal_id="admin-root",
                    principal_type="admin",
                    token_digests=(SecretStr(valid_digest),),
                ),
            ),
        )

    # Duplicate principal_id entries rejected.
    with pytest.raises(ValidationError):
        Settings(
            environment="test",
            auth_principals=(
                AuthPrincipalConfig(
                    principal_id="op-alice",
                    principal_type="operator",
                    token_digests=(SecretStr(valid_digest),),
                ),
                AuthPrincipalConfig(
                    principal_id="op-alice",
                    principal_type="operator",
                    token_digests=(SecretStr(other_digest),),
                ),
            ),
        )

    # Malformed env JSON fails closed on Settings load.
    monkeypatch.setenv("FINGUARD_BANK_AUTH_PRINCIPALS", "{not-valid-json")
    with pytest.raises((ValidationError, SettingsError)):
        get_settings()


def test_verification_uses_hmac_compare_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Digest verification must compare SHA-256 digests using hmac.compare_digest."""
    token_a = "test-agent-secret-token-alpha"
    token_b = "test-operator-secret-token-beta"
    digest_a = _digest(token_a)
    digest_b = _digest(token_b)

    verifier = BearerTokenVerifier.from_settings(
        _make_auth_settings(
            [
                {
                    "principal_id": "agent-langgraph-1",
                    "principal_type": "agent_service",
                    "token_digests": [digest_a],
                },
                {
                    "principal_id": "op-alice",
                    "principal_type": "operator",
                    "token_digests": [digest_b],
                },
            ]
        )
    )

    observed_calls: list[tuple[str, str]] = []
    real_compare_digest = hmac.compare_digest

    def _spy_compare_digest(lhs: Any, rhs: Any) -> bool:
        observed_calls.append((lhs, rhs))
        return real_compare_digest(lhs, rhs)

    monkeypatch.setattr(auth_module.hmac, "compare_digest", _spy_compare_digest)

    principal = verifier.verify_authorization_header(f"Bearer {token_a}")

    assert principal.principal_id == "agent-langgraph-1"
    assert observed_calls == [
        (hash_bearer_token(token_a), digest_a),
        (hash_bearer_token(token_a), digest_b),
    ]


def test_authorization_header_token_and_digests_never_leak_in_logs_or_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Logs and 401 exceptions must never contain headers, tokens, or SHA-256 digests."""
    configured_token = "test-valid-secret-token-987654"
    configured_digest = _digest(configured_token)
    bad_token = "attacker-supplied-secret-token-123456"
    bad_digest = _digest(bad_token)
    bad_header = f"Bearer {bad_token}"
    malformed_header = f"Basic {bad_token}"

    verifier = BearerTokenVerifier.from_settings(
        _make_auth_settings(
            [
                {
                    "principal_id": "admin-root",
                    "principal_type": "admin",
                    "token_digests": [configured_digest],
                }
            ]
        )
    )

    with caplog.at_level(logging.DEBUG):
        for header in (bad_header, malformed_header, None):
            with pytest.raises(AuthenticationError) as exc_info:
                verifier.verify_authorization_header(header)

            err = exc_info.value
            serialized_err = f"{err.status_code} {err.detail} {err.headers} {err!r}"
            assert bad_token not in serialized_err
            assert bad_digest not in serialized_err
            assert configured_token not in serialized_err
            assert configured_digest not in serialized_err
            assert "admin-root" not in serialized_err

        # Also verify extract_bearer_token logs nothing sensitive on failure.
        with pytest.raises(AuthenticationError):
            extract_bearer_token(malformed_header)

    log_text = caplog.text
    assert bad_token not in log_text
    assert bad_digest not in log_text
    assert configured_token not in log_text
    assert configured_digest not in log_text
    assert bad_header not in log_text
    assert malformed_header not in log_text
    assert "admin-root" not in log_text
