"""Unit tests for Stage 3F Step 3: account authorization and policy configuration wiring."""

import json
import uuid

from fastapi import Depends
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest

from app.api.dependencies import (
    get_policy_configuration,
    get_policy_configuration_status,
)
from app.auth import (
    Permission,
    Principal,
    PrincipalType,
    get_current_principal,
    hash_bearer_token,
    require_permission,
)
from app.config import AuthPrincipalConfig, Settings
from app.main import create_app
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict

_POLICY_ENV_VARS: tuple[str, ...] = (
    "FINGUARD_BANK_POLICY_CONFIG_VERSION",
    "FINGUARD_BANK_POLICY_CURRENCY",
    "FINGUARD_BANK_POLICY_OVERDUE_INVOICE_VERDICT",
    "FINGUARD_BANK_POLICY_BENEFICIARY_COOLING_OFF_SECONDS",
    "FINGUARD_BANK_POLICY_COOLING_OFF_VIOLATION_VERDICT",
    "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_LIMIT_MINOR",
    "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_ENABLED",
    "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_THRESHOLD_MINOR",
    "FINGUARD_BANK_POLICY_PERIOD_SPEND_LIMIT_MINOR",
    "FINGUARD_BANK_POLICY_SPEND_WINDOW_SECONDS",
    "FINGUARD_BANK_POLICY_MIN_ACCOUNT_BALANCE_MINOR",
    "FINGUARD_BANK_POLICY_VELOCITY_MAX_COUNT",
    "FINGUARD_BANK_POLICY_VELOCITY_WINDOW_SECONDS",
    "FINGUARD_BANK_POLICY_VELOCITY_VIOLATION_VERDICT",
    "FINGUARD_BANK_POLICY_CROSS_INVOICE_DUPLICATE_CHECK_ENABLED",
    "FINGUARD_BANK_POLICY_DUPLICATE_HEURISTIC_WINDOW_SECONDS",
)


def _clear_policy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear all FINGUARD_BANK_POLICY_* environment variables."""
    for name in _POLICY_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def test_policy_configuration_loaded_from_env_into_app_state_and_dependency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid FINGUARD_BANK_POLICY_* env vars load once into app.state without per-request reloads."""
    _clear_policy_env(monkeypatch)
    monkeypatch.setenv("FINGUARD_BANK_POLICY_CONFIG_VERSION", "2026.12.19-step3")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_OVERDUE_INVOICE_VERDICT", "review")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_BENEFICIARY_COOLING_OFF_SECONDS", "86400")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_COOLING_OFF_VIOLATION_VERDICT", "deny")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_SINGLE_PAYMENT_LIMIT_MINOR", "10000000")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_ENABLED", "false")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_PERIOD_SPEND_LIMIT_MINOR", "20000000")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_SPEND_WINDOW_SECONDS", "86400")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_MIN_ACCOUNT_BALANCE_MINOR", "1000000")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_VELOCITY_MAX_COUNT", "5")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_VELOCITY_WINDOW_SECONDS", "3600")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_VELOCITY_VIOLATION_VERDICT", "deny")
    monkeypatch.setenv(
        "FINGUARD_BANK_POLICY_CROSS_INVOICE_DUPLICATE_CHECK_ENABLED", "true"
    )
    monkeypatch.setenv("FINGUARD_BANK_POLICY_DUPLICATE_HEURISTIC_WINDOW_SECONDS", "86400")

    app = create_app(Settings(environment="test", database_url=None, _env_file=None))

    @app.get("/_test/policy-state")
    def _inspect_policy(
        cfg: PolicyConfiguration | None = Depends(get_policy_configuration),
        status: str = Depends(get_policy_configuration_status),
    ) -> dict[str, object]:
        return {
            "status": status,
            "config_version": cfg.config_version if cfg is not None else None,
            "is_complete": cfg.is_complete if cfg is not None else None,
            "single_limit": cfg.single_payment_limit_minor if cfg is not None else None,
        }

    # Mutating env after create_app must not alter the app's loaded policy snapshot.
    monkeypatch.setenv("FINGUARD_BANK_POLICY_SINGLE_PAYMENT_LIMIT_MINOR", "999999999")

    with TestClient(app) as client:
        resp = client.get("/_test/policy-state")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "configured",
            "config_version": "2026.12.19-step3",
            "is_complete": True,
            "single_limit": 10_000_000,
        }

        health = client.get("/health")
        assert health.status_code == 200


def test_missing_and_incomplete_policy_configuration_preserve_no_invented_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing config stays unavailable; incomplete U2-U9 stays None without invented defaults."""
    _clear_policy_env(monkeypatch)
    app_missing = create_app(
        Settings(environment="test", database_url=None, _env_file=None)
    )
    assert app_missing.state.policy_config is None
    assert app_missing.state.policy_config_status == "missing"

    @app_missing.get("/_test/policy-state")
    def _inspect_missing(
        cfg: PolicyConfiguration | None = Depends(get_policy_configuration),
        status: str = Depends(get_policy_configuration_status),
    ) -> dict[str, object]:
        return {"has_config": cfg is not None, "status": status}

    with TestClient(app_missing) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/_test/policy-state").json() == {
            "has_config": False,
            "status": "missing",
        }

    # Incomplete config: only config_version is set -> U2-U9 remain None.
    monkeypatch.setenv("FINGUARD_BANK_POLICY_CONFIG_VERSION", "incomplete-v1")
    app_incomplete = create_app(
        Settings(environment="test", database_url=None, _env_file=None)
    )
    cfg = app_incomplete.state.policy_config
    assert isinstance(cfg, PolicyConfiguration)
    assert app_incomplete.state.policy_config_status == "configured"
    assert cfg.is_complete is False
    assert cfg.single_payment_limit_minor is None
    assert cfg.overdue_invoice_verdict is None
    assert cfg.min_account_balance_minor is None


def test_malformed_policy_configuration_fails_closed_without_exposing_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed FINGUARD_BANK_POLICY_* marks state invalid without crashing /health or leaking env values."""
    _clear_policy_env(monkeypatch)
    monkeypatch.setenv("FINGUARD_BANK_POLICY_CONFIG_VERSION", "bad-config-v1")
    monkeypatch.setenv("FINGUARD_BANK_POLICY_SINGLE_PAYMENT_LIMIT_MINOR", "-500")

    app = create_app(Settings(environment="test", database_url=None, _env_file=None))
    assert app.state.policy_config is None
    assert app.state.policy_config_status == "invalid"

    @app.get("/_test/policy-state")
    def _inspect_invalid(
        cfg: PolicyConfiguration | None = Depends(get_policy_configuration),
        status: str = Depends(get_policy_configuration_status),
    ) -> dict[str, object]:
        return {"has_config": cfg is not None, "status": status}

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert "-500" not in health.text
        assert "bad-config-v1" not in health.text

        state_resp = client.get("/_test/policy-state")
        assert state_resp.status_code == 200
        assert state_resp.json() == {"has_config": False, "status": "invalid"}


def test_distinct_app_instances_keep_isolated_policy_configurations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multiple FastAPI app instances do not share mutable policy configuration state."""
    _clear_policy_env(monkeypatch)
    cfg_a = PolicyConfiguration(
        config_version="app-a-v1",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
    )
    cfg_b = PolicyConfiguration(
        config_version="app-b-v2",
        overdue_invoice_verdict=PolicyVerdict.DENY,
    )
    base_settings = Settings(environment="test", database_url=None, _env_file=None)

    app_a = create_app(base_settings, policy_config=cfg_a)
    app_b = create_app(base_settings, policy_config=cfg_b)
    app_none = create_app(base_settings, policy_config=None)

    assert app_a.state.policy_config is cfg_a
    assert app_b.state.policy_config is cfg_b
    assert app_none.state.policy_config is None
    assert app_none.state.policy_config_status == "missing"


def test_authenticated_principal_carries_config_accounts_and_ignores_request_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HTTP authentication resolves server-configured authorized_account_ids and ignores request overrides."""
    _clear_policy_env(monkeypatch)
    allowed_acct = uuid.uuid4()
    other_acct = uuid.uuid4()
    agent_token = "agent-secret-token-for-step3-test-0001"
    op_token = "operator-secret-token-for-step3-test-0002"

    settings = Settings(
        environment="test",
        database_url=None,
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="agent-1",
                principal_type="agent_service",
                token_digests=(SecretStr(hash_bearer_token(agent_token)),),
                authorized_account_ids=(allowed_acct,),
            ),
            AuthPrincipalConfig(
                principal_id="op-empty",
                principal_type="operator",
                token_digests=(SecretStr(hash_bearer_token(op_token)),),
            ),
        ),
        _env_file=None,
    )
    app = create_app(settings, policy_config=None)

    @app.post(
        "/_test/principal-scope",
        dependencies=[Depends(require_permission(Permission.PAYMENTS_PROPOSE))],
    )
    def _inspect_principal(
        payload: dict[str, object],
        principal: Principal = Depends(get_current_principal),
    ) -> dict[str, object]:
        assert isinstance(payload, dict)
        return {
            "principal_id": principal.principal_id,
            "principal_type": principal.principal_type.value,
            "authorized_account_ids": sorted(
                str(uid) for uid in principal.authorized_account_ids
            ),
        }

    with TestClient(app) as client:
        # Request attempts to override authorized_account_ids via body and headers; ignored.
        resp_agent = client.post(
            "/_test/principal-scope",
            headers={
                "Authorization": f"Bearer {agent_token}",
                "X-Authorized-Accounts": json.dumps([str(other_acct)]),
            },
            json={"authorized_account_ids": [str(other_acct)], "wildcard": "*"},
        )
        assert resp_agent.status_code == 200
        assert resp_agent.json() == {
            "principal_id": "agent-1",
            "principal_type": "agent_service",
            "authorized_account_ids": [str(allowed_acct)],
        }

        # Principal with PAYMENTS_PROPOSE and omitted allowlist receives empty authorization.
        resp_empty = client.post(
            "/_test/principal-scope",
            headers={"Authorization": f"Bearer {op_token}"},
            json={"authorized_account_ids": [str(allowed_acct)]},
        )
        assert resp_empty.status_code == 200
        assert resp_empty.json() == {
            "principal_id": "op-empty",
            "principal_type": "operator",
            "authorized_account_ids": [],
        }
