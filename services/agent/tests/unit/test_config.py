"""Unit tests for AgentSettings validation and credential isolation."""

from __future__ import annotations

from pydantic import ValidationError
import pytest

from app.config import AgentSettings, get_settings


def _clear_agent_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "AGENT_SERVICE_NAME",
        "AGENT_SERVICE_VERSION",
        "AGENT_ENVIRONMENT",
        "AGENT_DEBUG",
        "AGENT_LOG_LEVEL",
        "AGENT_PORT",
        "AGENT_BANK_API_BASE_URL",
        "AGENT_BANK_API_TOKEN",
        "AGENT_BANK_CONNECT_TIMEOUT_SECONDS",
        "AGENT_BANK_REQUEST_TIMEOUT_SECONDS",
        "BANK_API_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)


def test_loads_valid_env_configuration_and_masks_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    secret = "super-scoped-agent-token-xyz-987654321"
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000/")
    monkeypatch.setenv("BANK_API_TOKEN", secret)
    monkeypatch.setenv("AGENT_BANK_CONNECT_TIMEOUT_SECONDS", "3.5")
    monkeypatch.setenv("AGENT_BANK_REQUEST_TIMEOUT_SECONDS", "12.0")
    monkeypatch.setenv("AGENT_LOG_LEVEL", "warning")
    monkeypatch.setenv("AGENT_PORT", "8002")

    settings = get_settings()

    assert settings.bank_api_base_url == "http://127.0.0.1:8000"
    assert settings.bank_api_token.get_secret_value() == secret
    assert settings.bank_connect_timeout_seconds == 3.5
    assert settings.bank_request_timeout_seconds == 12.0
    assert settings.log_level == "WARNING"
    assert settings.port == 8002
    assert secret not in repr(settings)
    assert secret not in str(settings)
    assert secret not in settings.model_dump_json()


def test_missing_required_credentials_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")

    with pytest.raises(ValidationError):
        get_settings()

    # Prefixed AGENT_BANK_API_TOKEN must NOT silently satisfy BANK_API_TOKEN.
    monkeypatch.setenv("AGENT_BANK_API_TOKEN", "wrong-var-name-token-12345")
    with pytest.raises(ValidationError):
        get_settings()


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "   ",
        "token with spaces",
        "token\nnewline",
        "token\ttab",
        "CHANGE_ME_AGENT_BANK_API_TOKEN",
        "non-ascii-\u00e9-token",
    ],
)
def test_invalid_or_placeholder_tokens_rejected_without_echoing_value(
    monkeypatch: pytest.MonkeyPatch,
    bad_token: str,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", bad_token)

    with pytest.raises(ValidationError) as exc_info:
        get_settings()

    if bad_token.strip():
        assert bad_token not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://bank.local:8000",
        "http://",
        "http://user:pass@bank.local:8000",
        "http://bank.local:8000?token=leak",
        "http://bank.local:8000#fragment",
        "http://bank.local:8000/with space",
    ],
)
def test_invalid_base_url_rejected(
    monkeypatch: pytest.MonkeyPatch,
    bad_url: str,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", bad_url)
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")

    with pytest.raises(ValidationError):
        get_settings()


@pytest.mark.parametrize("bad_timeout", [0, -1, float("nan"), float("inf"), True])
def test_invalid_timeouts_rejected(bad_timeout: object) -> None:
    with pytest.raises(ValidationError):
        AgentSettings(
            bank_api_base_url="http://127.0.0.1:8000",
            bank_api_token="valid-test-token-1234567890",  # type: ignore[arg-type]
            bank_connect_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
            _env_file=None,  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        AgentSettings(
            bank_api_base_url="http://127.0.0.1:8000",
            bank_api_token="valid-test-token-1234567890",  # type: ignore[arg-type]
            bank_request_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
            _env_file=None,  # type: ignore[call-arg]
        )


def test_agent_settings_ignores_bank_db_and_signing_env_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv(
        "FINGUARD_BANK_DATABASE_URL",
        "postgresql+psycopg://ignored:ignored@localhost:5432/finguard_bank",
    )
    monkeypatch.setenv("FINGUARD_BANK_APPROVAL_SIGNING_ACTIVE_KEY_ID", "ignored-key")

    settings = get_settings()

    assert not hasattr(settings, "database_url")
    assert not hasattr(settings, "migration_database_url")
    assert not hasattr(settings, "approval_signing_keys")
    assert not hasattr(settings, "approval_signing_active_key_id")
