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
        "AGENT_CALLER_AUTH_PRINCIPALS",
        "AGENT_LLM_PROVIDER",
        "AGENT_GEMINI_API_KEY",
        "AGENT_GEMINI_MODEL",
        "AGENT_GEMINI_TIMEOUT_SECONDS",
        "AGENT_GEMINI_MAX_RETRIES",
        "AGENT_LLM_ROUTING_ENABLED",
        "AGENT_LLM_PRIMARY_PROVIDER",
        "AGENT_LLM_FALLBACK_ENABLED",
        "AGENT_LLM_CACHE_ENABLED",
        "AGENT_LLM_CACHE_TTL_SECONDS",
        "AGENT_LLM_CACHE_MAX_ENTRIES",
        "AGENT_LLM_CACHE_SCHEMA_VERSION",
        "AGENT_LLM_MAX_TOKENS_PER_REQUEST",
        "AGENT_LLM_MAX_TOKENS_PER_WORKFLOW",
        "AGENT_LLM_MAX_CALLS_PER_WORKFLOW",
        "AGENT_LLM_TOKEN_ESTIMATE_MULTIPLIER",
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


def test_caller_auth_principals_accepts_valid_json_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    digest = "a" * 64
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv(
        "AGENT_CALLER_AUTH_PRINCIPALS",
        f'[{{"principal_id": "alice", "token_sha256_digests": ["{digest}"]}}]',
    )

    settings = get_settings()

    assert len(settings.caller_auth_principals) == 1
    assert settings.caller_auth_principals[0].principal_id == "alice"
    assert settings.caller_auth_principals[0].token_sha256_digests == (digest,)
    assert settings.allow_unauthenticated_local_dev is False


@pytest.mark.parametrize("empty_value", [None, "", "   ", "[]"])
def test_caller_auth_principals_empty_defaults_only_in_dev_or_test(
    monkeypatch: pytest.MonkeyPatch,
    empty_value: str | None,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    if empty_value is not None:
        monkeypatch.setenv("AGENT_CALLER_AUTH_PRINCIPALS", empty_value)

    monkeypatch.setenv("AGENT_ENVIRONMENT", "development")
    dev_settings = get_settings()
    assert dev_settings.caller_auth_principals == ()
    assert dev_settings.allow_unauthenticated_local_dev is True

    monkeypatch.setenv("AGENT_ENVIRONMENT", "production")
    with pytest.raises(ValidationError):
        get_settings()


@pytest.mark.parametrize(
    "bad_value",
    [
        "not-json",
        "{unclosed",
        '{"principal_id": "alice"}',
        "123",
        '[{"principal_id": "alice"}]',
        '[{"principal_id": "alice", "token_sha256_digests": ["not-a-sha256"]}]',
        '[{"principal_id": "alice", "token_sha256_digests": ["' + ("b" * 64) + '"], "extra": 1}]',
    ],
)
def test_caller_auth_principals_rejects_malformed_json_and_schema(
    monkeypatch: pytest.MonkeyPatch,
    bad_value: str,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_ENVIRONMENT", "development")
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_CALLER_AUTH_PRINCIPALS", bad_value)

    with pytest.raises(ValidationError) as exc_info:
        get_settings()

    if bad_value not in ("123",):
        assert bad_value not in str(exc_info.value)


# ---------------------------------------------------------------------------
# Stage 5E LLM provider & Gemini configuration tests
# ---------------------------------------------------------------------------


def test_llm_provider_defaults_to_mock_and_ignores_empty_gemini_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_GEMINI_API_KEY", "")

    settings = get_settings()

    assert settings.llm_provider == "mock"
    assert settings.gemini_api_key is None
    assert settings.gemini_model == "gemini-3.5-flash-lite"
    assert settings.gemini_timeout_seconds == 30.0
    assert settings.gemini_max_retries == 2


def test_valid_gemini_configuration_loads_and_masks_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    fake_gemini_key = "fake-gemini-key-for-unit-tests-0123456789"
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_LLM_PROVIDER", " GEMINI ")
    monkeypatch.setenv("AGENT_GEMINI_API_KEY", fake_gemini_key)
    monkeypatch.setenv("AGENT_GEMINI_MODEL", "gemini-3.8-flash")
    monkeypatch.setenv("AGENT_GEMINI_TIMEOUT_SECONDS", "20.5")
    monkeypatch.setenv("AGENT_GEMINI_MAX_RETRIES", "3")

    settings = get_settings()

    assert settings.llm_provider == "gemini"
    assert settings.gemini_api_key is not None
    assert settings.gemini_api_key.get_secret_value() == fake_gemini_key
    assert settings.gemini_model == "gemini-3.8-flash"
    assert settings.gemini_timeout_seconds == 20.5
    assert settings.gemini_max_retries == 3
    assert fake_gemini_key not in repr(settings)
    assert fake_gemini_key not in str(settings)
    assert fake_gemini_key not in settings.model_dump_json()


@pytest.mark.parametrize("missing_key", [None, ""])
def test_gemini_provider_requires_api_key(
    monkeypatch: pytest.MonkeyPatch,
    missing_key: str | None,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_LLM_PROVIDER", "gemini")
    if missing_key is not None:
        monkeypatch.setenv("AGENT_GEMINI_API_KEY", missing_key)

    with pytest.raises(ValidationError) as exc_info:
        get_settings()

    assert "AGENT_GEMINI_API_KEY" in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_key",
    [
        "   ",
        "key with spaces",
        "key\nnewline",
        "CHANGE_ME_GEMINI_API_KEY",
        "non-ascii-\u00e9-key",
    ],
)
def test_invalid_gemini_api_key_rejected_without_echoing(
    monkeypatch: pytest.MonkeyPatch,
    bad_key: str,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("AGENT_GEMINI_API_KEY", bad_key)

    with pytest.raises(ValidationError) as exc_info:
        get_settings()

    if bad_key.strip():
        assert bad_key not in str(exc_info.value)


@pytest.mark.parametrize("bad_provider", ["", "openai", "anthropic", "mock2", "auto"])
def test_invalid_llm_provider_rejected(
    monkeypatch: pytest.MonkeyPatch,
    bad_provider: str,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_LLM_PROVIDER", bad_provider)

    with pytest.raises(ValidationError):
        get_settings()


@pytest.mark.parametrize(
    "bad_model",
    ["", "   ", "models/bad-slash", "model with space", "bad?key=1", "m" * 129],
)
def test_invalid_gemini_model_rejected(
    monkeypatch: pytest.MonkeyPatch,
    bad_model: str,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_GEMINI_MODEL", bad_model)

    with pytest.raises(ValidationError):
        get_settings()


@pytest.mark.parametrize("bad_timeout", [0, -1, 121, float("nan"), float("inf"), True])
def test_invalid_gemini_timeout_rejected(bad_timeout: object) -> None:
    with pytest.raises(ValidationError):
        AgentSettings(
            bank_api_base_url="http://127.0.0.1:8000",
            bank_api_token="valid-test-token-1234567890",  # type: ignore[arg-type]
            gemini_timeout_seconds=bad_timeout,  # type: ignore[arg-type]
            _env_file=None,  # type: ignore[call-arg]
        )


@pytest.mark.parametrize("bad_retries", [-1, 6, True, False, 1.5])
def test_invalid_gemini_max_retries_rejected(bad_retries: object) -> None:
    with pytest.raises(ValidationError):
        AgentSettings(
            bank_api_base_url="http://127.0.0.1:8000",
            bank_api_token="valid-test-token-1234567890",  # type: ignore[arg-type]
            gemini_max_retries=bad_retries,  # type: ignore[arg-type]
            _env_file=None,  # type: ignore[call-arg]
        )


# ---------------------------------------------------------------------------
# Stage 5F routing, response cache & token-budget configuration tests
# ---------------------------------------------------------------------------


def test_stage_5f_defaults_keep_mock_primary_and_fallback_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_LLM_PRIMARY_PROVIDER", "")

    settings = get_settings()

    assert settings.llm_routing_enabled is True
    assert settings.llm_primary_provider is None
    assert settings.effective_llm_provider == "mock"
    assert settings.llm_fallback_enabled is False
    assert settings.llm_cache_enabled is True
    assert settings.llm_cache_ttl_seconds == 300.0
    assert settings.llm_cache_max_entries == 256
    assert settings.llm_cache_schema_version == "5f-v1"
    assert settings.llm_max_tokens_per_request == 8192
    assert settings.llm_max_tokens_per_workflow == 32_768
    assert settings.llm_max_calls_per_workflow == 5
    assert settings.llm_token_estimate_multiplier == 1.25


def test_stage_5f_budget_limits_support_explicit_env_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")
    monkeypatch.setenv("AGENT_LLM_MAX_TOKENS_PER_REQUEST", "4096")
    monkeypatch.setenv("AGENT_LLM_MAX_TOKENS_PER_WORKFLOW", "16384")

    settings = get_settings()

    assert settings.llm_max_tokens_per_request == 4096
    assert settings.llm_max_tokens_per_workflow == 16_384


def test_stage_5f_rejects_fallback_and_inconsistent_budgets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_agent_env(monkeypatch)
    monkeypatch.setenv("AGENT_BANK_API_BASE_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("BANK_API_TOKEN", "valid-test-token-1234567890")

    # Fallback is explicitly disabled fail-closed in Stage 5F.
    monkeypatch.setenv("AGENT_LLM_FALLBACK_ENABLED", "true")
    with pytest.raises(ValidationError):
        get_settings()

    # Primary provider Gemini without API key fails closed.
    monkeypatch.setenv("AGENT_LLM_FALLBACK_ENABLED", "false")
    monkeypatch.setenv("AGENT_LLM_PRIMARY_PROVIDER", "gemini")
    with pytest.raises(ValidationError):
        get_settings()

    # Invalid primary provider rejected.
    monkeypatch.setenv("AGENT_LLM_PRIMARY_PROVIDER", "openai")
    with pytest.raises(ValidationError):
        get_settings()

    # Request token budget cannot exceed workflow token budget.
    monkeypatch.setenv("AGENT_LLM_PRIMARY_PROVIDER", "mock")
    monkeypatch.setenv("AGENT_LLM_MAX_TOKENS_PER_REQUEST", "5000")
    monkeypatch.setenv("AGENT_LLM_MAX_TOKENS_PER_WORKFLOW", "4000")
    with pytest.raises(ValidationError):
        get_settings()


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("llm_cache_ttl_seconds", 0),
        ("llm_cache_ttl_seconds", float("nan")),
        ("llm_cache_ttl_seconds", True),
        ("llm_cache_max_entries", 0),
        ("llm_cache_max_entries", True),
        ("llm_cache_schema_version", "bad version with spaces"),
        ("llm_max_tokens_per_request", 0),
        ("llm_max_tokens_per_workflow", True),
        ("llm_max_calls_per_workflow", 0),
        ("llm_token_estimate_multiplier", 0.5),
        ("llm_token_estimate_multiplier", float("inf")),
        ("llm_token_estimate_multiplier", False),
    ],
)
def test_stage_5f_invalid_cache_and_budget_values_rejected(
    field_name: str,
    bad_value: object,
) -> None:
    kwargs: dict[str, object] = {
        "bank_api_base_url": "http://127.0.0.1:8000",
        "bank_api_token": "valid-test-token-1234567890",
        field_name: bad_value,
        "_env_file": None,
    }
    with pytest.raises(ValidationError):
        AgentSettings(**kwargs)  # type: ignore[arg-type]
