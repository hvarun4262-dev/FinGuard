"""Unit tests for Bank Service configuration loading."""

import pytest
from pydantic import SecretStr, ValidationError

from app.config import Settings, get_settings


def _clear_bank_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove Bank Service env vars so defaults are tested cleanly."""
    for var_name in (
        "FINGUARD_BANK_SERVICE_NAME",
        "FINGUARD_BANK_SERVICE_VERSION",
        "FINGUARD_BANK_ENVIRONMENT",
        "FINGUARD_BANK_DEBUG",
        "FINGUARD_BANK_LOG_LEVEL",
        "FINGUARD_BANK_DATABASE_URL",
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "FINGUARD_BANK_DB_POOL_SIZE",
        "FINGUARD_BANK_DB_MAX_OVERFLOW",
        "FINGUARD_BANK_DB_POOL_TIMEOUT",
        "FINGUARD_BANK_DB_POOL_RECYCLE",
        "FINGUARD_BANK_DB_POOL_PRE_PING",
        "FINGUARD_BANK_DB_ECHO",
        "FINGUARD_BANK_AUTH_PRINCIPALS",
    ):
        monkeypatch.delenv(var_name, raising=False)


def test_default_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings should provide safe defaults with no hardcoded database credentials."""
    _clear_bank_env(monkeypatch)

    settings = get_settings()

    assert settings.service_name == "FinGuard Bank Service"
    assert settings.service_version == "0.1.0"
    assert settings.environment == "development"
    assert settings.debug is False
    assert settings.log_level == "INFO"
    assert settings.database_url is None
    assert settings.migration_database_url is None
    assert settings.db_pool_size == 5
    assert settings.db_max_overflow == 5
    assert settings.db_pool_timeout == 30
    assert settings.db_pool_recycle == 1800
    assert settings.db_pool_pre_ping is True
    assert settings.db_echo is False
    assert settings.auth_principals == ()


def test_environment_overrides_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prefixed environment variables should override default settings."""
    _clear_bank_env(monkeypatch)
    monkeypatch.setenv("FINGUARD_BANK_SERVICE_NAME", "FinGuard Bank Test")
    monkeypatch.setenv("FINGUARD_BANK_ENVIRONMENT", "staging")
    monkeypatch.setenv("FINGUARD_BANK_DEBUG", "true")
    monkeypatch.setenv("FINGUARD_BANK_LOG_LEVEL", "WARNING")
    monkeypatch.setenv(
        "FINGUARD_BANK_DATABASE_URL",
        "postgresql+psycopg://bank_app:test-secret@localhost:5432/finguard",
    )
    monkeypatch.setenv(
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://migrator:mig-secret@localhost:5432/finguard",
    )
    monkeypatch.setenv("FINGUARD_BANK_DB_POOL_SIZE", "8")
    monkeypatch.setenv("FINGUARD_BANK_DB_MAX_OVERFLOW", "4")
    monkeypatch.setenv("FINGUARD_BANK_DB_POOL_TIMEOUT", "15")
    monkeypatch.setenv("FINGUARD_BANK_DB_POOL_RECYCLE", "900")
    monkeypatch.setenv("FINGUARD_BANK_DB_POOL_PRE_PING", "false")
    monkeypatch.setenv("FINGUARD_BANK_DB_ECHO", "true")

    settings = get_settings()

    assert settings.service_name == "FinGuard Bank Test"
    assert settings.environment == "staging"
    assert settings.debug is True
    assert settings.log_level == "WARNING"
    assert settings.database_url is not None
    assert (
        settings.database_url.get_secret_value()
        == "postgresql+psycopg://bank_app:test-secret@localhost:5432/finguard"
    )
    assert settings.migration_database_url is not None
    assert (
        settings.migration_database_url.get_secret_value()
        == "postgresql+psycopg://migrator:mig-secret@localhost:5432/finguard"
    )
    assert settings.db_pool_size == 8
    assert settings.db_max_overflow == 4
    assert settings.db_pool_timeout == 15
    assert settings.db_pool_recycle == 900
    assert settings.db_pool_pre_ping is False
    assert settings.db_echo is True


def test_database_url_credentials_are_masked_in_string_representations() -> None:
    """Printing or logging Settings must never expose database credentials."""
    settings = Settings(
        database_url=SecretStr(
            "postgresql+psycopg://bank_app:super-secret-password@localhost:5432/finguard"
        ),
        migration_database_url=SecretStr(
            "postgresql+psycopg://migrator:super-secret-mig-pw@localhost:5432/finguard"
        ),
    )

    assert "super-secret-password" not in repr(settings)
    assert "super-secret-password" not in str(settings)
    assert "super-secret-mig-pw" not in repr(settings)
    assert "super-secret-mig-pw" not in str(settings)


def test_blank_database_url_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """Blank database URL values should fail validation."""
    _clear_bank_env(monkeypatch)
    monkeypatch.setenv("FINGUARD_BANK_DATABASE_URL", "   ")

    with pytest.raises(ValidationError):
        get_settings()

    _clear_bank_env(monkeypatch)
    monkeypatch.setenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", "   ")

    with pytest.raises(ValidationError):
        get_settings()


def test_unrelated_environment_variables_are_ignored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unrelated env vars must not cause errors or leak into Settings."""
    _clear_bank_env(monkeypatch)
    monkeypatch.setenv("UNRELATED_APP_SECRET", "ignored-value")

    settings = get_settings()

    assert not hasattr(settings, "unrelated_app_secret")
    assert settings.environment == "development"
