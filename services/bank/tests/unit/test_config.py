"""Unit tests for Bank Service configuration loading."""

import pytest

from app.config import get_settings


def _clear_bank_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove Bank Service env vars so defaults are tested cleanly."""
    for var_name in (
        "FINGUARD_BANK_SERVICE_NAME",
        "FINGUARD_BANK_SERVICE_VERSION",
        "FINGUARD_BANK_ENVIRONMENT",
        "FINGUARD_BANK_DEBUG",
        "FINGUARD_BANK_LOG_LEVEL",
    ):
        monkeypatch.delenv(var_name, raising=False)


def test_default_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings should provide safe development defaults when env vars are absent."""
    _clear_bank_env(monkeypatch)

    settings = get_settings()

    assert settings.service_name == "FinGuard Bank Service"
    assert settings.service_version == "0.1.0"
    assert settings.environment == "development"
    assert settings.debug is False
    assert settings.log_level == "INFO"


def test_environment_overrides_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prefixed environment variables should override default settings."""
    _clear_bank_env(monkeypatch)
    monkeypatch.setenv("FINGUARD_BANK_SERVICE_NAME", "FinGuard Bank Test")
    monkeypatch.setenv("FINGUARD_BANK_ENVIRONMENT", "staging")
    monkeypatch.setenv("FINGUARD_BANK_DEBUG", "true")
    monkeypatch.setenv("FINGUARD_BANK_LOG_LEVEL", "WARNING")

    settings = get_settings()

    assert settings.service_name == "FinGuard Bank Test"
    assert settings.environment == "staging"
    assert settings.debug is True
    assert settings.log_level == "WARNING"


def test_unrelated_environment_variables_are_ignored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unrelated env vars must not cause errors or leak into Settings."""
    _clear_bank_env(monkeypatch)
    monkeypatch.setenv("UNRELATED_APP_SECRET", "ignored-value")

    settings = get_settings()

    assert not hasattr(settings, "unrelated_app_secret")
    assert settings.environment == "development"
