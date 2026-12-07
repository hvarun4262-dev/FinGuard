"""Application configuration for the FinGuard Bank Service.

Settings are loaded from environment variables prefixed with ``FINGUARD_BANK_``
and fall back to safe local development defaults. Secrets must never be
hardcoded here.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings for the Bank Service."""

    service_name: str = "FinGuard Bank Service"
    service_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Prefixing env vars isolates Bank Service settings from OS vars and
    # future services (such as the Agent Service).
    model_config = SettingsConfigDict(
        env_prefix="FINGUARD_BANK_",
        case_sensitive=False,
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return a fresh Settings instance from the current environment."""
    return Settings()
