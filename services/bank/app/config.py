"""Application configuration for the FinGuard Bank Service.

Settings are loaded from environment variables prefixed with ``FINGUARD_BANK_``
and fall back to safe local development defaults. Secrets and database
credentials must never be hardcoded here.
"""

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings for the Bank Service."""

    service_name: str = "FinGuard Bank Service"
    service_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Loaded from FINGUARD_BANK_DATABASE_URL (runtime) and
    # FINGUARD_BANK_MIGRATION_DATABASE_URL (Alembic migrations). Kept optional
    # so importing the app and non-DB tests never require database credentials.
    # SecretStr masks both URLs in repr()/str() so credentials are not logged.
    database_url: SecretStr | None = None
    migration_database_url: SecretStr | None = None
    db_pool_size: int = Field(default=5, ge=1)
    db_max_overflow: int = Field(default=5, ge=0)
    db_pool_timeout: int = Field(default=30, ge=1)
    db_pool_recycle: int = Field(default=1800, ge=-1)
    db_pool_pre_ping: bool = True
    # Keep SQL statement echoing disabled by default to avoid noisy or sensitive logs.
    db_echo: bool = False

    # Prefixing env vars isolates Bank Service settings from OS vars and
    # future services (such as the Agent Service).
    model_config = SettingsConfigDict(
        env_prefix="FINGUARD_BANK_",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("database_url", "migration_database_url")
    @classmethod
    def _reject_blank_database_url(
        cls, value: SecretStr | None
    ) -> SecretStr | None:
        if value is not None and not value.get_secret_value().strip():
            raise ValueError("database URL must not be empty or whitespace")
        return value


def get_settings() -> Settings:
    """Return a fresh Settings instance from the current environment."""
    return Settings()
