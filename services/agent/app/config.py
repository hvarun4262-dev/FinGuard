"""Environment-based configuration for the isolated FinGuard Agent Service.

Loads ``AGENT_*`` settings plus the scoped ``BANK_API_TOKEN`` bearer credential.
This service never accepts, requires, or stores Bank Service database URLs,
database passwords, or approval signing keys.
"""

from __future__ import annotations

import math
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ALLOWED_LOG_LEVELS: frozenset[str] = frozenset(
    {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
)
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_PLACEHOLDER_PREFIX: str = "CHANGE_ME_"


class AgentSettings(BaseSettings):
    """Typed runtime settings for the Stage 5A Agent Service foundation."""

    model_config = SettingsConfigDict(
        env_prefix="AGENT_",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )

    service_name: str = "FinGuard Agent Service"
    service_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    log_level: str = "INFO"
    port: int = Field(default=8001, ge=1, le=65535)

    # Loaded from AGENT_BANK_API_BASE_URL (required; no implicit remote default).
    bank_api_base_url: str

    # Loaded strictly from unprefixed BANK_API_TOKEN (never AGENT_BANK_API_TOKEN)
    # while allowing direct Python construction via bank_api_token=.
    bank_api_token: SecretStr = Field(
        validation_alias=AliasChoices("BANK_API_TOKEN", "bank_api_token")
    )

    bank_connect_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    bank_request_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)

    @field_validator("service_name", "service_version", "environment")
    @classmethod
    def _reject_blank_metadata(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Service metadata setting must not be blank.")
        return stripped

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in _ALLOWED_LOG_LEVELS:
            raise ValueError(
                f"log_level must be one of {sorted(_ALLOWED_LOG_LEVELS)}."
            )
        return normalized

    @field_validator("port", mode="before")
    @classmethod
    def _reject_bool_port(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("port must be an integer, not a boolean.")
        return value

    @field_validator("bank_api_base_url")
    @classmethod
    def _validate_bank_api_base_url(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("AGENT_BANK_API_BASE_URL must be a string.")
        stripped = value.strip()
        if not stripped or any(ch.isspace() or not ch.isprintable() for ch in stripped):
            raise ValueError(
                "AGENT_BANK_API_BASE_URL must be a non-empty printable URL without whitespace."
            )

        parts = urlsplit(stripped)
        if parts.scheme.lower() not in _ALLOWED_SCHEMES:
            raise ValueError(
                "AGENT_BANK_API_BASE_URL must use the 'http' or 'https' scheme."
            )
        if not parts.hostname:
            raise ValueError("AGENT_BANK_API_BASE_URL must include a hostname.")
        if parts.username is not None or parts.password is not None:
            raise ValueError(
                "AGENT_BANK_API_BASE_URL must not embed URL credentials."
            )
        if parts.query or parts.fragment:
            raise ValueError(
                "AGENT_BANK_API_BASE_URL must not include query parameters or fragments."
            )

        normalized = stripped.rstrip("/")
        return normalized

    @field_validator("bank_api_token", mode="after")
    @classmethod
    def _validate_bank_api_token(cls, value: SecretStr) -> SecretStr:
        """Validate BANK_API_TOKEN without ever echoing its value in error messages."""
        token = value.get_secret_value()
        if not token:
            raise ValueError("BANK_API_TOKEN must not be empty.")
        if any(ch.isspace() for ch in token):
            raise ValueError("BANK_API_TOKEN must not contain whitespace.")
        if not token.isascii() or not token.isprintable():
            raise ValueError(
                "BANK_API_TOKEN must contain only printable ASCII characters."
            )
        if token.startswith(_PLACEHOLDER_PREFIX):
            raise ValueError(
                "BANK_API_TOKEN must be replaced with a real local credential."
            )
        return value

    @field_validator(
        "bank_connect_timeout_seconds",
        "bank_request_timeout_seconds",
        mode="before",
    )
    @classmethod
    def _reject_bool_and_non_finite_timeout(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Timeout value must be numeric, not a boolean.")
        if isinstance(value, (int, float)) and not math.isfinite(float(value)):
            raise ValueError("Timeout value must be finite.")
        return value


def get_settings() -> AgentSettings:
    """Return a validated AgentSettings instance loaded from the current environment."""
    return AgentSettings()  # type: ignore[call-arg]
