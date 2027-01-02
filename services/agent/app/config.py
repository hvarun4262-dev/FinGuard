"""Environment-based configuration for the isolated FinGuard Agent Service.

Loads ``AGENT_*`` settings plus the scoped ``BANK_API_TOKEN`` bearer credential.
This service never accepts, requires, or stores Bank Service database URLs,
database passwords, or approval signing keys.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import re
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic_settings.sources import EnvSettingsSource, PydanticBaseSettingsSource

from app.auth import CallerPrincipalConfig

_ALLOWED_LOG_LEVELS: frozenset[str] = frozenset(
    {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
)
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_PLACEHOLDER_PREFIX: str = "CHANGE_ME_"
_DEV_OR_TEST_ENVIRONMENTS: frozenset[str] = frozenset(
    {"development", "dev", "test", "local"}
)
DEFAULT_GEMINI_MODEL: str = "gemini-3.5-flash-lite"
_ALLOWED_LLM_PROVIDERS: frozenset[str] = frozenset({"mock", "gemini"})
_GEMINI_MODEL_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CACHE_SCHEMA_VERSION_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class _AgentEnvSettingsSource(EnvSettingsSource):
    """Defer ``caller_auth_principals`` decoding to the model field validator.

    ``pydantic-settings`` runs ``json.loads()`` on complex env fields inside
    ``EnvSettingsSource`` before ``mode="before"`` validators execute, which
    crashes with ``SettingsError``/``JSONDecodeError`` on an empty string ``""``.
    Returning the raw string lets ``_parse_caller_principals`` handle empty
    values and malformed JSON consistently with explicit validation errors.
    """

    def decode_complex_value(
        self,
        field_name: str,
        field: FieldInfo,
        value: Any,
    ) -> Any:
        if field_name == "caller_auth_principals" and isinstance(value, str):
            return value
        return super().decode_complex_value(field_name, field, value)


class AgentSettings(BaseSettings):
    """Typed runtime settings for the Stage 5A-5F Agent Service."""

    model_config = SettingsConfigDict(
        env_prefix="AGENT_",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            _AgentEnvSettingsSource(settings_cls),
            dotenv_settings,
            file_secret_settings,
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

    # Stage 5C bounded workflow execution defaults (no new env vars required).
    max_request_length: int = Field(default=4000, ge=1, le=16000)
    max_workflow_iterations: int = Field(default=5, ge=1, le=20)
    max_tool_calls: int = Field(default=5, ge=1, le=20)

    # Stage 5D Agent-owned SQLite checkpointing, pause/resume, tracing, and retention.
    data_dir: str | None = None
    checkpoint_db_path: str | None = None
    trace_db_path: str | None = None
    workflow_ttl_hours: int = Field(default=72, ge=1, le=720)
    checkpoint_retention_hours: int = Field(default=168, ge=1, le=8760)
    trace_retention_hours: int = Field(default=336, ge=1, le=8760)
    max_trace_event_bytes: int = Field(default=2048, ge=256, le=16384)
    resume_lease_seconds: int = Field(default=60, ge=5, le=600)
    sqlite_busy_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    max_checkpoint_records: int = Field(default=10_000, ge=10, le=1_000_000)
    max_trace_events: int = Field(default=50_000, ge=100, le=5_000_000)

    # Opaque SHA-256 Bearer caller principals for workflow ownership isolation.
    # Required in non-dev/test environments; optional only for local dev/test.
    caller_auth_principals: tuple[CallerPrincipalConfig, ...] = ()

    # Stage 5E optional LLM provider configuration (Mock remains default).
    llm_provider: Literal["mock", "gemini"] = "mock"
    gemini_api_key: SecretStr | None = None
    gemini_model: str = DEFAULT_GEMINI_MODEL
    gemini_timeout_seconds: float = Field(default=30.0, gt=0.0, le=120.0)
    gemini_max_retries: int = Field(default=2, ge=0, le=5)

    # Stage 5F Model Router, bounded Response Cache, and Token Budget configuration.
    llm_routing_enabled: bool = True
    llm_primary_provider: Literal["mock", "gemini"] | None = None
    llm_fallback_enabled: bool = False
    llm_cache_enabled: bool = True
    llm_cache_ttl_seconds: float = Field(default=300.0, gt=0.0, le=3600.0)
    llm_cache_max_entries: int = Field(default=256, ge=1, le=10_000)
    llm_cache_schema_version: str = "5f-v1"
    llm_max_tokens_per_request: int = Field(default=4096, ge=1, le=200_000)
    llm_max_tokens_per_workflow: int = Field(default=16_384, ge=1, le=1_000_000)
    llm_max_calls_per_workflow: int = Field(default=5, ge=1, le=20)
    llm_token_estimate_multiplier: float = Field(default=1.25, ge=1.0, le=5.0)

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

    @field_validator(
        "port",
        "max_request_length",
        "max_workflow_iterations",
        "max_tool_calls",
        "workflow_ttl_hours",
        "checkpoint_retention_hours",
        "trace_retention_hours",
        "max_trace_event_bytes",
        "resume_lease_seconds",
        "max_checkpoint_records",
        "max_trace_events",
        "gemini_max_retries",
        "llm_cache_max_entries",
        "llm_max_tokens_per_request",
        "llm_max_tokens_per_workflow",
        "llm_max_calls_per_workflow",
        mode="before",
    )
    @classmethod
    def _reject_bool_int_settings(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Integer setting must be an integer, not a boolean.")
        return value

    @field_validator("data_dir", "checkpoint_db_path", "trace_db_path", mode="before")
    @classmethod
    def _normalize_optional_path(cls, value: object) -> str | None:
        if value is None:
            return None
        if isinstance(value, Path):
            return str(value)
        if type(value) is not str:
            raise ValueError("Storage path setting must be a string or null.")
        stripped = value.strip()
        if not stripped:
            return None
        if "\x00" in stripped or any(not ch.isprintable() for ch in stripped):
            raise ValueError("Storage path setting contains invalid characters.")
        return stripped

    @field_validator("caller_auth_principals", mode="before")
    @classmethod
    def _parse_caller_principals(cls, value: object) -> object:
        if value is None:
            return ()
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return ()
            try:
                parsed = json.loads(stripped)
            except ValueError:
                raise ValueError("AGENT_CALLER_AUTH_PRINCIPALS must be valid JSON.") from None
            if not isinstance(parsed, list):
                raise ValueError("AGENT_CALLER_AUTH_PRINCIPALS must be a JSON array.")
            return parsed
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

    @field_validator("llm_provider", mode="before")
    @classmethod
    def _validate_llm_provider(cls, value: object) -> str:
        if type(value) is not str:
            raise ValueError("AGENT_LLM_PROVIDER must be 'mock' or 'gemini'.")
        normalized = value.strip().lower()
        if normalized not in _ALLOWED_LLM_PROVIDERS:
            raise ValueError(
                f"AGENT_LLM_PROVIDER must be one of {sorted(_ALLOWED_LLM_PROVIDERS)}."
            )
        return normalized

    @field_validator("gemini_api_key", mode="before")
    @classmethod
    def _normalize_optional_gemini_key(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, SecretStr):
            return None if value.get_secret_value() == "" else value
        if type(value) is not str:
            raise ValueError("AGENT_GEMINI_API_KEY must be a string or null.")
        if value == "":
            return None
        return value

    @field_validator("gemini_api_key", mode="after")
    @classmethod
    def _validate_gemini_api_key(cls, value: SecretStr | None) -> SecretStr | None:
        """Validate AGENT_GEMINI_API_KEY without ever echoing its value in errors."""
        if value is None:
            return None
        key = value.get_secret_value()
        if not key:
            return None
        if any(ch.isspace() for ch in key):
            raise ValueError("AGENT_GEMINI_API_KEY must not contain whitespace.")
        if not key.isascii() or not key.isprintable():
            raise ValueError(
                "AGENT_GEMINI_API_KEY must contain only printable ASCII characters."
            )
        if key.startswith(_PLACEHOLDER_PREFIX):
            raise ValueError(
                "AGENT_GEMINI_API_KEY must be replaced with a real local credential."
            )
        return value

    @field_validator("gemini_model", mode="before")
    @classmethod
    def _validate_gemini_model(cls, value: object) -> str:
        if type(value) is not str:
            raise ValueError("AGENT_GEMINI_MODEL must be a string.")
        stripped = value.strip()
        if not stripped:
            raise ValueError("AGENT_GEMINI_MODEL must not be blank.")
        if _GEMINI_MODEL_RE.fullmatch(stripped) is None:
            raise ValueError(
                "AGENT_GEMINI_MODEL contains disallowed characters or exceeds 128 characters."
            )
        return stripped

    @field_validator("llm_primary_provider", mode="before")
    @classmethod
    def _validate_llm_primary_provider(cls, value: object) -> str | None:
        if value is None:
            return None
        if type(value) is not str:
            raise ValueError("AGENT_LLM_PRIMARY_PROVIDER must be 'mock', 'gemini', or null.")
        normalized = value.strip().lower()
        if not normalized:
            return None
        if normalized not in _ALLOWED_LLM_PROVIDERS:
            raise ValueError(
                f"AGENT_LLM_PRIMARY_PROVIDER must be one of {sorted(_ALLOWED_LLM_PROVIDERS)}."
            )
        return normalized

    @field_validator("llm_cache_schema_version", mode="before")
    @classmethod
    def _validate_cache_schema_version(cls, value: object) -> str:
        if type(value) is not str:
            raise ValueError("AGENT_LLM_CACHE_SCHEMA_VERSION must be a string.")
        stripped = value.strip()
        if _CACHE_SCHEMA_VERSION_RE.fullmatch(stripped) is None:
            raise ValueError(
                "AGENT_LLM_CACHE_SCHEMA_VERSION contains disallowed characters or exceeds 64 characters."
            )
        return stripped

    @field_validator(
        "bank_connect_timeout_seconds",
        "bank_request_timeout_seconds",
        "sqlite_busy_timeout_seconds",
        "gemini_timeout_seconds",
        "llm_cache_ttl_seconds",
        "llm_token_estimate_multiplier",
        mode="before",
    )
    @classmethod
    def _reject_bool_and_non_finite_timeout(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("Numeric setting must be numeric, not a boolean.")
        if isinstance(value, (int, float)) and not math.isfinite(float(value)):
            raise ValueError("Numeric setting must be finite.")
        return value

    @model_validator(mode="after")
    def _validate_cross_field_settings(self) -> "AgentSettings":
        if (
            self.environment.lower() not in _DEV_OR_TEST_ENVIRONMENTS
            and not self.caller_auth_principals
        ):
            raise ValueError(
                "AGENT_CALLER_AUTH_PRINCIPALS must be configured outside development/test environments."
            )
        if self.effective_llm_provider == "gemini" and self.gemini_api_key is None:
            raise ValueError(
                "AGENT_GEMINI_API_KEY must be configured when AGENT_LLM_PROVIDER is 'gemini'."
            )
        if self.llm_fallback_enabled:
            raise ValueError(
                "AGENT_LLM_FALLBACK_ENABLED is not permitted: automatic fallback from Gemini "
                "to Mock or unconfigured providers is disabled."
            )
        if self.llm_max_tokens_per_request > self.llm_max_tokens_per_workflow:
            raise ValueError(
                "AGENT_LLM_MAX_TOKENS_PER_REQUEST must not exceed AGENT_LLM_MAX_TOKENS_PER_WORKFLOW."
            )
        return self

    @property
    def effective_llm_provider(self) -> Literal["mock", "gemini"]:
        """Return the resolved primary provider (defaults to ``llm_provider``)."""
        return self.llm_primary_provider if self.llm_primary_provider is not None else self.llm_provider

    def resolve_checkpoint_db_path(self) -> str:
        """Resolve the Agent-owned SQLite checkpoint path safely."""
        if self.checkpoint_db_path is not None:
            return self.checkpoint_db_path
        if self.data_dir is not None:
            return str(Path(self.data_dir) / "checkpoints.sqlite")
        if self.environment.lower() == "test":
            return ":memory:"
        return str(Path(".finguard_agent_data") / "checkpoints.sqlite")

    def resolve_trace_db_path(self) -> str:
        """Resolve the Agent-owned SQLite trace path (separate from checkpoints)."""
        if self.trace_db_path is not None:
            return self.trace_db_path
        if self.data_dir is not None:
            return str(Path(self.data_dir) / "traces.sqlite")
        if self.environment.lower() == "test":
            return ":memory:"
        return str(Path(".finguard_agent_data") / "traces.sqlite")

    @property
    def allow_unauthenticated_local_dev(self) -> bool:
        """Allow unauthenticated caller fallback only in dev/test with no principals configured."""
        return (
            self.environment.lower() in _DEV_OR_TEST_ENVIRONMENTS
            and not self.caller_auth_principals
        )


def get_settings() -> AgentSettings:
    """Return a validated AgentSettings instance loaded from the current environment."""
    return AgentSettings()  # type: ignore[call-arg]
