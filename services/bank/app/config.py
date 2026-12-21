"""Application configuration for the FinGuard Bank Service.

Settings are loaded from environment variables prefixed with ``FINGUARD_BANK_``
and fall back to safe local development defaults. Secrets and database
credentials must never be hardcoded here.
"""

from collections.abc import Sequence
import uuid

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.auth import parse_http_principal_type, validate_sha256_hex_digest


class AuthPrincipalConfig(BaseModel):
    """Configured HTTP principal identity, SHA-256 token digests, and account scope.

    Supports multiple valid digests per principal for zero-downtime token
    rotation, explicit server-configured ``authorized_account_ids`` (defaulting
    to an empty tuple that authorizes zero accounts), and forbids extra fields
    (such as untrusted permission overrides).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    principal_id: str
    principal_type: str
    token_digests: tuple[SecretStr, ...]
    authorized_account_ids: tuple[uuid.UUID, ...] = ()

    @field_validator("principal_id")
    @classmethod
    def _validate_principal_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("principal_id must not be empty or whitespace")
        return value

    @field_validator("principal_type")
    @classmethod
    def _validate_principal_type(cls, value: str) -> str:
        return parse_http_principal_type(value).value

    @field_validator("token_digests")
    @classmethod
    def _validate_token_digests(
        cls, value: tuple[SecretStr, ...]
    ) -> tuple[SecretStr, ...]:
        if not value:
            raise ValueError(
                "configured principal must define at least one SHA-256 token digest"
            )
        seen: set[str] = set()
        for item in value:
            digest = validate_sha256_hex_digest(item.get_secret_value())
            if digest in seen:
                raise ValueError(
                    "duplicate token digest configured for the same principal"
                )
            seen.add(digest)
        return value

    @field_validator("authorized_account_ids", mode="before")
    @classmethod
    def _validate_authorized_account_ids(
        cls, value: object
    ) -> tuple[uuid.UUID, ...]:
        """Parse and deduplicate configured account UUIDs; default missing/empty to ()."""
        if value is None:
            return ()
        if isinstance(value, (str, bytes, bytearray, dict)) or not isinstance(
            value, (Sequence, set, frozenset)
        ):
            raise ValueError(
                "authorized_account_ids must be a sequence or set of valid account UUIDs"
            )

        parsed: list[uuid.UUID] = []
        seen: set[uuid.UUID] = set()
        for item in value:
            if isinstance(item, uuid.UUID):
                uid = item
            elif isinstance(item, str):
                stripped = item.strip()
                if not stripped:
                    raise ValueError(
                        "authorized_account_ids entries must be valid UUIDs"
                    )
                try:
                    uid = uuid.UUID(stripped)
                except ValueError as exc:
                    raise ValueError(
                        "authorized_account_ids entries must be valid UUIDs"
                    ) from exc
            else:
                raise ValueError("authorized_account_ids entries must be valid UUIDs")

            if uid not in seen:
                seen.add(uid)
                parsed.append(uid)
        return tuple(parsed)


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
    # Configured HTTP principals and SHA-256 token digests (no plaintext tokens).
    auth_principals: tuple[AuthPrincipalConfig, ...] = ()
    # Optional explicit per-principal proposal-attempt volume limits (fail-closed
    # when unset; no silently invented production thresholds — see POLICY_RULES.md).
    proposal_attempt_limit: int | None = Field(default=None, ge=1)
    proposal_attempt_window_seconds: int | None = Field(default=None, ge=1)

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

    @field_validator("auth_principals")
    @classmethod
    def _validate_unique_principals_and_digests(
        cls, value: tuple[AuthPrincipalConfig, ...]
    ) -> tuple[AuthPrincipalConfig, ...]:
        seen_principals: set[str] = set()
        seen_digests: set[str] = set()
        for entry in value:
            if entry.principal_id in seen_principals:
                raise ValueError(
                    f"duplicate principal_id {entry.principal_id!r} in auth_principals"
                )
            seen_principals.add(entry.principal_id)
            for digest_secret in entry.token_digests:
                digest = digest_secret.get_secret_value()
                if digest in seen_digests:
                    raise ValueError(
                        "duplicate token digest shared across principals in auth_principals"
                    )
                seen_digests.add(digest)
        return value


def get_settings() -> Settings:
    """Return a fresh Settings instance from the current environment."""
    return Settings()
