"""Application configuration for the FinGuard Bank Service.

Settings are loaded from environment variables prefixed with ``FINGUARD_BANK_``
and fall back to safe local development defaults. Secrets and database
credentials must never be hardcoded here.
"""

import base64
import binascii
from collections.abc import Sequence
from datetime import datetime, timezone
from enum import Enum
import re
from typing import Annotated
import uuid

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.auth import parse_http_principal_type, validate_sha256_hex_digest
from app.exceptions import ApprovalKeyUnavailableError

# Pure signing-configuration constants and validators live here alongside
# AuthPrincipalConfig so app.config never imports domain, ORM, schema, policy,
# or signing implementation modules (preventing circular imports with app.db).
MIN_SIGNING_KEY_BYTES: int = 32
DEFAULT_APPROVAL_TTL_SECONDS: int = 900
DEFAULT_REVIEW_TTL_SECONDS: int = 900
SUPPORTED_SIGNING_ALGORITHMS: frozenset[str] = frozenset({"HMAC-SHA256"})
SIGNING_KEY_STATUSES: frozenset[str] = frozenset(
    {"active_signing", "verify_only", "retired_untrusted"}
)

_HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F]+$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+=*$")
_ASCII_POSITIVE_INT_RE = re.compile(r"^[0-9]+$")


def validate_positive_ttl_seconds(value: object) -> int:
    """Validate an exact positive integer TTL in seconds (rejects 0, negatives, bool, float)."""
    if isinstance(value, bool):
        raise ValueError("TTL seconds must be a positive integer, not a boolean.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not _ASCII_POSITIVE_INT_RE.fullmatch(stripped):
            raise ValueError(
                "TTL seconds must be an exact positive integer string."
            )
        parsed = int(stripped)
    else:
        raise ValueError("TTL seconds must be an exact positive integer.")

    if parsed <= 0:
        raise ValueError("TTL seconds must be greater than zero.")
    return parsed


PositiveTtlSeconds = Annotated[int, BeforeValidator(validate_positive_ttl_seconds)]


def validate_key_id(value: object) -> str:
    """Validate a safe signing key_id containing no whitespace or delimiter newlines."""
    if not isinstance(value, str) or not _KEY_ID_RE.fullmatch(value):
        raise ValueError(
            "key_id must be 1-64 ASCII characters matching [A-Za-z0-9._:-]."
        )
    return value


def _validate_config_aware_utc_datetime(value: object) -> datetime:
    """Validate a timezone-aware datetime (rejecting naive values) and normalize to UTC."""
    if isinstance(value, str):
        raw = value.strip()
        if raw.endswith("Z"):
            raw = f"{raw[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError(
                "Timestamp must be a valid timezone-aware ISO datetime."
            ) from exc
        value = parsed

    if not isinstance(value, datetime):
        raise ValueError("Timestamp must be a timezone-aware datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(
            "Timestamp must be timezone-aware (naive datetimes are rejected)."
        )
    return value.astimezone(timezone.utc)


_ConfigStrictAwareDatetime = Annotated[
    datetime, BeforeValidator(_validate_config_aware_utc_datetime)
]


def _validate_signing_algorithm(value: object) -> str:
    """Validate and normalize a supported signing algorithm name to plain str."""
    raw = value.value if isinstance(value, Enum) else value
    if not isinstance(raw, str) or raw not in SUPPORTED_SIGNING_ALGORITHMS:
        raise ValueError(
            f"Unsupported signing algorithm {raw!r}; "
            f"supported: {sorted(SUPPORTED_SIGNING_ALGORITHMS)}."
        )
    return raw


def _validate_signing_key_status(value: object) -> str:
    """Validate and normalize a signing key trust status to plain str."""
    raw = value.value if isinstance(value, Enum) else value
    if not isinstance(raw, str) or raw not in SIGNING_KEY_STATUSES:
        raise ValueError(
            f"Unsupported signing key status {raw!r}; "
            f"supported: {sorted(SIGNING_KEY_STATUSES)}."
        )
    return raw


def decode_signing_secret(raw_secret: object) -> bytes:
    """Decode an approval signing secret strictly to bytes (>= 32 bytes) without leaking it.

    Supports:
    - Explicit ``hex:<hex>`` or ``base64url:<b64url>`` prefixes.
    - Plain hexadecimal strings (decoded strictly as hex so short hex keys
      cannot pass as base64url).
    - Plain URL-safe base64 strings (padded or unpadded).
    """
    if isinstance(raw_secret, SecretStr):
        secret_text = raw_secret.get_secret_value()
    elif isinstance(raw_secret, str):
        secret_text = raw_secret
    else:
        raise ApprovalKeyUnavailableError(
            "Approval signing secret must be configured as a string or SecretStr."
        )

    if not secret_text or secret_text != secret_text.strip() or any(
        ch.isspace() for ch in secret_text
    ):
        raise ApprovalKeyUnavailableError(
            "Approval signing secret must be non-empty without whitespace."
        )

    mode: str | None = None
    encoded = secret_text
    if secret_text.startswith("hex:"):
        mode = "hex"
        encoded = secret_text[4:]
    elif secret_text.startswith("base64url:"):
        mode = "base64url"
        encoded = secret_text[10:]

    if not encoded:
        raise ApprovalKeyUnavailableError("Approval signing secret encoding is empty.")

    if mode == "hex" or (mode is None and _HEX_CHARS_RE.fullmatch(encoded)):
        if len(encoded) % 2 != 0 or not _HEX_CHARS_RE.fullmatch(encoded):
            raise ApprovalKeyUnavailableError(
                "Approval signing secret hexadecimal encoding is invalid."
            )
        try:
            decoded = bytes.fromhex(encoded)
        except ValueError:
            raise ApprovalKeyUnavailableError(
                "Approval signing secret hexadecimal encoding is invalid."
            ) from None
    else:
        if not _BASE64URL_RE.fullmatch(encoded):
            raise ApprovalKeyUnavailableError(
                "Approval signing secret encoding is invalid."
            )
        padded = encoded + ("=" * (-len(encoded) % 4))
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError):
            raise ApprovalKeyUnavailableError(
                "Approval signing secret base64url encoding is invalid."
            ) from None

    if len(decoded) < MIN_SIGNING_KEY_BYTES:
        raise ApprovalKeyUnavailableError(
            f"Approval signing secret must decode to at least {MIN_SIGNING_KEY_BYTES} bytes."
        )
    return decoded


class ApprovalSigningKeyConfig(BaseModel):
    """Environment-configured approval signing key entry (secret masked via SecretStr)."""

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    key_id: str
    algorithm: Annotated[str, BeforeValidator(_validate_signing_algorithm)] = (
        "HMAC-SHA256"
    )
    secret: SecretStr
    status: Annotated[str, BeforeValidator(_validate_signing_key_status)]
    not_before: _ConfigStrictAwareDatetime | None = None
    not_after: _ConfigStrictAwareDatetime | None = None

    @model_validator(mode="after")
    def _validate_entry(self) -> "ApprovalSigningKeyConfig":
        validate_key_id(self.key_id)
        try:
            decode_signing_secret(self.secret)
        except ApprovalKeyUnavailableError as exc:
            raise ValueError(str(exc)) from None
        if (
            self.not_before is not None
            and self.not_after is not None
            and self.not_after <= self.not_before
        ):
            raise ValueError("not_after must be strictly greater than not_before.")
        return self


def validate_approval_keyring_config(
    key_configs: Sequence[ApprovalSigningKeyConfig],
    *,
    active_key_id: str | None = None,
) -> tuple[str | None, dict[str, ApprovalSigningKeyConfig], dict[str, str]]:
    """Validate keyring uniqueness and active-key consistency without decoding secrets again."""
    validated_active_key_id: str | None = None
    if active_key_id is not None:
        try:
            validated_active_key_id = validate_key_id(active_key_id)
        except ValueError as exc:
            raise ApprovalKeyUnavailableError(str(exc)) from exc

    entries: dict[str, ApprovalSigningKeyConfig] = {}
    active_by_algorithm: dict[str, str] = {}

    for cfg in key_configs:
        if not isinstance(cfg, ApprovalSigningKeyConfig):
            raise ApprovalKeyUnavailableError(
                "Keyring entries must be validated ApprovalSigningKeyConfig objects."
            )
        if cfg.key_id in entries:
            raise ApprovalKeyUnavailableError(
                f"Duplicate approval signing key_id {cfg.key_id!r}."
            )
        if cfg.status == "active_signing":
            if cfg.algorithm in active_by_algorithm:
                raise ApprovalKeyUnavailableError(
                    f"Multiple active_signing keys configured for algorithm {cfg.algorithm!r}."
                )
            active_by_algorithm[cfg.algorithm] = cfg.key_id
        entries[cfg.key_id] = cfg

    if validated_active_key_id is not None:
        if validated_active_key_id not in entries:
            raise ApprovalKeyUnavailableError(
                f"Configured active signing key_id {validated_active_key_id!r} was not found in keyring."
            )
        if entries[validated_active_key_id].status != "active_signing":
            raise ApprovalKeyUnavailableError(
                f"Configured active signing key_id {validated_active_key_id!r} must have status 'active_signing'."
            )
    elif active_by_algorithm:
        raise ApprovalKeyUnavailableError(
            "approval_signing_active_key_id must be set when an active_signing key is configured."
        )

    return validated_active_key_id, entries, active_by_algorithm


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
    # Stage 4 owner-approved approval & review TTL defaults (15 minutes each).
    approval_ttl_seconds: PositiveTtlSeconds = DEFAULT_APPROVAL_TTL_SECONDS
    review_ttl_seconds: PositiveTtlSeconds = DEFAULT_REVIEW_TTL_SECONDS
    # Stage 4 HMAC-SHA256 signing keyring (env-only secrets; never in DB/Git).
    approval_signing_active_key_id: str | None = None
    approval_signing_keys: tuple[ApprovalSigningKeyConfig, ...] = ()
    # Stage 4E server-resolved settlement clearing account for simulated payouts
    # (never accepted from HTTP client payloads).
    settlement_clearing_account_number: str = Field(
        default="CL-SETTLE-001",
        min_length=1,
        max_length=32,
    )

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

    @field_validator("settlement_clearing_account_number")
    @classmethod
    def _validate_clearing_account_number(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("settlement_clearing_account_number must not be blank")
        return stripped

    @field_validator("approval_signing_active_key_id")
    @classmethod
    def _validate_active_signing_key_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_key_id(value)

    @model_validator(mode="after")
    def _validate_approval_keyring_consistency(self) -> "Settings":
        if self.approval_signing_keys or self.approval_signing_active_key_id is not None:
            try:
                validate_approval_keyring_config(
                    self.approval_signing_keys,
                    active_key_id=self.approval_signing_active_key_id,
                )
            except ApprovalKeyUnavailableError as exc:
                raise ValueError(str(exc)) from None
        return self


def get_settings() -> Settings:
    """Return a fresh Settings instance from the current environment."""
    return Settings()
