"""Shared Pydantic schema types, strict validators, and internal actor models."""

from datetime import date, datetime, timezone
from enum import Enum
from typing import Annotated, Any
import uuid

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
)

from app.auth import Principal, PrincipalType
from app.models.enums import SUPPORTED_CURRENCIES
from app.money import INT64_MAX, INT64_MIN, Money

_SENSITIVE_AUDIT_KEYS: frozenset[str] = frozenset(
    {
        "approval_signing_keys",
        "authorization",
        "authorization_header",
        "bank_account_number",
        "bearer_token",
        "hmac_key",
        "hmac_secret",
        "password",
        "routing_code",
        "secret",
        "signature_secret",
        "signing_key",
        "signing_secret",
        "token",
        "token_digest",
        "database_url",
        "migration_database_url",
    }
)


def _validate_exact_minor_unit(value: object) -> int:
    """Validate an exact int64 minor-unit integer, rejecting bool/float/str/Decimal."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Minor-unit amount must be an exact integer (no bool/float/str).")
    if value < INT64_MIN or value > INT64_MAX:
        raise ValueError(
            f"Minor-unit amount must be within signed 64-bit integer range [{INT64_MIN}, {INT64_MAX}]."
        )
    return value


def _validate_positive_minor_unit(value: object) -> int:
    """Validate a strictly positive int64 minor-unit integer."""
    amount = _validate_exact_minor_unit(value)
    if amount <= 0:
        raise ValueError("Amount must be greater than zero minor units.")
    Money(amount, SUPPORTED_CURRENCIES[0])
    return amount


def _validate_non_negative_minor_unit(value: object) -> int:
    """Validate a non-negative int64 minor-unit integer."""
    amount = _validate_exact_minor_unit(value)
    if amount < 0:
        raise ValueError("Balance must be zero or positive minor units.")
    return amount


def _validate_supported_currency(value: object) -> str:
    """Validate an exact supported ISO-4217 uppercase currency code."""
    if not isinstance(value, str):
        raise ValueError("Currency must be a string.")
    if value not in SUPPORTED_CURRENCIES:
        supported = ", ".join(SUPPORTED_CURRENCIES)
        raise ValueError(f"Unsupported currency {value!r}; supported: {supported}.")
    return value


def _validate_non_empty_trimmed_str(value: object) -> str:
    """Strip surrounding whitespace and reject non-string or blank strings."""
    if not isinstance(value, str):
        raise ValueError("Value must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError("Value must not be empty or whitespace-only.")
    return stripped


def _validate_optional_trimmed_str(value: object) -> str | None:
    """Strip optional string values and normalize empty/whitespace to None."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Value must be a string or null.")
    stripped = value.strip()
    return stripped if stripped else None


def _validate_exact_date(value: object) -> date:
    """Validate a calendar date (accepting ISO date strings, rejecting datetime)."""
    if isinstance(value, datetime):
        raise ValueError("Date field must be a calendar date, not a datetime.")
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError as exc:
            raise ValueError("Invalid ISO calendar date format.") from exc
    raise ValueError("Value must be a valid calendar date.")


def normalize_json_value(value: Any, *, key_name: str | None = None) -> Any:
    """Recursively normalize audit detail values to JSON-safe primitives."""
    if key_name is not None and key_name.strip().lower() in _SENSITIVE_AUDIT_KEYS:
        raise ValueError(f"Sensitive field {key_name!r} is forbidden in audit details.")

    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        raise ValueError("Floating-point values are not permitted in financial audit details.")
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat()
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("Audit detail dictionary keys must be strings.")
            normalized[k] = normalize_json_value(v, key_name=k)
        return normalized
    if isinstance(value, (list, tuple)):
        return [normalize_json_value(item) for item in value]
    raise ValueError(f"Unsupported value type {type(value).__name__} in audit details.")


StrictMinorUnit = Annotated[int, BeforeValidator(_validate_exact_minor_unit)]
PositiveMinorUnit = Annotated[int, BeforeValidator(_validate_positive_minor_unit)]
NonNegativeMinorUnit = Annotated[int, BeforeValidator(_validate_non_negative_minor_unit)]
SupportedCurrency = Annotated[str, BeforeValidator(_validate_supported_currency)]
NonEmptyTrimmedStr = Annotated[str, BeforeValidator(_validate_non_empty_trimmed_str)]
OptionalTrimmedStr = Annotated[str | None, BeforeValidator(_validate_optional_trimmed_str)]
StrictCalendarDate = Annotated[date, BeforeValidator(_validate_exact_date)]
ExplicitBool = StrictBool


def _validate_sha256_hex(value: object) -> str:
    """Validate a 64-character lowercase SHA-256 hex digest."""
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("Hash must be a 64-character lowercase hexadecimal string.")
    if not all(ch in "0123456789abcdef" for ch in value):
        raise ValueError("Hash must contain only lowercase hexadecimal characters.")
    return value


Sha256HexStr = Annotated[str, AfterValidator(_validate_sha256_hex)]


class StrictInputModel(BaseModel):
    """Base schema for caller/service inputs: rejects unknown fields strictly."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class ReadModel(BaseModel):
    """Base schema for immutable read/output representations mapped from ORM models."""

    model_config = ConfigDict(from_attributes=True, frozen=True)


class PaginationFilter(StrictInputModel):
    """Common pagination parameters for list/filter schemas."""

    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


class ActorContext(StrictInputModel):
    """Verified internal actor context passed from auth/system boundaries into services."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    actor_type: PrincipalType
    actor_id: NonEmptyTrimmedStr = Field(max_length=128)
    correlation_id: OptionalTrimmedStr = Field(default=None, max_length=64)

    @classmethod
    def from_principal(
        cls,
        principal: Principal,
        *,
        correlation_id: str | None = None,
    ) -> "ActorContext":
        """Build an ActorContext from an authenticated HTTP Principal."""
        return cls(
            actor_type=principal.principal_type,
            actor_id=principal.principal_id,
            correlation_id=correlation_id,
        )

    @classmethod
    def system(
        cls,
        actor_id: str = "bank-service",
        *,
        correlation_id: str | None = None,
    ) -> "ActorContext":
        """Build an internal non-HTTP system ActorContext (e.g. bank-seeder)."""
        return cls(
            actor_type=PrincipalType.SYSTEM,
            actor_id=actor_id,
            correlation_id=correlation_id,
        )
