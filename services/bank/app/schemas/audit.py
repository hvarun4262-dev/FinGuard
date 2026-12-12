"""Pydantic schemas for hash-chained security and financial audit events (`audit_events`)."""

from datetime import datetime
from typing import Any
import uuid

from pydantic import Field, field_validator

from app.models.enums import AuditOutcome
from app.schemas.common import (
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    PaginationFilter,
    ReadModel,
    Sha256HexStr,
    StrictInputModel,
    normalize_json_value,
)


class AuditEventCreate(StrictInputModel):
    """Internal service input for appending a hash-chained audit event."""

    event_type: NonEmptyTrimmedStr = Field(max_length=64)
    outcome: AuditOutcome
    actor_type: NonEmptyTrimmedStr = Field(max_length=32)
    actor_id: NonEmptyTrimmedStr = Field(max_length=128)
    correlation_id: OptionalTrimmedStr = Field(default=None, max_length=64)
    account_id: uuid.UUID | None = None
    transaction_id: uuid.UUID | None = None
    payment_id: uuid.UUID | None = None
    attempt_id: uuid.UUID | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def _normalize_and_sanitize_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        normalized = normalize_json_value(value)
        if not isinstance(normalized, dict):
            raise ValueError("Audit details must be a JSON object.")
        return normalized


class AuditEventFilter(PaginationFilter):
    """Filter parameters for querying read-only audit events."""

    payment_id: uuid.UUID | None = None
    transaction_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    event_type: OptionalTrimmedStr = Field(default=None, max_length=64)
    outcome: AuditOutcome | None = None
    actor_type: OptionalTrimmedStr = Field(default=None, max_length=32)
    actor_id: OptionalTrimmedStr = Field(default=None, max_length=128)
    correlation_id: OptionalTrimmedStr = Field(default=None, max_length=64)


class AuditEventRead(ReadModel):
    """Public read representation of a hash-chained audit event."""

    id: uuid.UUID
    seq: int = Field(ge=1)
    prev_hash: Sha256HexStr
    event_hash: Sha256HexStr
    event_type: str
    outcome: AuditOutcome
    actor_type: str
    actor_id: str
    correlation_id: str | None
    account_id: uuid.UUID | None
    transaction_id: uuid.UUID | None
    payment_id: uuid.UUID | None
    attempt_id: uuid.UUID | None
    details: dict[str, Any]
    created_at: datetime


class AuditChainVerificationResult(ReadModel):
    """Verification result for full audit hash-chain continuity and SHA-256 digests."""

    is_valid: bool
    checked_events: int = Field(ge=0)
    latest_seq: int | None = None
    latest_event_hash: Sha256HexStr | None = None
    error_message: str | None = None
