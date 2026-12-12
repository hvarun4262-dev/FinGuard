"""Pydantic schemas for simulated payment proposals and lifecycle (`payments`)."""

from datetime import datetime
import uuid

from pydantic import Field

from app.models.enums import PaymentStatus
from app.schemas.common import (
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    PaginationFilter,
    PositiveMinorUnit,
    ReadModel,
    StrictInputModel,
    SupportedCurrency,
)


class PaymentPropose(StrictInputModel):
    """Input schema for submitting a payment intention (always starts ``proposed``).

    System-controlled fields (``id``, ``payment_reference``, ``status``,
    ``proposed_by_type``, ``proposed_by_id``, ``gateway_decision_audit_id``,
    ``approval_id``, ``transaction_id``, reason fields, and timestamps) are
    strictly forbidden on caller input.
    """

    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    invoice_id: uuid.UUID
    beneficiary_id: uuid.UUID
    source_account_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency = "INR"
    purpose: OptionalTrimmedStr = Field(default=None, max_length=255)


class PaymentCancel(StrictInputModel):
    """Input schema for cancelling an unexecuted payment proposal."""

    cancellation_reason: NonEmptyTrimmedStr = Field(max_length=255)


class PaymentFilter(PaginationFilter):
    """Filter parameters for listing simulated payment intentions."""

    status: PaymentStatus | None = None
    invoice_id: uuid.UUID | None = None
    beneficiary_id: uuid.UUID | None = None
    source_account_id: uuid.UUID | None = None
    payment_reference: OptionalTrimmedStr = Field(default=None, max_length=64)
    proposed_by_type: OptionalTrimmedStr = Field(default=None, max_length=32)


class PaymentRead(ReadModel):
    """Public read representation of a simulated payment intention."""

    id: uuid.UUID
    payment_reference: str
    idempotency_key: str
    invoice_id: uuid.UUID
    beneficiary_id: uuid.UUID
    source_account_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: str
    status: PaymentStatus
    proposed_by_type: str
    proposed_by_id: str
    purpose: str | None
    rejection_reason: str | None
    failure_reason: str | None
    cancellation_reason: str | None
    gateway_decision_audit_id: uuid.UUID | None
    approval_id: uuid.UUID | None
    transaction_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    executed_at: datetime | None
    reversed_at: datetime | None
