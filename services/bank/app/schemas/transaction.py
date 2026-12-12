"""Pydantic schemas for simulated financial transactions (`transactions`)."""

from datetime import datetime
import uuid

from pydantic import Field, model_validator

from app.models.enums import TransactionStatus, TransactionType
from app.schemas.common import (
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    PaginationFilter,
    PositiveMinorUnit,
    ReadModel,
    StrictInputModel,
    SupportedCurrency,
)


class TransactionFilter(PaginationFilter):
    """Filter parameters for listing simulated financial transactions."""

    transaction_type: TransactionType | None = None
    status: TransactionStatus | None = None
    source_account_id: uuid.UUID | None = None
    destination_account_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    reverses_transaction_id: uuid.UUID | None = None
    reference_code: OptionalTrimmedStr = Field(default=None, max_length=64)


class TransactionRead(ReadModel):
    """Public read representation of a simulated financial transaction."""

    id: uuid.UUID
    reference_code: str
    idempotency_key: str
    current_attempt_id: uuid.UUID
    source_account_id: uuid.UUID
    destination_account_id: uuid.UUID
    reverses_transaction_id: uuid.UUID | None
    transaction_type: TransactionType
    status: TransactionStatus
    amount_minor: PositiveMinorUnit
    currency: str
    description: str | None
    initiated_by: str
    created_at: datetime
    executed_at: datetime | None


class InternalTransactionCreate(StrictInputModel):
    """Internal service input for non-payout double-entry ledger postings.

    Used strictly by internal bootstrap (``system_seed``) and internal ledger
    service primitives—never exposed directly as a Stage 2 HTTP payload.
    """

    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    source_account_id: uuid.UUID
    destination_account_id: uuid.UUID
    transaction_type: TransactionType
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency = "INR"
    description: OptionalTrimmedStr = Field(default=None, max_length=255)
    reference_code: OptionalTrimmedStr = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def _validate_accounts_and_type(self) -> "InternalTransactionCreate":
        if self.source_account_id == self.destination_account_id:
            raise ValueError(
                "source_account_id and destination_account_id must be distinct."
            )
        if self.transaction_type == TransactionType.REVERSAL:
            raise ValueError(
                "Reversals must use ReversalTransactionCreate rather than InternalTransactionCreate."
            )
        return self


class ReversalTransactionCreate(StrictInputModel):
    """Internal service input for posting a full reversal of an executed transaction."""

    original_transaction_id: uuid.UUID
    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    description: OptionalTrimmedStr = Field(default=None, max_length=255)
    reference_code: OptionalTrimmedStr = Field(default=None, max_length=64)
