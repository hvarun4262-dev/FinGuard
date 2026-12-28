"""Strict Pydantic schemas for Stage 4F Phase 3 controlled reversals."""

from datetime import datetime
import uuid

from pydantic import Field

from app.models.enums import InvoiceStatus, PaymentStatus, TransactionStatus, TransactionType
from app.schemas.common import (
    NonEmptyTrimmedStr,
    PositiveMinorUnit,
    ReadModel,
    Sha256HexStr,
    StrictInputModel,
)


class PaymentReverseRequest(StrictInputModel):
    """Input schema for ``POST /api/v1/payments/{payment_id}/reverse``.

    Only caller correlation identity and mandatory reason are accepted. All
    financial, account, actor, fingerprint, status, and ledger fields are
    derived strictly from authenticated server context and locked database rows.
    """

    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    reversal_reason: NonEmptyTrimmedStr = Field(max_length=255)


class TransactionReverseRequest(StrictInputModel):
    """Input schema for ``POST /api/v1/transactions/{transaction_id}/reverse``.

    Applies strictly to eligible non-payment transactions. Payment-linked
    transactions and ``simulated_payout`` transactions are rejected.
    """

    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    reversal_reason: NonEmptyTrimmedStr = Field(max_length=255)


class PaymentReverseResponse(ReadModel):
    """Response returned on payment reversal success or idempotent replay."""

    payment_id: uuid.UUID
    payment_reference: str
    payment_status: PaymentStatus
    invoice_id: uuid.UUID
    invoice_status: InvoiceStatus
    original_transaction_id: uuid.UUID
    reversal_transaction_id: uuid.UUID
    reversal_reference_code: str
    reversal_fingerprint: Sha256HexStr
    amount_minor: PositiveMinorUnit
    currency: str
    reversed_at: datetime
    reversed_by: str
    replayed: bool


class TransactionReverseResponse(ReadModel):
    """Response returned on generic transaction reversal success or replay."""

    original_transaction_id: uuid.UUID
    reversal_transaction_id: uuid.UUID
    reversal_reference_code: str
    transaction_type: TransactionType
    status: TransactionStatus
    reversal_fingerprint: Sha256HexStr
    source_account_id: uuid.UUID
    destination_account_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: str
    executed_at: datetime
    reversed_by: str
    replayed: bool
