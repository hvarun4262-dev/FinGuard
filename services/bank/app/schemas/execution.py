"""Pydantic schemas for Stage 4E deterministic, idempotent payment execution."""

from datetime import datetime
import uuid

from pydantic import Field

from app.models.enums import (
    ApprovalStatus,
    InvoiceStatus,
    PaymentExecutionStatus,
    PaymentStatus,
    ReviewClearanceStatus,
)
from app.schemas.common import (
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    ReadModel,
    Sha256HexStr,
    StrictInputModel,
)


class PaymentExecuteRequest(StrictInputModel):
    """Input schema for executing an approved and Gate-B-cleared payment.

    All identity, cryptographic, fingerprint, destination-account, and state
    fields (``executor_id``, ``executor_type``, ``approval_id``,
    ``review_clearance_id``, ``execution_fingerprint``,
    ``destination_account_id``, ``amount_minor``, ``currency``, ``status``)
    are strictly forbidden on caller input.
    """

    execution_idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)


class PaymentExecutionRead(ReadModel):
    """Safe read representation of a persistent ``payment_executions`` record."""

    id: uuid.UUID
    payment_id: uuid.UUID
    approval_id: uuid.UUID
    review_clearance_id: uuid.UUID
    execution_idempotency_key: str
    attempt_number: int
    execution_fingerprint: Sha256HexStr
    transaction_id: uuid.UUID | None
    executor_type: str
    executor_id: str
    status: PaymentExecutionStatus
    failure_code: str | None
    failure_reason: str | None
    started_at: datetime
    updated_at: datetime
    completed_at: datetime | None
    reconciled_at: datetime | None
    reconciled_by: str | None
    audit_event_id: uuid.UUID | None


class PaymentExecuteResponse(ReadModel):
    """Response returned on successful execution (201) or idempotent replay (200)."""

    payment_id: uuid.UUID
    payment_reference: str
    payment_status: PaymentStatus
    invoice_status: InvoiceStatus
    approval_id: uuid.UUID
    approval_status: ApprovalStatus
    review_clearance_id: uuid.UUID
    review_clearance_status: ReviewClearanceStatus
    transaction_id: uuid.UUID
    executed_at: datetime
    replayed: bool
    execution: PaymentExecutionRead


class PaymentReconcileRequest(StrictInputModel):
    """Strict input schema for ``POST /api/v1/payments/{payment_id}/reconcile``.

    ``execution_idempotency_key`` is accepted strictly as an optional lookup
    correlation hint; client-supplied outcomes, statuses, transaction IDs,
    fingerprints, approval states, or review states are forbidden.
    """

    execution_idempotency_key: OptionalTrimmedStr = Field(default=None, max_length=128)


class PaymentReconcileResponse(ReadModel):
    """Authoritative reconciliation result derived strictly from database state."""

    payment_id: uuid.UUID
    payment_reference: str
    payment_status: PaymentStatus
    outcome: PaymentExecutionStatus
    safe_to_retry: bool
    already_resolved: bool
    transaction_id: uuid.UUID | None
    reconciled_at: datetime | None
    reconciled_by: str | None
    reason_code: str
    message: str
    execution: PaymentExecutionRead
