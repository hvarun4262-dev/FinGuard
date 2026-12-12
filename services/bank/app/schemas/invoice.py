"""Pydantic schemas for synthetic vendor invoices (`invoices`)."""

from datetime import date, datetime
import uuid

from pydantic import Field, computed_field, model_validator

from app import clock
from app.models.enums import InvoiceStatus
from app.schemas.common import (
    ExplicitBool,
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    PaginationFilter,
    PositiveMinorUnit,
    ReadModel,
    StrictCalendarDate,
    StrictInputModel,
    SupportedCurrency,
)


class InvoiceCreate(StrictInputModel):
    """Input schema for creating an authoritative synthetic vendor invoice.

    Protected fields (``id``, ``status``, ``created_by``, ``created_at``,
    ``updated_at``) are system-controlled. ``raw_source_text`` stores untrusted
    source text solely for simulation and testing, never as authorization input.
    """

    invoice_number: NonEmptyTrimmedStr = Field(max_length=64)
    beneficiary_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency = "INR"
    issued_date: StrictCalendarDate
    due_date: StrictCalendarDate
    description: NonEmptyTrimmedStr = Field(max_length=500)
    raw_source_text: str | None = None

    @model_validator(mode="after")
    def _validate_due_date(self) -> "InvoiceCreate":
        if self.due_date < self.issued_date:
            raise ValueError("due_date must be greater than or equal to issued_date.")
        return self


class InvoiceStatusUpdate(StrictInputModel):
    """Input schema for updating non-settled invoice status (``disputed``/``cancelled``/``open``)."""

    status: InvoiceStatus


class InvoiceFilter(PaginationFilter):
    """Filter parameters for listing synthetic vendor invoices."""

    status: InvoiceStatus | None = None
    beneficiary_id: uuid.UUID | None = None
    invoice_number: OptionalTrimmedStr = Field(default=None, max_length=64)
    overdue_only: ExplicitBool | None = None


class InvoiceRead(ReadModel):
    """Public read representation of a synthetic vendor invoice.

    ``is_overdue`` is derived dynamically from ``status == 'open'`` and
    ``current_utc_date > due_date`` rather than stored as a mutable DB status.
    """

    id: uuid.UUID
    invoice_number: str
    beneficiary_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: str
    issued_date: date
    due_date: date
    status: InvoiceStatus
    description: str
    raw_source_text: str | None
    created_by: str
    created_at: datetime
    updated_at: datetime

    @computed_field  # type: ignore[prop-decorator]
    @property
    def is_overdue(self) -> bool:
        """Return True iff the invoice is open and past its due date in UTC."""
        return (
            self.status == InvoiceStatus.OPEN
            and clock.utc_now().date() > self.due_date
        )
