"""Pydantic schemas for append-only double-entry ledger records (`ledger_entries`)."""

from datetime import datetime
import uuid

from pydantic import Field

from app.models.enums import LedgerEntryType
from app.schemas.common import (
    NonNegativeMinorUnit,
    PaginationFilter,
    PositiveMinorUnit,
    ReadModel,
)


class LedgerEntryFilter(PaginationFilter):
    """Filter parameters for querying read-only ledger entries."""

    transaction_id: uuid.UUID | None = None
    account_id: uuid.UUID | None = None
    entry_type: LedgerEntryType | None = None


class LedgerEntryRead(ReadModel):
    """Public read representation of an immutable double-entry ledger leg."""

    id: uuid.UUID
    transaction_id: uuid.UUID
    account_id: uuid.UUID
    entry_index: int = Field(ge=1, le=2)
    entry_type: LedgerEntryType
    amount_minor: PositiveMinorUnit
    currency: str
    created_at: datetime


class AccountReconciliationStatus(ReadModel):
    """Per-account reconciliation check comparing stored projection vs. ledger sum."""

    account_id: uuid.UUID
    account_number: str
    account_type: str
    normal_balance: str
    currency: str
    stored_balance_minor: NonNegativeMinorUnit
    ledger_derived_balance_minor: int
    is_reconciled: bool


class LedgerReconciliationReport(ReadModel):
    """Institution-wide reconciliation result for FinGuard's closed INR ledger."""

    currency: str
    is_balanced: bool
    clearing_total_minor: NonNegativeMinorUnit
    treasury_total_minor: NonNegativeMinorUnit
    operating_total_minor: NonNegativeMinorUnit
    mismatched_accounts: tuple[AccountReconciliationStatus, ...]
