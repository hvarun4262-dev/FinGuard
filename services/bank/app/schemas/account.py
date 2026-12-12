"""Pydantic schemas for simulated bank accounts (`accounts`)."""

from datetime import datetime
import uuid

from pydantic import Field

from app.models.enums import AccountStatus, AccountType, NormalBalance
from app.schemas.common import (
    NonEmptyTrimmedStr,
    NonNegativeMinorUnit,
    OptionalTrimmedStr,
    PaginationFilter,
    ReadModel,
    StrictInputModel,
    SupportedCurrency,
)


class AccountCreate(StrictInputModel):
    """Input schema for creating a simulated bank account at zero initial balance.

    Protected fields (``id``, ``normal_balance``, ``balance_minor``, ``status``,
    ``created_at``, ``updated_at``) are controlled strictly by the domain service.
    """

    account_number: NonEmptyTrimmedStr = Field(max_length=32)
    owner_name: NonEmptyTrimmedStr = Field(max_length=120)
    account_type: AccountType
    currency: SupportedCurrency = "INR"


class AccountStatusUpdate(StrictInputModel):
    """Input schema for updating an account's operational lifecycle status."""

    status: AccountStatus


class AccountFilter(PaginationFilter):
    """Filter parameters for listing simulated bank accounts."""

    account_type: AccountType | None = None
    status: AccountStatus | None = None
    currency: SupportedCurrency | None = None
    account_number: OptionalTrimmedStr = Field(default=None, max_length=32)


class AccountRead(ReadModel):
    """Public read representation of a simulated bank account."""

    id: uuid.UUID
    account_number: str
    owner_name: str
    account_type: AccountType
    normal_balance: NormalBalance
    currency: str
    balance_minor: NonNegativeMinorUnit
    status: AccountStatus
    created_at: datetime
    updated_at: datetime
