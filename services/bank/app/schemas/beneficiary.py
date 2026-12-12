"""Pydantic schemas for synthetic external beneficiaries (`beneficiaries`)."""

from datetime import datetime
import uuid

from pydantic import Field, model_validator

from app.models.enums import BeneficiaryStatus
from app.schemas.common import (
    ExplicitBool,
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    PaginationFilter,
    ReadModel,
    StrictInputModel,
    SupportedCurrency,
)


class BeneficiaryCreate(StrictInputModel):
    """Input schema for creating an authoritative synthetic beneficiary.

    ``is_allowlisted`` is intentionally required with no silent default so
    approval status is always explicit. Protected fields (``id``, ``status``,
    ``created_by``, ``created_at``, ``updated_at``) are system-controlled.
    """

    beneficiary_code: NonEmptyTrimmedStr = Field(max_length=32)
    legal_name: NonEmptyTrimmedStr = Field(max_length=160)
    display_name: NonEmptyTrimmedStr = Field(max_length=120)
    bank_name: NonEmptyTrimmedStr = Field(max_length=120)
    bank_account_number: NonEmptyTrimmedStr = Field(max_length=34)
    routing_code: NonEmptyTrimmedStr = Field(max_length=32)
    currency: SupportedCurrency = "INR"
    is_allowlisted: ExplicitBool


class BeneficiaryUpdate(StrictInputModel):
    """Input schema for updating mutable beneficiary status/allowlist fields.

    Bank coordinates (``beneficiary_code``, ``bank_name``, ``bank_account_number``,
    ``routing_code``, ``currency``) are immutable after creation and rejected.
    """

    status: BeneficiaryStatus | None = None
    is_allowlisted: ExplicitBool | None = None

    @model_validator(mode="after")
    def _require_at_least_one_field(self) -> "BeneficiaryUpdate":
        if self.status is None and self.is_allowlisted is None:
            raise ValueError(
                "At least one of 'status' or 'is_allowlisted' must be provided."
            )
        return self


class BeneficiaryFilter(PaginationFilter):
    """Filter parameters for listing synthetic beneficiaries."""

    status: BeneficiaryStatus | None = None
    is_allowlisted: ExplicitBool | None = None
    beneficiary_code: OptionalTrimmedStr = Field(default=None, max_length=32)
    currency: SupportedCurrency | None = None


class BeneficiaryRead(ReadModel):
    """Public read representation of a synthetic beneficiary."""

    id: uuid.UUID
    beneficiary_code: str
    legal_name: str
    display_name: str
    bank_name: str
    bank_account_number: str
    routing_code: str
    currency: str
    status: BeneficiaryStatus
    is_allowlisted: bool
    created_by: str
    created_at: datetime
    updated_at: datetime
