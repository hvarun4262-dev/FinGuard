"""Pydantic schemas for synthetic external beneficiaries (`beneficiaries`)."""

from datetime import datetime
from typing import Any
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
    """Full internal/admin read representation of a synthetic beneficiary."""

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
    allowlisted_at: datetime | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime


def mask_bank_account_number(value: str) -> str:
    """Mask a synthetic bank account number leaving at most the last 4 characters."""
    stripped = value.strip()
    if len(stripped) <= 4:
        return "****"
    return f"{'*' * (len(stripped) - 4)}{stripped[-4:]}"


class BeneficiarySummaryRead(ReadModel):
    """Minimized beneficiary response for general and agent-facing GET routes.

    Omits raw ``bank_account_number`` and ``routing_code`` while preserving
    identifying metadata and a masked account suffix for operational display.
    """

    id: uuid.UUID
    beneficiary_code: str
    legal_name: str
    display_name: str
    bank_name: str
    masked_bank_account_number: str
    currency: str
    status: BeneficiaryStatus
    is_allowlisted: bool
    allowlisted_at: datetime | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime

    @model_validator(mode="before")
    @classmethod
    def _minimize_sensitive_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            cleaned = {
                k: v
                for k, v in data.items()
                if k not in {"bank_account_number", "routing_code"}
            }
            if "masked_bank_account_number" not in cleaned and isinstance(
                data.get("bank_account_number"), str
            ):
                cleaned["masked_bank_account_number"] = mask_bank_account_number(
                    data["bank_account_number"]
                )
            return cleaned

        raw_account = getattr(data, "bank_account_number", None)
        if not isinstance(raw_account, str):
            return data

        return {
            "id": data.id,
            "beneficiary_code": data.beneficiary_code,
            "legal_name": data.legal_name,
            "display_name": data.display_name,
            "bank_name": data.bank_name,
            "masked_bank_account_number": mask_bank_account_number(raw_account),
            "currency": data.currency,
            "status": data.status,
            "is_allowlisted": data.is_allowlisted,
            "allowlisted_at": getattr(data, "allowlisted_at", None),
            "created_by": data.created_by,
            "created_at": data.created_at,
            "updated_at": data.updated_at,
        }
