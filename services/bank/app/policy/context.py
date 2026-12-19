"""Validated, immutable evaluation context models for the Policy Engine.

The Policy Engine operates strictly on structured, typed domain snapshots
assembled by trusted Bank Service code (never raw AI claims, ``raw_source_text``,
``Payment.purpose``, or sensitive beneficiary bank coordinates).
"""

import uuid

from pydantic import ConfigDict, Field, model_validator

from app.models.enums import AccountStatus, AccountType, BeneficiaryStatus, InvoiceStatus
from app.policy.models import ExactNonNegativeInt, StrictAwareDatetime
from app.schemas.common import (
    ExplicitBool,
    NonEmptyTrimmedStr,
    NonNegativeMinorUnit,
    PositiveMinorUnit,
    StrictCalendarDate,
    StrictInputModel,
    SupportedCurrency,
)
from app.schemas.reservation import AccountSpendUsageSummary


class AccountContext(StrictInputModel):
    """Authoritative operating-account state and active reservation total."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    account_id: uuid.UUID
    account_type: AccountType
    status: AccountStatus
    currency: SupportedCurrency
    balance_minor: NonNegativeMinorUnit
    active_reserved_minor: NonNegativeMinorUnit | None = None


class BeneficiaryContext(StrictInputModel):
    """Authoritative beneficiary verification state without raw bank coordinates."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    beneficiary_id: uuid.UUID
    beneficiary_code: NonEmptyTrimmedStr = Field(max_length=32)
    status: BeneficiaryStatus
    is_allowlisted: ExplicitBool
    allowlisted_at: StrictAwareDatetime | None = None
    currency: SupportedCurrency


class InvoiceContext(StrictInputModel):
    """Authoritative invoice terms isolated from untrusted ``raw_source_text``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invoice_id: uuid.UUID
    invoice_number: NonEmptyTrimmedStr = Field(max_length=64)
    beneficiary_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency
    status: InvoiceStatus
    issued_date: StrictCalendarDate
    due_date: StrictCalendarDate

    @model_validator(mode="after")
    def _validate_due_date(self) -> "InvoiceContext":
        if self.due_date < self.issued_date:
            raise ValueError("due_date must be greater than or equal to issued_date.")
        return self


class SpendUsageContext(StrictInputModel):
    """Validated POL-004 rolling-window spend summary matching Stage 3C accounting."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_account_id: uuid.UUID
    currency: SupportedCurrency
    window_start: StrictAwareDatetime
    window_end: StrictAwareDatetime
    executed_minor: NonNegativeMinorUnit
    reversed_minor: NonNegativeMinorUnit
    active_reserved_minor: NonNegativeMinorUnit
    total_usage_minor: NonNegativeMinorUnit

    @model_validator(mode="after")
    def _validate_window(self) -> "SpendUsageContext":
        if self.window_start > self.window_end:
            raise ValueError("window_start must be less than or equal to window_end.")
        return self

    @classmethod
    def from_usage_summary(cls, summary: AccountSpendUsageSummary) -> "SpendUsageContext":
        """Adapt a Stage 3C ``AccountSpendUsageSummary`` into Policy Engine context."""
        return cls(
            source_account_id=summary.source_account_id,
            currency=summary.currency,
            window_start=summary.window_start,
            window_end=summary.window_end,
            executed_minor=summary.executed_minor,
            reversed_minor=summary.reversed_minor,
            active_reserved_minor=summary.active_reserved_minor,
            total_usage_minor=summary.total_usage_minor,
        )


class VelocityContext(StrictInputModel):
    """Validated account-scoped payment count within the POL-006 rolling window."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_account_id: uuid.UUID
    window_start: StrictAwareDatetime
    window_end: StrictAwareDatetime
    qualifying_payment_count: ExactNonNegativeInt

    @model_validator(mode="after")
    def _validate_window(self) -> "VelocityContext":
        if self.window_start > self.window_end:
            raise ValueError("window_start must be less than or equal to window_end.")
        return self


class DuplicateContext(StrictInputModel):
    """Validated duplicate-payment and optional cross-invoice pattern context."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invoice_id: uuid.UUID
    conflicting_active_payment_ids: tuple[uuid.UUID, ...] = ()
    cross_invoice_match_payment_ids: tuple[uuid.UUID, ...] | None = None
    cross_invoice_window_start: StrictAwareDatetime | None = None
    cross_invoice_window_end: StrictAwareDatetime | None = None

    @model_validator(mode="after")
    def _validate_cross_invoice_window(self) -> "DuplicateContext":
        if (
            self.cross_invoice_window_start is not None
            and self.cross_invoice_window_end is not None
            and self.cross_invoice_window_start > self.cross_invoice_window_end
        ):
            raise ValueError(
                "cross_invoice_window_start must be less than or equal to cross_invoice_window_end."
            )
        return self


class PolicyEvaluationContext(StrictInputModel):
    """Complete evaluation snapshot passed to the Deterministic Policy Engine.

    ``evaluated_at`` is required explicitly (timezone-aware UTC) so repeated
    evaluations of the same inputs are 100% deterministic. Any missing
    sub-context causes rules requiring that context to fail closed with
    ``DATA_UNAVAILABLE`` rather than assuming zero or safe defaults.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    evaluated_at: StrictAwareDatetime
    account: AccountContext | None = None
    beneficiary: BeneficiaryContext | None = None
    invoice: InvoiceContext | None = None
    spend_usage: SpendUsageContext | None = None
    velocity: VelocityContext | None = None
    duplicate: DuplicateContext | None = None
