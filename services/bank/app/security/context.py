"""Trusted server-side security context models for the FinGuard Security Gateway.

All models here represent authoritative server-assembled security state. They
are kept strictly separate from ``GatewayRequest`` so untrusted callers or AI
agents cannot inject principal identities, permissions, account authorization,
balances, or beneficiary allowlist claims.
"""

from typing import Annotated
import uuid

from pydantic import BeforeValidator, ConfigDict, Field, field_validator, model_validator

from app.auth import HTTP_PRINCIPAL_TYPES, Principal, PrincipalType
from app.models.enums import PaymentReservationStatus, PaymentStatus
from app.policy.context import AccountContext, BeneficiaryContext, SpendUsageContext
from app.policy.models import StrictAwareDatetime
from app.schemas.common import (
    NonEmptyTrimmedStr,
    NonNegativeMinorUnit,
    OptionalTrimmedStr,
    PositiveMinorUnit,
    StrictInputModel,
    SupportedCurrency,
)


def _validate_http_principal_type(value: object) -> PrincipalType:
    """Validate that ``value`` is a supported HTTP principal category (not ``system``)."""
    if isinstance(value, PrincipalType):
        resolved = value
    elif isinstance(value, str):
        resolved = PrincipalType(value)
    else:
        raise ValueError("principal_type must be a valid PrincipalType.")
    if resolved not in HTTP_PRINCIPAL_TYPES:
        raise ValueError(
            "Internal 'system' principal type is not permitted for HTTP/proposal authorization."
        )
    return resolved


def _validate_authorized_account_ids(value: object) -> frozenset[uuid.UUID]:
    """Validate a non-optional collection of authorized account UUIDs."""
    if value is None or isinstance(value, (str, bytes, dict)):
        raise ValueError(
            "authorized_account_ids must be a non-optional collection of account UUIDs."
        )
    if not isinstance(value, (frozenset, set, tuple, list)):
        raise ValueError(
            "authorized_account_ids must be a set, frozenset, tuple, or list of UUIDs."
        )

    parsed: list[uuid.UUID] = []
    for item in value:
        if isinstance(item, uuid.UUID):
            parsed.append(item)
        elif isinstance(item, str):
            parsed.append(uuid.UUID(item))
        else:
            raise ValueError("Each authorized account ID must be a valid UUID.")
    return frozenset(parsed)


def _validate_trusted_principal(value: object) -> Principal | None:
    """Accept only None or a genuine server-constructed HTTP Principal instance."""
    if value is None:
        return None
    if not isinstance(value, Principal):
        raise ValueError(
            "principal must be a server-verified app.auth.Principal instance."
        )
    if value.principal_type not in HTTP_PRINCIPAL_TYPES:
        raise ValueError("Principal type must be an HTTP principal category.")
    return value


HttpPrincipalType = Annotated[
    PrincipalType, BeforeValidator(_validate_http_principal_type)
]
AuthorizedAccountIdSet = Annotated[
    frozenset[uuid.UUID], BeforeValidator(_validate_authorized_account_ids)
]
TrustedPrincipal = Annotated[
    Principal | None, BeforeValidator(_validate_trusted_principal)
]


class AccountAuthorizationContext(StrictInputModel):
    """Trusted principal-to-account authorization scope.

    ``authorized_account_ids`` is strictly non-optional; an empty ``frozenset()``
    authorizes zero source accounts.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    principal_id: NonEmptyTrimmedStr = Field(max_length=128)
    principal_type: HttpPrincipalType
    authorized_account_ids: AuthorizedAccountIdSet


class PaymentLifecycleContext(StrictInputModel):
    """Authoritative persisted Payment state snapshot for lifecycle & binding checks."""

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    payment_id: uuid.UUID
    current_status: PaymentStatus
    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    source_account_id: uuid.UUID
    beneficiary_id: uuid.UUID
    invoice_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency
    proposed_by_type: HttpPrincipalType
    proposed_by_id: NonEmptyTrimmedStr = Field(max_length=128)
    gateway_decision_audit_id: uuid.UUID | None = None
    approval_id: uuid.UUID | None = None
    transaction_id: uuid.UUID | None = None


class ReservationContext(StrictInputModel):
    """Authoritative Stage 3C reservation state snapshot for the account and payment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    account_active_reserved_minor: NonNegativeMinorUnit
    existing_reservation_id: uuid.UUID | None = None
    existing_reservation_payment_id: uuid.UUID | None = None
    existing_reservation_source_account_id: uuid.UUID | None = None
    existing_reservation_amount_minor: PositiveMinorUnit | None = None
    existing_reservation_currency: SupportedCurrency | None = None
    existing_reservation_status: PaymentReservationStatus | None = None
    existing_reservation_created_at: StrictAwareDatetime | None = None
    existing_reservation_released_at: StrictAwareDatetime | None = None

    @model_validator(mode="after")
    def _validate_existing_reservation_fields(self) -> "ReservationContext":
        optional_fields = (
            self.existing_reservation_payment_id,
            self.existing_reservation_source_account_id,
            self.existing_reservation_amount_minor,
            self.existing_reservation_currency,
            self.existing_reservation_status,
            self.existing_reservation_created_at,
        )
        if self.existing_reservation_id is None:
            if any(field is not None for field in optional_fields) or (
                self.existing_reservation_released_at is not None
            ):
                raise ValueError(
                    "existing_reservation_* attributes require existing_reservation_id."
                )
            return self

        if any(field is None for field in optional_fields):
            raise ValueError(
                "All existing_reservation_* fields are required when existing_reservation_id is set."
            )

        is_released = (
            self.existing_reservation_status == PaymentReservationStatus.RELEASED
        )
        has_released_at = self.existing_reservation_released_at is not None
        if is_released != has_released_at:
            raise ValueError(
                "existing_reservation_released_at must be set iff status is 'released'."
            )
        return self


class SecurityContext(StrictInputModel):
    """Complete trusted server-side context evaluated by SecurityGateway."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        arbitrary_types_allowed=True,
        str_strip_whitespace=False,
    )

    evaluated_at: StrictAwareDatetime
    principal: TrustedPrincipal = None
    account_authorization: AccountAuthorizationContext | None = None
    account: AccountContext | None = None
    beneficiary: BeneficiaryContext | None = None
    payment_lifecycle: PaymentLifecycleContext | None = None
    reservation: ReservationContext | None = None
    spend_usage: SpendUsageContext | None = None
    correlation_id: OptionalTrimmedStr = Field(default=None, max_length=64)

    @field_validator("principal", mode="before")
    @classmethod
    def _ensure_trusted_principal(cls, value: object) -> Principal | None:
        return _validate_trusted_principal(value)
