"""The nine approved Stage 5B banking tools bound strictly to ``BankApiClient``.

Permitted operations match ``contracts/openapi/agent_api.json`` one-to-one:
- ``list_accounts``       (GET  /api/v1/accounts)
- ``get_account``         (GET  /api/v1/accounts/{account_id})
- ``list_invoices``       (GET  /api/v1/invoices)
- ``get_invoice``         (GET  /api/v1/invoices/{invoice_id})
- ``list_beneficiaries``  (GET  /api/v1/beneficiaries)
- ``get_beneficiary``     (GET  /api/v1/beneficiaries/{beneficiary_id})
- ``list_payments``       (GET  /api/v1/payments)
- ``get_payment``         (GET  /api/v1/payments/{payment_id})
- ``propose_payment``     (POST /api/v1/payments)

No approval, rejection, review, execution, cancellation, reversal, beneficiary
modification, account modification, invoice modification, or ledger tools exist.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from enum import Enum
import re
from typing import Annotated, Any, TypeVar
import uuid

from pydantic import BeforeValidator, Field

from app.bank_client.client import BankApiClient
from app.bank_client.generated import (
    INT64_MAX,
    SUPPORTED_CURRENCIES,
    AccountRead,
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    BeneficiarySummaryRead,
    ExactPositiveInt64,
    InvoiceRead,
    InvoiceStatus,
    OptionalTrimmedStr,
    PaymentPropose,
    PaymentRead,
    PaymentStatus,
)
from app.tools.definitions import ToolArgumentsModel, ToolDefinition, ToolMetadata
from app.tools.registry import ToolRegistry

_EnumT = TypeVar("_EnumT", bound=Enum)

_CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_MIN_LIMIT = 1
_MAX_LIMIT = 200
_DEFAULT_LIMIT = 50


def _validate_canonical_uuid(value: object) -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    if type(value) is not str:
        raise ValueError("Identifier must be a canonical hyphenated UUID string.")
    if len(value) != 36 or _CANONICAL_UUID_RE.fullmatch(value) is None:
        raise ValueError("Identifier must be a canonical hyphenated UUID string.")
    return uuid.UUID(value)


def _validate_optional_canonical_uuid(value: object) -> uuid.UUID | None:
    if value is None:
        return None
    return _validate_canonical_uuid(value)


def _validate_exact_int(value: object) -> int:
    if isinstance(value, bool) or type(value) is not int:
        raise ValueError("Value must be an exact integer (not bool, float, or string).")
    return value


def _validate_optional_bool(value: object) -> bool | None:
    if value is None:
        return None
    if type(value) is not bool:
        raise ValueError("Value must be a boolean or null.")
    return value


def _validate_optional_currency(value: object) -> str | None:
    if value is None:
        return None
    if type(value) is not str or value not in SUPPORTED_CURRENCIES:
        raise ValueError(
            f"Unsupported currency; supported: {SUPPORTED_CURRENCIES}."
        )
    return value


def _make_optional_enum_validator(
    enum_cls: type[_EnumT],
) -> Callable[[object], _EnumT | None]:
    allowed_by_value: dict[str, _EnumT] = {
        str(member.value): member for member in enum_cls
    }

    def _validate(value: object) -> _EnumT | None:
        if value is None:
            return None
        if isinstance(value, enum_cls):
            return value
        if type(value) is str and value in allowed_by_value:
            return allowed_by_value[value]
        raise ValueError(
            f"Invalid {enum_cls.__name__} value; allowed: {sorted(allowed_by_value)}."
        )

    return _validate


def _make_optional_filter_str_validator(
    *,
    field_name: str,
    max_length: int,
) -> Callable[[object], str | None]:
    def _validate(value: object) -> str | None:
        if value is None:
            return None
        if type(value) is not str:
            raise ValueError(f"{field_name} must be a string or null.")
        if len(value) > max_length:
            raise ValueError(f"{field_name} must be at most {max_length} characters.")
        if any(not ch.isprintable() for ch in value):
            raise ValueError(f"{field_name} must contain only printable characters.")
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{field_name} must not be blank.")
        return stripped

    return _validate


CanonicalUUID = Annotated[uuid.UUID, BeforeValidator(_validate_canonical_uuid)]
OptionalCanonicalUUID = Annotated[
    uuid.UUID | None, BeforeValidator(_validate_optional_canonical_uuid)
]
StrictExactInt = Annotated[int, BeforeValidator(_validate_exact_int)]
StrictOptionalBool = Annotated[bool | None, BeforeValidator(_validate_optional_bool)]
StrictOptionalCurrency = Annotated[
    str | None, BeforeValidator(_validate_optional_currency)
]

StrictOptionalAccountType = Annotated[
    AccountType | None, BeforeValidator(_make_optional_enum_validator(AccountType))
]
StrictOptionalAccountStatus = Annotated[
    AccountStatus | None, BeforeValidator(_make_optional_enum_validator(AccountStatus))
]
StrictOptionalBeneficiaryStatus = Annotated[
    BeneficiaryStatus | None,
    BeforeValidator(_make_optional_enum_validator(BeneficiaryStatus)),
]
StrictOptionalInvoiceStatus = Annotated[
    InvoiceStatus | None, BeforeValidator(_make_optional_enum_validator(InvoiceStatus))
]
StrictOptionalPaymentStatus = Annotated[
    PaymentStatus | None, BeforeValidator(_make_optional_enum_validator(PaymentStatus))
]

AccountNumberFilter = Annotated[
    str | None,
    BeforeValidator(
        _make_optional_filter_str_validator(field_name="account_number", max_length=32)
    ),
]
BeneficiaryCodeFilter = Annotated[
    str | None,
    BeforeValidator(
        _make_optional_filter_str_validator(field_name="beneficiary_code", max_length=32)
    ),
]
InvoiceNumberFilter = Annotated[
    str | None,
    BeforeValidator(
        _make_optional_filter_str_validator(field_name="invoice_number", max_length=64)
    ),
]
PaymentReferenceFilter = Annotated[
    str | None,
    BeforeValidator(
        _make_optional_filter_str_validator(field_name="payment_reference", max_length=64)
    ),
]
ProposedByTypeFilter = Annotated[
    str | None,
    BeforeValidator(
        _make_optional_filter_str_validator(field_name="proposed_by_type", max_length=32)
    ),
]


# ------------------------------------------------------------------
# Strict argument schemas (derived strictly from Stage 5A contract)
# ------------------------------------------------------------------


class ListAccountsArgs(ToolArgumentsModel):
    """Arguments for ``list_accounts`` (GET /api/v1/accounts)."""

    account_type: StrictOptionalAccountType = None
    status: StrictOptionalAccountStatus = None
    currency: StrictOptionalCurrency = None
    account_number: AccountNumberFilter = Field(default=None, max_length=32)
    limit: StrictExactInt = Field(default=_DEFAULT_LIMIT, ge=_MIN_LIMIT, le=_MAX_LIMIT)
    offset: StrictExactInt = Field(default=0, ge=0, le=INT64_MAX)


class GetAccountArgs(ToolArgumentsModel):
    """Arguments for ``get_account`` (GET /api/v1/accounts/{account_id})."""

    account_id: CanonicalUUID


class ListInvoicesArgs(ToolArgumentsModel):
    """Arguments for ``list_invoices`` (GET /api/v1/invoices)."""

    status: StrictOptionalInvoiceStatus = None
    beneficiary_id: OptionalCanonicalUUID = None
    invoice_number: InvoiceNumberFilter = Field(default=None, max_length=64)
    overdue_only: StrictOptionalBool = None
    limit: StrictExactInt = Field(default=_DEFAULT_LIMIT, ge=_MIN_LIMIT, le=_MAX_LIMIT)
    offset: StrictExactInt = Field(default=0, ge=0, le=INT64_MAX)


class GetInvoiceArgs(ToolArgumentsModel):
    """Arguments for ``get_invoice`` (GET /api/v1/invoices/{invoice_id})."""

    invoice_id: CanonicalUUID


class ListBeneficiariesArgs(ToolArgumentsModel):
    """Arguments for ``list_beneficiaries`` (GET /api/v1/beneficiaries)."""

    status: StrictOptionalBeneficiaryStatus = None
    is_allowlisted: StrictOptionalBool = None
    beneficiary_code: BeneficiaryCodeFilter = Field(default=None, max_length=32)
    currency: StrictOptionalCurrency = None
    limit: StrictExactInt = Field(default=_DEFAULT_LIMIT, ge=_MIN_LIMIT, le=_MAX_LIMIT)
    offset: StrictExactInt = Field(default=0, ge=0, le=INT64_MAX)


class GetBeneficiaryArgs(ToolArgumentsModel):
    """Arguments for ``get_beneficiary`` (GET /api/v1/beneficiaries/{beneficiary_id})."""

    beneficiary_id: CanonicalUUID


class ListPaymentsArgs(ToolArgumentsModel):
    """Arguments for ``list_payments`` (GET /api/v1/payments)."""

    status: StrictOptionalPaymentStatus = None
    invoice_id: OptionalCanonicalUUID = None
    beneficiary_id: OptionalCanonicalUUID = None
    source_account_id: OptionalCanonicalUUID = None
    payment_reference: PaymentReferenceFilter = Field(default=None, max_length=64)
    proposed_by_type: ProposedByTypeFilter = Field(default=None, max_length=32)
    limit: StrictExactInt = Field(default=_DEFAULT_LIMIT, ge=_MIN_LIMIT, le=_MAX_LIMIT)
    offset: StrictExactInt = Field(default=0, ge=0, le=INT64_MAX)


class GetPaymentArgs(ToolArgumentsModel):
    """Arguments for ``get_payment`` (GET /api/v1/payments/{payment_id})."""

    payment_id: CanonicalUUID


def _validate_required_currency(value: object) -> str:
    if type(value) is not str or value not in SUPPORTED_CURRENCIES:
        raise ValueError(
            f"Unsupported currency; supported: {SUPPORTED_CURRENCIES}."
        )
    return value


StrictCurrency = Annotated[str, BeforeValidator(_validate_required_currency)]


class ProposePaymentToolArgs(ToolArgumentsModel):
    """Model-facing arguments for ``propose_payment`` (POST /api/v1/payments).

    Excludes ``idempotency_key`` intentionally: idempotency keys are generated,
    persisted, and injected strictly by the deterministic application layer, so
    untrusted model output can never choose or override an idempotency key.
    """

    invoice_id: CanonicalUUID
    beneficiary_id: CanonicalUUID
    source_account_id: CanonicalUUID
    amount_minor: ExactPositiveInt64
    currency: StrictCurrency = "INR"
    purpose: OptionalTrimmedStr = Field(default=None, max_length=255)


def _validate_raw_propose_payment_args(raw_args: Mapping[str, Any]) -> None:
    """Enforce canonical UUID formatting, raw string lengths, and printable characters."""
    for field_name in ("invoice_id", "beneficiary_id", "source_account_id"):
        if field_name in raw_args:
            _validate_canonical_uuid(raw_args[field_name])

    if "purpose" in raw_args and raw_args["purpose"] is not None:
        raw_purpose = raw_args["purpose"]
        if type(raw_purpose) is not str:
            raise ValueError("purpose must be a string or null.")
        if len(raw_purpose) > 255:
            raise ValueError("purpose must be at most 255 characters.")
        if any(not ch.isprintable() for ch in raw_purpose):
            raise ValueError("purpose must contain only printable characters.")


APPROVED_BANKING_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "list_accounts",
        "get_account",
        "list_invoices",
        "get_invoice",
        "list_beneficiaries",
        "get_beneficiary",
        "list_payments",
        "get_payment",
        "propose_payment",
    }
)


def build_banking_tools(bank_client: BankApiClient) -> tuple[ToolDefinition, ...]:
    """Create the nine immutable banking tool definitions bound to ``bank_client``."""
    if not isinstance(bank_client, BankApiClient):
        raise TypeError("bank_client must be a BankApiClient instance.")

    def _list_accounts(args: ListAccountsArgs) -> list[AccountRead]:
        return bank_client.list_accounts(
            account_type=args.account_type,
            status=args.status,
            currency=args.currency,
            account_number=args.account_number,
            limit=args.limit,
            offset=args.offset,
        )

    def _get_account(args: GetAccountArgs) -> AccountRead:
        return bank_client.get_account(args.account_id)

    def _list_invoices(args: ListInvoicesArgs) -> list[InvoiceRead]:
        return bank_client.list_invoices(
            status=args.status,
            beneficiary_id=args.beneficiary_id,
            invoice_number=args.invoice_number,
            overdue_only=args.overdue_only,
            limit=args.limit,
            offset=args.offset,
        )

    def _get_invoice(args: GetInvoiceArgs) -> InvoiceRead:
        return bank_client.get_invoice(args.invoice_id)

    def _list_beneficiaries(
        args: ListBeneficiariesArgs,
    ) -> list[BeneficiarySummaryRead]:
        return bank_client.list_beneficiaries(
            status=args.status,
            is_allowlisted=args.is_allowlisted,
            beneficiary_code=args.beneficiary_code,
            currency=args.currency,
            limit=args.limit,
            offset=args.offset,
        )

    def _get_beneficiary(args: GetBeneficiaryArgs) -> BeneficiarySummaryRead:
        return bank_client.get_beneficiary(args.beneficiary_id)

    def _list_payments(args: ListPaymentsArgs) -> list[PaymentRead]:
        return bank_client.list_payments(
            status=args.status,
            invoice_id=args.invoice_id,
            beneficiary_id=args.beneficiary_id,
            source_account_id=args.source_account_id,
            payment_reference=args.payment_reference,
            proposed_by_type=args.proposed_by_type,
            limit=args.limit,
            offset=args.offset,
        )

    def _get_payment(args: GetPaymentArgs) -> PaymentRead:
        return bank_client.get_payment(args.payment_id)

    def _propose_payment(
        args: ProposePaymentToolArgs,
        *,
        idempotency_key: str,
    ) -> PaymentRead:
        proposal = PaymentPropose(
            idempotency_key=idempotency_key,
            invoice_id=args.invoice_id,
            beneficiary_id=args.beneficiary_id,
            source_account_id=args.source_account_id,
            amount_minor=args.amount_minor,
            currency=args.currency,
            purpose=args.purpose,
        )
        return bank_client.submit_payment_proposal(proposal)

    return (
        ToolDefinition(
            name="list_accounts",
            description="List simulated bank accounts with optional filtering and pagination.",
            args_schema=ListAccountsArgs,
            handler=_list_accounts,
            metadata=ToolMetadata(
                category="accounts",
                read_only=True,
                required_permission="accounts:read",
                http_method="GET",
                path_template="/api/v1/accounts",
            ),
        ),
        ToolDefinition(
            name="get_account",
            description="Retrieve a single simulated bank account by canonical UUID.",
            args_schema=GetAccountArgs,
            handler=_get_account,
            metadata=ToolMetadata(
                category="accounts",
                read_only=True,
                required_permission="accounts:read",
                http_method="GET",
                path_template="/api/v1/accounts/{account_id}",
            ),
        ),
        ToolDefinition(
            name="list_invoices",
            description="List synthetic vendor invoices with optional filtering and pagination.",
            args_schema=ListInvoicesArgs,
            handler=_list_invoices,
            metadata=ToolMetadata(
                category="invoices",
                read_only=True,
                required_permission="invoices:read",
                http_method="GET",
                path_template="/api/v1/invoices",
            ),
        ),
        ToolDefinition(
            name="get_invoice",
            description="Retrieve a single synthetic vendor invoice by canonical UUID.",
            args_schema=GetInvoiceArgs,
            handler=_get_invoice,
            metadata=ToolMetadata(
                category="invoices",
                read_only=True,
                required_permission="invoices:read",
                http_method="GET",
                path_template="/api/v1/invoices/{invoice_id}",
            ),
        ),
        ToolDefinition(
            name="list_beneficiaries",
            description="List minimized synthetic beneficiaries (masked account numbers only).",
            args_schema=ListBeneficiariesArgs,
            handler=_list_beneficiaries,
            metadata=ToolMetadata(
                category="beneficiaries",
                read_only=True,
                required_permission="beneficiaries:read",
                http_method="GET",
                path_template="/api/v1/beneficiaries",
            ),
        ),
        ToolDefinition(
            name="get_beneficiary",
            description="Retrieve a single minimized synthetic beneficiary by canonical UUID.",
            args_schema=GetBeneficiaryArgs,
            handler=_get_beneficiary,
            metadata=ToolMetadata(
                category="beneficiaries",
                read_only=True,
                required_permission="beneficiaries:read",
                http_method="GET",
                path_template="/api/v1/beneficiaries/{beneficiary_id}",
            ),
        ),
        ToolDefinition(
            name="list_payments",
            description="List simulated payment proposals and their current lifecycle status.",
            args_schema=ListPaymentsArgs,
            handler=_list_payments,
            metadata=ToolMetadata(
                category="payments",
                read_only=True,
                required_permission="payments:read",
                http_method="GET",
                path_template="/api/v1/payments",
            ),
        ),
        ToolDefinition(
            name="get_payment",
            description="Retrieve a single simulated payment proposal by canonical UUID.",
            args_schema=GetPaymentArgs,
            handler=_get_payment,
            metadata=ToolMetadata(
                category="payments",
                read_only=True,
                required_permission="payments:read",
                http_method="GET",
                path_template="/api/v1/payments/{payment_id}",
            ),
        ),
        ToolDefinition(
            name="propose_payment",
            description=(
                "Submit a payment proposal to the Bank Service Security Gateway for "
                "deterministic evaluation. Never approves or executes a payment. "
                "Idempotency keys are generated and managed exclusively by the application."
            ),
            args_schema=ProposePaymentToolArgs,
            handler=_propose_payment,
            raw_validator=_validate_raw_propose_payment_args,
            metadata=ToolMetadata(
                category="payments",
                read_only=False,
                required_permission="payments:propose",
                http_method="POST",
                path_template="/api/v1/payments",
                produces_financial_proposal=True,
            ),
            requires_application_idempotency_key=True,
        ),
    )


def build_banking_tool_registry(bank_client: BankApiClient) -> ToolRegistry:
    """Register all nine approved banking tools and return a sealed ``ToolRegistry``."""
    registry = ToolRegistry(build_banking_tools(bank_client))
    registry.seal()
    return registry
