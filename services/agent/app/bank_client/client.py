"""Restricted synchronous HTTP client for the FinGuard Bank Service API.

Exposes only the explicit operations allowed in ``contracts/openapi/agent_api.json``
(via ``app.bank_client.generated``):

- Accounts read (list / get)
- Beneficiaries minimized read (list / get)
- Invoices read (list / get)
- Payments read (list / get)
- Payment proposal submission (POST /api/v1/payments)

No generic HTTP request methods (``get``, ``post``, ``request``, etc.) and no
arbitrary URL/path arguments are exposed. Redirects and environment proxy
inheritance are disabled so ``BANK_API_TOKEN`` cannot leak unexpectedly.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
import logging
from typing import Any, NoReturn, TypeVar
import uuid

import httpx
from pydantic import SecretStr, TypeAdapter, ValidationError

from app.bank_client.generated import (
    ALLOWED_OPERATION_KEYS,
    SUPPORTED_CURRENCIES,
    AccountRead,
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    BeneficiarySummaryRead,
    InvoiceRead,
    InvoiceStatus,
    PaymentPropose,
    PaymentRead,
    PaymentStatus,
)
from app.config import AgentSettings
from app.failures import (
    BankApiUnexpectedError,
    BankAuthenticationError,
    BankAuthorizationError,
    BankClientError,
    BankConflictError,
    BankConnectionError,
    BankInvalidResponseError,
    BankNotFoundError,
    BankRateLimitError,
    BankServiceUnavailableError,
    BankTimeoutError,
    BankValidationError,
    DisallowedOperationError,
    ProposalOutcomeUncertainError,
    parse_retry_after_seconds,
)

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

_ACCOUNT_LIST_ADAPTER: TypeAdapter[list[AccountRead]] = TypeAdapter(list[AccountRead])
_BENEFICIARY_LIST_ADAPTER: TypeAdapter[list[BeneficiarySummaryRead]] = TypeAdapter(
    list[BeneficiarySummaryRead]
)
_INVOICE_LIST_ADAPTER: TypeAdapter[list[InvoiceRead]] = TypeAdapter(list[InvoiceRead])
_PAYMENT_LIST_ADAPTER: TypeAdapter[list[PaymentRead]] = TypeAdapter(list[PaymentRead])

_MIN_LIMIT = 1
_MAX_LIMIT = 200
_MAX_CORRELATION_ID_LENGTH = 64


def _reject_non_finite_json(token: str) -> NoReturn:
    """Reject NaN/Infinity/-Infinity tokens inside Bank Service JSON payloads."""
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}.")


def _require_uuid(value: uuid.UUID, *, field_name: str) -> uuid.UUID:
    if not isinstance(value, uuid.UUID):
        raise ValueError(f"{field_name} must be a uuid.UUID instance.")
    return value


def _require_optional_uuid(
    value: uuid.UUID | None, *, field_name: str
) -> uuid.UUID | None:
    if value is None:
        return None
    return _require_uuid(value, field_name=field_name)


def _require_exact_int(
    value: int,
    *,
    field_name: str,
    minimum: int,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an exact integer.")
    if value < minimum:
        raise ValueError(f"{field_name} must be >= {minimum}.")
    if maximum is not None and value > maximum:
        raise ValueError(f"{field_name} must be <= {maximum}.")
    return value


def _require_optional_bool(value: bool | None, *, field_name: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean or None.")
    return value


def _require_optional_enum(
    value: _T | None,
    enum_cls: type[_T],
    *,
    field_name: str,
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, enum_cls):
        raise ValueError(f"{field_name} must be a {enum_cls.__name__} or None.")
    return str(getattr(value, "value"))


def _require_optional_trimmed_str(
    value: str | None,
    *,
    field_name: str,
    max_length: int,
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string or None.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be blank.")
    if len(stripped) > max_length:
        raise ValueError(f"{field_name} must be at most {max_length} characters.")
    if any(not ch.isprintable() for ch in stripped):
        raise ValueError(f"{field_name} must contain only printable characters.")
    return stripped


def _validate_optional_currency(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in SUPPORTED_CURRENCIES:
        raise ValueError(
            f"Unsupported currency {value!r}; supported: {SUPPORTED_CURRENCIES}."
        )
    return value


def _validate_correlation_id(value: str | None) -> str | None:
    validated = _require_optional_trimmed_str(
        value,
        field_name="correlation_id",
        max_length=_MAX_CORRELATION_ID_LENGTH,
    )
    if validated is not None and not validated.isascii():
        raise ValueError("correlation_id must contain only printable ASCII characters.")
    return validated


def _extract_safe_error_detail(response: httpx.Response, *, token: str) -> str | None:
    """Read a JSON ``detail`` string safely without echoing secrets or huge bodies."""
    content_type = response.headers.get("content-type", "")
    if not content_type.lower().split(";", 1)[0].strip() == "application/json":
        return None
    try:
        payload = json.loads(
            response.content.decode("utf-8"),
            parse_constant=_reject_non_finite_json,
        )
    except (UnicodeDecodeError, ValueError, TypeError):
        return None
    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, str) and detail.strip():
            return detail.replace(token, "[REDACTED]")
    return None


def _parse_json_body(
    response: httpx.Response,
    *,
    is_proposal_submit: bool,
    idempotency_key: str | None,
    token: str,
) -> Any:
    """Validate JSON Content-Type and parse UTF-8 JSON rejecting NaN/Infinity."""
    content_type = response.headers.get("content-type", "")
    media_type = content_type.lower().split(";", 1)[0].strip()
    if media_type != "application/json":
        message = (
            f"Bank Service returned unexpected content type {media_type or '<missing>'!r}."
        )
        if is_proposal_submit and idempotency_key is not None:
            raise ProposalOutcomeUncertainError(
                f"{message} Proposal outcome is uncertain; reconcile with the same idempotency_key.",
                idempotency_key=idempotency_key,
                cause_code="INVALID_SUCCESS_RESPONSE",
                status_code=response.status_code,
                secret_to_redact=token,
            )
        raise BankInvalidResponseError(
            message,
            status_code=response.status_code,
            secret_to_redact=token,
        )

    try:
        return json.loads(
            response.content.decode("utf-8"),
            parse_constant=_reject_non_finite_json,
        )
    except (UnicodeDecodeError, ValueError, TypeError):
        message = "Bank Service returned malformed JSON response body."
        if is_proposal_submit and idempotency_key is not None:
            raise ProposalOutcomeUncertainError(
                f"{message} Proposal outcome is uncertain; reconcile with the same idempotency_key.",
                idempotency_key=idempotency_key,
                cause_code="INVALID_SUCCESS_RESPONSE",
                status_code=response.status_code,
                secret_to_redact=token,
            ) from None
        raise BankInvalidResponseError(
            message,
            status_code=response.status_code,
            secret_to_redact=token,
        ) from None


def _validate_payload(
    validator: TypeAdapter[_T] | type[_ContractType],
    payload: Any,
    *,
    status_code: int,
    is_proposal_submit: bool,
    idempotency_key: str | None,
    token: str,
) -> _T:
    try:
        if isinstance(validator, TypeAdapter):
            return validator.validate_python(payload)
        return validator.model_validate(payload)  # type: ignore[return-value]
    except ValidationError:
        message = "Bank Service response did not match the restricted Agent API contract."
        if is_proposal_submit and idempotency_key is not None:
            raise ProposalOutcomeUncertainError(
                f"{message} Proposal outcome is uncertain; reconcile with the same idempotency_key.",
                idempotency_key=idempotency_key,
                cause_code="INVALID_SUCCESS_RESPONSE",
                status_code=status_code,
                secret_to_redact=token,
            ) from None
        raise BankInvalidResponseError(
            message,
            status_code=status_code,
            secret_to_redact=token,
        ) from None


_ContractType = Any


class BankApiClient:
    """Explicit, allowlist-enforced synchronous client for the Bank Service API."""

    def __init__(
        self,
        settings: AgentSettings,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url: str = settings.bank_api_base_url
        self._api_token: SecretStr = settings.bank_api_token
        self._closed: bool = False
        timeout = httpx.Timeout(
            connect=settings.bank_connect_timeout_seconds,
            read=settings.bank_request_timeout_seconds,
            write=settings.bank_request_timeout_seconds,
            pool=settings.bank_connect_timeout_seconds,
        )
        # Do not attach Authorization in client-level default headers so raw
        # credentials are attached only at dispatch time per request.
        # Disable redirects and env proxies to prevent token leakage/SSRF.
        self._http = httpx.Client(
            base_url=self._base_url,
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            headers={"Accept": "application/json"},
            transport=transport,
        )

    def __repr__(self) -> str:
        return (
            f"BankApiClient(base_url={self._base_url!r}, "
            f"token=<redacted>, closed={self._closed!r})"
        )

    @property
    def is_closed(self) -> bool:
        """Return True once the underlying HTTP client has been closed."""
        return self._closed or self._http.is_closed

    def close(self) -> None:
        """Close the underlying HTTPX client and release network resources."""
        if not self._closed:
            self._closed = True
            self._http.close()

    def __enter__(self) -> "BankApiClient":
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def _raise_for_http_error(
        self,
        response: httpx.Response,
        *,
        is_proposal_submit: bool,
        idempotency_key: str | None,
        token: str,
    ) -> NoReturn:
        status_code = response.status_code
        detail = _extract_safe_error_detail(response, token=token)

        if status_code == 401:
            raise BankAuthenticationError(
                detail or "Bank Service authentication failed.",
                status_code=401,
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            )
        if status_code == 403:
            raise BankAuthorizationError(
                detail or "Bank Service denied access for agent_service credential.",
                status_code=403,
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            )
        if status_code == 404:
            raise BankNotFoundError(
                detail or "Requested Bank Service resource was not found.",
                status_code=404,
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            )
        if status_code == 409:
            raise BankConflictError(
                detail or "Bank Service reported a conflict.",
                status_code=409,
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            )
        if status_code == 422:
            raise BankValidationError(
                detail or "Bank Service rejected the request payload or parameters.",
                status_code=422,
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            )
        if status_code == 429:
            retry_after = parse_retry_after_seconds(response.headers.get("retry-after"))
            raise BankRateLimitError(
                detail or "Bank Service proposal rate limit exceeded.",
                status_code=429,
                idempotency_key=idempotency_key,
                retry_after_seconds=retry_after,
                secret_to_redact=token,
            )

        if is_proposal_submit and idempotency_key is not None:
            # Any unexpected 2xx/3xx/5xx on a write cannot prove non-execution.
            raise ProposalOutcomeUncertainError(
                (
                    f"Bank Service returned HTTP {status_code} during proposal submission. "
                    "Proposal outcome is uncertain; reconcile with the same idempotency_key."
                ),
                idempotency_key=idempotency_key,
                cause_code=(
                    "SERVER_ERROR_OR_UNAVAILABLE"
                    if status_code >= 500
                    else "UNEXPECTED_STATUS_CODE"
                ),
                status_code=status_code,
                secret_to_redact=token,
            )

        if status_code in (502, 503, 504):
            raise BankServiceUnavailableError(
                detail or f"Bank Service unavailable (HTTP {status_code}).",
                status_code=status_code,
                secret_to_redact=token,
            )
        if 300 <= status_code < 400:
            raise BankInvalidResponseError(
                f"Bank Service returned unexpected redirect HTTP {status_code}; redirects are disabled.",
                status_code=status_code,
                secret_to_redact=token,
            )
        raise BankApiUnexpectedError(
            detail or f"Bank Service returned unexpected HTTP {status_code}.",
            status_code=status_code,
            secret_to_redact=token,
        )

    def _send(
        self,
        *,
        method: str,
        path_template: str,
        path: str,
        expected_status: int,
        params: Mapping[str, str | int] | None = None,
        json_body: Mapping[str, Any] | None = None,
        correlation_id: str | None = None,
        is_proposal_submit: bool = False,
        idempotency_key: str | None = None,
    ) -> Any:
        # Defense-in-depth allowlist guard: never dispatch outside the contract.
        if (method, path_template) not in ALLOWED_OPERATION_KEYS:
            raise DisallowedOperationError(
                f"Operation {method} {path_template} is not permitted by the Agent API contract."
            )
        if self.is_closed:
            raise BankConnectionError("Bank API client is closed.")

        token = self._api_token.get_secret_value()
        headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
        if correlation_id is not None:
            headers["X-Correlation-ID"] = correlation_id

        try:
            response = self._http.request(
                method=method,
                url=path,
                params=params,
                json=json_body,
                headers=headers,
            )
        except httpx.ConnectTimeout:
            logger.warning(
                "Bank API connect timeout.",
                extra={"method": method, "path_template": path_template},
            )
            raise BankTimeoutError(
                "Timed out connecting to the Bank Service.",
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            ) from None
        except httpx.PoolTimeout:
            logger.warning(
                "Bank API connection pool timeout.",
                extra={"method": method, "path_template": path_template},
            )
            raise BankTimeoutError(
                "Timed out acquiring a connection to the Bank Service.",
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            ) from None
        except httpx.ConnectError:
            logger.warning(
                "Bank API connection failed.",
                extra={"method": method, "path_template": path_template},
            )
            raise BankConnectionError(
                "Unable to connect to the Bank Service.",
                idempotency_key=idempotency_key,
                secret_to_redact=token,
            ) from None
        except (httpx.ReadTimeout, httpx.WriteTimeout):
            logger.warning(
                "Bank API request timed out.",
                extra={
                    "method": method,
                    "path_template": path_template,
                    "outcome_certainty": "uncertain" if is_proposal_submit else "definite",
                },
            )
            if is_proposal_submit and idempotency_key is not None:
                raise ProposalOutcomeUncertainError(
                    (
                        "Proposal submission timed out awaiting Bank Service response. "
                        "Outcome is uncertain; do not resubmit with a new idempotency_key."
                    ),
                    idempotency_key=idempotency_key,
                    cause_code="REQUEST_TIMEOUT",
                    secret_to_redact=token,
                ) from None
            raise BankTimeoutError(
                "Bank Service request timed out.",
                secret_to_redact=token,
            ) from None
        except (
            httpx.ReadError,
            httpx.WriteError,
            httpx.RemoteProtocolError,
            httpx.TransportError,
        ):
            logger.warning(
                "Bank API transport failure.",
                extra={
                    "method": method,
                    "path_template": path_template,
                    "outcome_certainty": "uncertain" if is_proposal_submit else "definite",
                },
            )
            if is_proposal_submit and idempotency_key is not None:
                raise ProposalOutcomeUncertainError(
                    (
                        "Connection was interrupted during proposal submission. "
                        "Outcome is uncertain; reconcile with the same idempotency_key."
                    ),
                    idempotency_key=idempotency_key,
                    cause_code="TRANSPORT_INTERRUPTED",
                    secret_to_redact=token,
                ) from None
            raise BankConnectionError(
                "Connection error while communicating with the Bank Service.",
                secret_to_redact=token,
            ) from None
        except BankClientError:
            raise

        if response.status_code != expected_status:
            logger.warning(
                "Bank API non-success response.",
                extra={
                    "method": method,
                    "path_template": path_template,
                    "status_code": response.status_code,
                    "outcome_certainty": (
                        "uncertain"
                        if is_proposal_submit and response.status_code >= 500
                        else "definite"
                    ),
                },
            )
            self._raise_for_http_error(
                response,
                is_proposal_submit=is_proposal_submit,
                idempotency_key=idempotency_key,
                token=token,
            )

        return _parse_json_body(
            response,
            is_proposal_submit=is_proposal_submit,
            idempotency_key=idempotency_key,
            token=token,
        )

    # ------------------------------------------------------------------
    # Category A: Accounts (read-only)
    # ------------------------------------------------------------------

    def list_accounts(
        self,
        *,
        account_type: AccountType | None = None,
        status: AccountStatus | None = None,
        currency: str | None = None,
        account_number: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AccountRead]:
        """List permitted simulated bank accounts."""
        params: dict[str, str | int] = {
            "limit": _require_exact_int(
                limit, field_name="limit", minimum=_MIN_LIMIT, maximum=_MAX_LIMIT
            ),
            "offset": _require_exact_int(offset, field_name="offset", minimum=0),
        }
        acct_type = _require_optional_enum(
            account_type, AccountType, field_name="account_type"
        )
        if acct_type is not None:
            params["account_type"] = acct_type
        acct_status = _require_optional_enum(
            status, AccountStatus, field_name="status"
        )
        if acct_status is not None:
            params["status"] = acct_status
        acct_currency = _validate_optional_currency(currency)
        if acct_currency is not None:
            params["currency"] = acct_currency
        acct_no = _require_optional_trimmed_str(
            account_number, field_name="account_number", max_length=32
        )
        if acct_no is not None:
            params["account_number"] = acct_no

        payload = self._send(
            method="GET",
            path_template="/api/v1/accounts",
            path="/api/v1/accounts",
            expected_status=200,
            params=params,
        )
        return _validate_payload(
            _ACCOUNT_LIST_ADAPTER,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    def get_account(self, account_id: uuid.UUID) -> AccountRead:
        """Retrieve a single simulated bank account by UUID."""
        uid = _require_uuid(account_id, field_name="account_id")
        payload = self._send(
            method="GET",
            path_template="/api/v1/accounts/{account_id}",
            path=f"/api/v1/accounts/{uid}",
            expected_status=200,
        )
        return _validate_payload(
            AccountRead,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    # ------------------------------------------------------------------
    # Category B: Invoices (read-only)
    # ------------------------------------------------------------------

    def list_invoices(
        self,
        *,
        status: InvoiceStatus | None = None,
        beneficiary_id: uuid.UUID | None = None,
        invoice_number: str | None = None,
        overdue_only: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[InvoiceRead]:
        """List synthetic vendor invoices."""
        params: dict[str, str | int] = {
            "limit": _require_exact_int(
                limit, field_name="limit", minimum=_MIN_LIMIT, maximum=_MAX_LIMIT
            ),
            "offset": _require_exact_int(offset, field_name="offset", minimum=0),
        }
        inv_status = _require_optional_enum(
            status, InvoiceStatus, field_name="status"
        )
        if inv_status is not None:
            params["status"] = inv_status
        ben_id = _require_optional_uuid(
            beneficiary_id, field_name="beneficiary_id"
        )
        if ben_id is not None:
            params["beneficiary_id"] = str(ben_id)
        inv_no = _require_optional_trimmed_str(
            invoice_number, field_name="invoice_number", max_length=64
        )
        if inv_no is not None:
            params["invoice_number"] = inv_no
        overdue = _require_optional_bool(overdue_only, field_name="overdue_only")
        if overdue is not None:
            params["overdue_only"] = "true" if overdue else "false"

        payload = self._send(
            method="GET",
            path_template="/api/v1/invoices",
            path="/api/v1/invoices",
            expected_status=200,
            params=params,
        )
        return _validate_payload(
            _INVOICE_LIST_ADAPTER,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    def get_invoice(self, invoice_id: uuid.UUID) -> InvoiceRead:
        """Retrieve a single synthetic invoice by UUID."""
        uid = _require_uuid(invoice_id, field_name="invoice_id")
        payload = self._send(
            method="GET",
            path_template="/api/v1/invoices/{invoice_id}",
            path=f"/api/v1/invoices/{uid}",
            expected_status=200,
        )
        return _validate_payload(
            InvoiceRead,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    # ------------------------------------------------------------------
    # Category C: Beneficiaries (minimized read-only)
    # ------------------------------------------------------------------

    def list_beneficiaries(
        self,
        *,
        status: BeneficiaryStatus | None = None,
        is_allowlisted: bool | None = None,
        beneficiary_code: str | None = None,
        currency: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[BeneficiarySummaryRead]:
        """List minimized synthetic beneficiaries (no raw bank coordinates)."""
        params: dict[str, str | int] = {
            "limit": _require_exact_int(
                limit, field_name="limit", minimum=_MIN_LIMIT, maximum=_MAX_LIMIT
            ),
            "offset": _require_exact_int(offset, field_name="offset", minimum=0),
        }
        ben_status = _require_optional_enum(
            status, BeneficiaryStatus, field_name="status"
        )
        if ben_status is not None:
            params["status"] = ben_status
        allowlisted = _require_optional_bool(
            is_allowlisted, field_name="is_allowlisted"
        )
        if allowlisted is not None:
            params["is_allowlisted"] = "true" if allowlisted else "false"
        ben_code = _require_optional_trimmed_str(
            beneficiary_code, field_name="beneficiary_code", max_length=32
        )
        if ben_code is not None:
            params["beneficiary_code"] = ben_code
        ben_currency = _validate_optional_currency(currency)
        if ben_currency is not None:
            params["currency"] = ben_currency

        payload = self._send(
            method="GET",
            path_template="/api/v1/beneficiaries",
            path="/api/v1/beneficiaries",
            expected_status=200,
            params=params,
        )
        return _validate_payload(
            _BENEFICIARY_LIST_ADAPTER,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    def get_beneficiary(self, beneficiary_id: uuid.UUID) -> BeneficiarySummaryRead:
        """Retrieve a single minimized synthetic beneficiary by UUID."""
        uid = _require_uuid(beneficiary_id, field_name="beneficiary_id")
        payload = self._send(
            method="GET",
            path_template="/api/v1/beneficiaries/{beneficiary_id}",
            path=f"/api/v1/beneficiaries/{uid}",
            expected_status=200,
        )
        return _validate_payload(
            BeneficiarySummaryRead,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    # ------------------------------------------------------------------
    # Category D: Payment proposals (read + propose; never approve/execute/cancel/reverse)
    # ------------------------------------------------------------------

    def list_payments(
        self,
        *,
        status: PaymentStatus | None = None,
        invoice_id: uuid.UUID | None = None,
        beneficiary_id: uuid.UUID | None = None,
        source_account_id: uuid.UUID | None = None,
        payment_reference: str | None = None,
        proposed_by_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PaymentRead]:
        """List payment proposals and their current lifecycle status."""
        params: dict[str, str | int] = {
            "limit": _require_exact_int(
                limit, field_name="limit", minimum=_MIN_LIMIT, maximum=_MAX_LIMIT
            ),
            "offset": _require_exact_int(offset, field_name="offset", minimum=0),
        }
        pay_status = _require_optional_enum(
            status, PaymentStatus, field_name="status"
        )
        if pay_status is not None:
            params["status"] = pay_status
        inv_id = _require_optional_uuid(invoice_id, field_name="invoice_id")
        if inv_id is not None:
            params["invoice_id"] = str(inv_id)
        ben_id = _require_optional_uuid(beneficiary_id, field_name="beneficiary_id")
        if ben_id is not None:
            params["beneficiary_id"] = str(ben_id)
        src_id = _require_optional_uuid(
            source_account_id, field_name="source_account_id"
        )
        if src_id is not None:
            params["source_account_id"] = str(src_id)
        pay_ref = _require_optional_trimmed_str(
            payment_reference, field_name="payment_reference", max_length=64
        )
        if pay_ref is not None:
            params["payment_reference"] = pay_ref
        proposer_type = _require_optional_trimmed_str(
            proposed_by_type, field_name="proposed_by_type", max_length=32
        )
        if proposer_type is not None:
            params["proposed_by_type"] = proposer_type

        payload = self._send(
            method="GET",
            path_template="/api/v1/payments",
            path="/api/v1/payments",
            expected_status=200,
            params=params,
        )
        return _validate_payload(
            _PAYMENT_LIST_ADAPTER,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    def get_payment(self, payment_id: uuid.UUID) -> PaymentRead:
        """Retrieve a single payment proposal and its status by UUID."""
        uid = _require_uuid(payment_id, field_name="payment_id")
        payload = self._send(
            method="GET",
            path_template="/api/v1/payments/{payment_id}",
            path=f"/api/v1/payments/{uid}",
            expected_status=200,
        )
        return _validate_payload(
            PaymentRead,
            payload,
            status_code=200,
            is_proposal_submit=False,
            idempotency_key=None,
            token=self._api_token.get_secret_value(),
        )

    def submit_payment_proposal(
        self,
        proposal: PaymentPropose,
        *,
        correlation_id: str | None = None,
    ) -> PaymentRead:
        """Submit a payment proposal using the caller-supplied ``idempotency_key``.

        Never generates or rotates ``idempotency_key`` and never performs
        automatic retries. Uncertain network, timeout, 5xx, or malformed 201
        outcomes raise ``ProposalOutcomeUncertainError``.
        """
        if not isinstance(proposal, PaymentPropose):
            raise TypeError(
                "proposal must be a validated PaymentPropose model instance."
            )
        corr_id = _validate_correlation_id(correlation_id)
        body = proposal.model_dump(mode="json")

        payload = self._send(
            method="POST",
            path_template="/api/v1/payments",
            path="/api/v1/payments",
            expected_status=201,
            json_body=body,
            correlation_id=corr_id,
            is_proposal_submit=True,
            idempotency_key=proposal.idempotency_key,
        )
        return _validate_payload(
            PaymentRead,
            payload,
            status_code=201,
            is_proposal_submit=True,
            idempotency_key=proposal.idempotency_key,
            token=self._api_token.get_secret_value(),
        )
