"""Unit tests for BankApiClient requests, parsing, error mapping, and lifecycle."""

from __future__ import annotations

import logging
import uuid

import httpx
import pytest

from app.bank_client.client import BankApiClient
from app.bank_client.generated import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentPropose,
    PaymentStatus,
)
from app.config import AgentSettings
from app.failures import (
    BankApiUnexpectedError,
    BankAuthenticationError,
    BankAuthorizationError,
    BankConflictError,
    BankConnectionError,
    BankInvalidResponseError,
    BankNotFoundError,
    BankRateLimitError,
    BankServiceUnavailableError,
    BankTimeoutError,
    BankValidationError,
    ProposalOutcomeUncertainError,
)
from tests.conftest import (
    TEST_BANK_API_TOKEN,
    TEST_BANK_BASE_URL,
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
    make_payment_payload,
)


def test_permitted_get_operations_send_scoped_bearer_and_filters(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    recorded: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append(request)
        assert request.headers["authorization"] == f"Bearer {TEST_BANK_API_TOKEN}"
        assert str(request.url).startswith(TEST_BANK_BASE_URL)
        path = request.url.path
        if path == "/api/v1/accounts":
            return httpx.Response(200, json=[make_account_payload(sample_account_id)])
        if path == f"/api/v1/accounts/{sample_account_id}":
            return httpx.Response(200, json=make_account_payload(sample_account_id))
        if path == "/api/v1/beneficiaries":
            return httpx.Response(
                200, json=[make_beneficiary_payload(sample_beneficiary_id)]
            )
        if path == f"/api/v1/beneficiaries/{sample_beneficiary_id}":
            return httpx.Response(
                200, json=make_beneficiary_payload(sample_beneficiary_id)
            )
        if path == "/api/v1/invoices":
            return httpx.Response(
                200,
                json=[make_invoice_payload(sample_invoice_id, sample_beneficiary_id)],
            )
        if path == f"/api/v1/invoices/{sample_invoice_id}":
            return httpx.Response(
                200,
                json=make_invoice_payload(sample_invoice_id, sample_beneficiary_id),
            )
        if path == "/api/v1/payments":
            return httpx.Response(
                200,
                json=[
                    make_payment_payload(
                        sample_payment_id,
                        invoice_id=sample_invoice_id,
                        beneficiary_id=sample_beneficiary_id,
                        source_account_id=sample_account_id,
                    )
                ],
            )
        if path == f"/api/v1/payments/{sample_payment_id}":
            return httpx.Response(
                200,
                json=make_payment_payload(
                    sample_payment_id,
                    invoice_id=sample_invoice_id,
                    beneficiary_id=sample_beneficiary_id,
                    source_account_id=sample_account_id,
                ),
            )
        raise AssertionError(f"Unexpected path requested: {path}")

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        accounts = client.list_accounts(
            account_type=AccountType.OPERATING,
            status=AccountStatus.ACTIVE,
            currency="INR",
            account_number="OP-ACME-001",
            limit=25,
            offset=0,
        )
        account = client.get_account(sample_account_id)
        beneficiaries = client.list_beneficiaries(
            status=BeneficiaryStatus.ACTIVE,
            is_allowlisted=True,
            beneficiary_code="BEN-CLOUD-001",
            currency="INR",
        )
        beneficiary = client.get_beneficiary(sample_beneficiary_id)
        invoices = client.list_invoices(
            status=InvoiceStatus.OPEN,
            beneficiary_id=sample_beneficiary_id,
            invoice_number="INV-SEED-2026-001",
            overdue_only=False,
        )
        invoice = client.get_invoice(sample_invoice_id)
        payments = client.list_payments(
            status=PaymentStatus.GATEWAY_APPROVED,
            invoice_id=sample_invoice_id,
            beneficiary_id=sample_beneficiary_id,
            source_account_id=sample_account_id,
            payment_reference="PAY-ABCDEF012345",
            proposed_by_type="agent_service",
        )
        payment = client.get_payment(sample_payment_id)

    assert len(recorded) == 8
    assert accounts[0].id == sample_account_id
    assert account.balance_minor == 25_000_000
    assert beneficiaries[0].masked_bank_account_number == "********1234"
    assert beneficiary.is_allowlisted is True
    assert invoices[0].invoice_number == "INV-SEED-2026-001"
    assert invoice.is_overdue is False
    assert payments[0].status is PaymentStatus.GATEWAY_APPROVED
    assert payment.id == sample_payment_id
    assert recorded[0].url.params["account_type"] == "operating"
    assert recorded[2].url.params["is_allowlisted"] == "true"
    assert recorded[4].url.params["overdue_only"] == "false"
    assert client.is_closed is True


def test_submit_payment_proposal_sends_exact_body_and_correlation_id(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    captured_body: list[bytes] = []
    captured_headers: list[httpx.Headers] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/api/v1/payments"
        captured_body.append(request.content)
        captured_headers.append(request.headers)
        return httpx.Response(
            201,
            json=make_payment_payload(
                sample_payment_id,
                invoice_id=sample_invoice_id,
                beneficiary_id=sample_beneficiary_id,
                source_account_id=sample_account_id,
                idempotency_key="idem-submit-001",
                purpose="Cloud invoice payment",
            ),
        )

    proposal = PaymentPropose(
        idempotency_key="  idem-submit-001  ",
        invoice_id=sample_invoice_id,
        beneficiary_id=sample_beneficiary_id,
        source_account_id=sample_account_id,
        amount_minor=1_250_000,
        currency="INR",
        purpose="  Cloud invoice payment  ",
    )

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        result = client.submit_payment_proposal(proposal, correlation_id="corr-5a-01")

    assert result.id == sample_payment_id
    assert result.status is PaymentStatus.GATEWAY_APPROVED
    assert captured_headers[0]["authorization"] == f"Bearer {TEST_BANK_API_TOKEN}"
    assert captured_headers[0]["x-correlation-id"] == "corr-5a-01"
    import json

    sent = json.loads(captured_body[0].decode("utf-8"))
    assert sent == {
        "idempotency_key": "idem-submit-001",
        "invoice_id": str(sample_invoice_id),
        "beneficiary_id": str(sample_beneficiary_id),
        "source_account_id": str(sample_account_id),
        "amount_minor": 1_250_000,
        "currency": "INR",
        "purpose": "Cloud invoice payment",
    }


@pytest.mark.parametrize(
    ("status_code", "headers", "expected_exc"),
    [
        (401, {}, BankAuthenticationError),
        (403, {}, BankAuthorizationError),
        (404, {}, BankNotFoundError),
        (409, {}, BankConflictError),
        (422, {}, BankValidationError),
        (429, {"Retry-After": "7"}, BankRateLimitError),
        (502, {}, BankServiceUnavailableError),
        (503, {}, BankServiceUnavailableError),
        (504, {}, BankServiceUnavailableError),
        (302, {"Location": "https://evil.example/steal"}, BankInvalidResponseError),
        (418, {}, BankApiUnexpectedError),
    ],
)
def test_get_http_error_mapping_and_token_redaction(
    agent_settings: AgentSettings,
    caplog: pytest.LogCaptureFixture,
    status_code: int,
    headers: dict[str, str],
    expected_exc: type[Exception],
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code,
            headers=headers,
            json={"detail": f"Upstream detail echoed {TEST_BANK_API_TOKEN}"},
        )

    caplog.set_level(logging.WARNING)
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(expected_exc) as exc_info:
            client.list_accounts()

    assert TEST_BANK_API_TOKEN not in str(exc_info.value)
    assert TEST_BANK_API_TOKEN not in caplog.text
    if expected_exc is BankRateLimitError:
        assert exc_info.value.retry_after_seconds == 7  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("transport_exc", "expected_exc"),
    [
        (httpx.ConnectError("connection refused"), BankConnectionError),
        (httpx.ConnectTimeout("connect timed out"), BankTimeoutError),
        (httpx.ReadTimeout("read timed out"), BankTimeoutError),
        (httpx.PoolTimeout("pool timed out"), BankTimeoutError),
        (httpx.RemoteProtocolError("server disconnected"), BankConnectionError),
    ],
)
def test_get_transport_errors_map_cleanly(
    agent_settings: AgentSettings,
    transport_exc: Exception,
    expected_exc: type[Exception],
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise transport_exc

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(expected_exc):
            client.list_accounts()


@pytest.mark.parametrize(
    "bad_response",
    [
        httpx.Response(200, text="<html>not json</html>", headers={"content-type": "text/html"}),
        httpx.Response(200, text="{malformed", headers={"content-type": "application/json"}),
        httpx.Response(200, text='[{"balance_minor": NaN}]', headers={"content-type": "application/json"}),
        httpx.Response(200, json={"not": "a list"}),
    ],
)
def test_malformed_get_responses_rejected(
    agent_settings: AgentSettings,
    bad_response: httpx.Response,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return bad_response

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(BankInvalidResponseError):
            client.list_accounts()


def test_unexpected_sensitive_fields_in_beneficiary_response_rejected(
    agent_settings: AgentSettings,
    sample_beneficiary_id: uuid.UUID,
) -> None:
    leaked_payload = make_beneficiary_payload(sample_beneficiary_id)
    leaked_payload["bank_account_number"] = "123456789012"
    leaked_payload["routing_code"] = "SIMB0000123"

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=leaked_payload)

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(BankInvalidResponseError):
            client.get_beneficiary(sample_beneficiary_id)


def test_float_minor_units_rejected_in_response(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
) -> None:
    payload = make_account_payload(sample_account_id)
    payload["balance_minor"] = 25000.0

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(BankInvalidResponseError):
            client.get_account(sample_account_id)


def test_client_close_prevents_further_requests_and_repr_masks_token(
    agent_settings: AgentSettings,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[])

    client = BankApiClient(agent_settings, transport=httpx.MockTransport(handler))
    assert TEST_BANK_API_TOKEN not in repr(client)
    assert client.list_accounts() == []
    client.close()
    assert client.is_closed is True
    with pytest.raises(BankConnectionError):
        client.list_accounts()
