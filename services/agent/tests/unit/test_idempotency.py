"""Unit tests for proposal submission idempotency and uncertain-outcome handling."""

from __future__ import annotations

import uuid

import httpx
import pytest
from pydantic import ValidationError

from app.bank_client.client import BankApiClient
from app.bank_client.generated import PaymentPropose
from app.config import AgentSettings
from app.failures import (
    BankConflictError,
    BankConnectionError,
    BankRateLimitError,
    BankTimeoutError,
    ProposalOutcomeUncertainError,
)
from tests.conftest import make_payment_payload


def _make_proposal(
    *,
    invoice_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    source_account_id: uuid.UUID,
    idempotency_key: str = "idem-stable-key-001",
) -> PaymentPropose:
    return PaymentPropose(
        idempotency_key=idempotency_key,
        invoice_id=invoice_id,
        beneficiary_id=beneficiary_id,
        source_account_id=source_account_id,
        amount_minor=1_250_000,
        currency="INR",
    )


def test_explicit_idempotency_key_preserved_across_caller_retries(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    sample_payment_id: uuid.UUID,
) -> None:
    seen_keys: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode("utf-8"))
        seen_keys.append(body["idempotency_key"])
        return httpx.Response(
            201,
            json=make_payment_payload(
                sample_payment_id,
                invoice_id=sample_invoice_id,
                beneficiary_id=sample_beneficiary_id,
                source_account_id=sample_account_id,
                idempotency_key=body["idempotency_key"],
            ),
        )

    proposal = _make_proposal(
        invoice_id=sample_invoice_id,
        beneficiary_id=sample_beneficiary_id,
        source_account_id=sample_account_id,
        idempotency_key="idem-logical-op-42",
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        first = client.submit_payment_proposal(proposal)
        second = client.submit_payment_proposal(proposal)

    assert seen_keys == ["idem-logical-op-42", "idem-logical-op-42"]
    assert first.id == second.id == sample_payment_id


@pytest.mark.parametrize(
    ("exc", "expected_cause"),
    [
        (httpx.ReadTimeout("timed out waiting for response"), "REQUEST_TIMEOUT"),
        (httpx.WriteTimeout("timed out sending body"), "REQUEST_TIMEOUT"),
        (httpx.ReadError("socket reset"), "TRANSPORT_INTERRUPTED"),
        (httpx.WriteError("broken pipe"), "TRANSPORT_INTERRUPTED"),
        (httpx.RemoteProtocolError("incomplete response"), "TRANSPORT_INTERRUPTED"),
    ],
)
def test_uncertain_transport_failure_raises_uncertain_without_auto_retry(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    exc: Exception,
    expected_cause: str,
) -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise exc

    proposal = _make_proposal(
        invoice_id=sample_invoice_id,
        beneficiary_id=sample_beneficiary_id,
        source_account_id=sample_account_id,
        idempotency_key="idem-timeout-check",
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ProposalOutcomeUncertainError) as exc_info:
            client.submit_payment_proposal(proposal)

    assert attempts == 1
    assert exc_info.value.is_outcome_uncertain is True
    assert exc_info.value.retryable is False
    assert exc_info.value.idempotency_key == "idem-timeout-check"
    assert exc_info.value.cause_code == expected_cause


@pytest.mark.parametrize(
    ("response", "expected_cause"),
    [
        (httpx.Response(500, json={"detail": "internal error"}), "SERVER_ERROR_OR_UNAVAILABLE"),
        (httpx.Response(502, json={"detail": "bad gateway"}), "SERVER_ERROR_OR_UNAVAILABLE"),
        (httpx.Response(503, json={"detail": "unavailable"}), "SERVER_ERROR_OR_UNAVAILABLE"),
        (httpx.Response(504, json={"detail": "gateway timeout"}), "SERVER_ERROR_OR_UNAVAILABLE"),
        (httpx.Response(200, json={"status": "unexpected"}), "UNEXPECTED_STATUS_CODE"),
        (httpx.Response(201, text="{broken", headers={"content-type": "application/json"}), "INVALID_SUCCESS_RESPONSE"),
        (httpx.Response(201, json={"id": "missing-fields"}), "INVALID_SUCCESS_RESPONSE"),
    ],
)
def test_server_or_malformed_proposal_responses_are_uncertain(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    response: httpx.Response,
    expected_cause: str,
) -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return response

    proposal = _make_proposal(
        invoice_id=sample_invoice_id,
        beneficiary_id=sample_beneficiary_id,
        source_account_id=sample_account_id,
        idempotency_key="idem-uncertain-http",
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ProposalOutcomeUncertainError) as exc_info:
            client.submit_payment_proposal(proposal)

    assert attempts == 1
    assert exc_info.value.is_outcome_uncertain is True
    assert exc_info.value.idempotency_key == "idem-uncertain-http"
    assert exc_info.value.cause_code == expected_cause


@pytest.mark.parametrize(
    ("transport_exc_or_response", "expected_exc"),
    [
        (httpx.ConnectError("refused"), BankConnectionError),
        (httpx.ConnectTimeout("connect timeout"), BankTimeoutError),
        (httpx.Response(409, json={"detail": "conflict"}), BankConflictError),
        (httpx.Response(429, headers={"Retry-After": "3"}, json={"detail": "rate limited"}), BankRateLimitError),
    ],
)
def test_definite_proposal_failures_are_distinguished_from_uncertain(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
    transport_exc_or_response: Exception | httpx.Response,
    expected_exc: type[Exception],
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        if isinstance(transport_exc_or_response, Exception):
            raise transport_exc_or_response
        return transport_exc_or_response

    proposal = _make_proposal(
        invoice_id=sample_invoice_id,
        beneficiary_id=sample_beneficiary_id,
        source_account_id=sample_account_id,
        idempotency_key="idem-definite-001",
    )
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(expected_exc) as exc_info:
            client.submit_payment_proposal(proposal)

    assert exc_info.value.is_outcome_uncertain is False  # type: ignore[attr-defined]
    assert exc_info.value.idempotency_key == "idem-definite-001"  # type: ignore[attr-defined]


def test_proposal_model_requires_idempotency_key_and_exact_int_amount(
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    with pytest.raises(ValidationError):
        PaymentPropose(  # type: ignore[call-arg]
            invoice_id=sample_invoice_id,
            beneficiary_id=sample_beneficiary_id,
            source_account_id=sample_account_id,
            amount_minor=100,
        )

    for bad_amount in (0, -100, 100.0, True, "100"):
        with pytest.raises(ValidationError):
            PaymentPropose(
                idempotency_key="idem-bad-amount",
                invoice_id=sample_invoice_id,
                beneficiary_id=sample_beneficiary_id,
                source_account_id=sample_account_id,
                amount_minor=bad_amount,  # type: ignore[arg-type]
            )

    # Extra/system-controlled fields must be rejected strictly.
    with pytest.raises(ValidationError):
        PaymentPropose(
            idempotency_key="idem-spoof",
            invoice_id=sample_invoice_id,
            beneficiary_id=sample_beneficiary_id,
            source_account_id=sample_account_id,
            amount_minor=100,
            status="gateway_approved",  # type: ignore[call-arg]
        )
