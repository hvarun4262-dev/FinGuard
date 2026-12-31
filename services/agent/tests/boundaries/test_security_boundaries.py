"""Security boundary tests verifying restricted Agent API client surface."""

from __future__ import annotations

import logging
import uuid

import httpx
import pytest

from app.bank_client.client import BankApiClient
from app.bank_client.generated import PaymentPropose
from app.config import AgentSettings
from app.failures import BankAuthenticationError, DisallowedOperationError
from tests.conftest import TEST_BANK_API_TOKEN

_EXPECTED_PUBLIC_CLIENT_METHODS: frozenset[str] = frozenset(
    {
        "list_accounts",
        "get_account",
        "list_beneficiaries",
        "get_beneficiary",
        "list_invoices",
        "get_invoice",
        "list_payments",
        "get_payment",
        "submit_payment_proposal",
        "close",
    }
)

_FORBIDDEN_METHOD_SUBSTRINGS: tuple[str, ...] = (
    "approve",
    "reject",
    "review",
    "revoke",
    "execute",
    "reconcile",
    "reverse",
    "cancel",
    "beneficiary_create",
    "create_beneficiary",
    "update_beneficiary",
    "delete_beneficiary",
    "ledger",
    "audit",
    "admin",
    "sign",
)


def test_client_public_interface_exposes_only_permitted_operations() -> None:
    public_callables = {
        name
        for name in dir(BankApiClient)
        if not name.startswith("_") and callable(getattr(BankApiClient, name))
    }
    assert public_callables == _EXPECTED_PUBLIC_CLIENT_METHODS

    for forbidden_generic in ("request", "get", "post", "put", "patch", "delete", "send"):
        assert not hasattr(BankApiClient, forbidden_generic)

    for method_name in public_callables:
        lowered = method_name.lower()
        for forbidden_word in _FORBIDDEN_METHOD_SUBSTRINGS:
            assert forbidden_word not in lowered, (
                f"Forbidden capability exposed on BankApiClient: {method_name}"
            )


def test_internal_allowlist_guard_blocks_forbidden_routes(
    agent_settings: AgentSettings,
) -> None:
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        for method, path_template in (
            ("POST", "/api/v1/payments/{payment_id}/approve"),
            ("POST", "/api/v1/payments/{payment_id}/execute"),
            ("POST", "/api/v1/payments/{payment_id}/reverse"),
            ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status"),
            ("GET", "/api/v1/ledger-entries"),
        ):
            with pytest.raises(DisallowedOperationError):
                client._send(
                    method=method,
                    path_template=path_template,
                    path=path_template,
                    expected_status=200,
                )

    assert called is False


def test_arbitrary_url_or_path_injection_rejected_by_uuid_validation(
    agent_settings: AgentSettings,
) -> None:
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        for injected in (
            "../ledger-entries",
            "123/approve",
            "https://attacker.example/steal",
            "00000000-0000-0000-0000-000000000000?x=1",
        ):
            with pytest.raises(ValueError):
                client.get_account(injected)  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                client.get_payment(injected)  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                client.get_invoice(injected)  # type: ignore[arg-type]
            with pytest.raises(ValueError):
                client.get_beneficiary(injected)  # type: ignore[arg-type]

    assert called is False


def test_invalid_credential_401_never_leaks_token_in_exceptions_or_logs(
    agent_settings: AgentSettings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            headers={"WWW-Authenticate": "Bearer"},
            json={"detail": f"Authentication required. echo={TEST_BANK_API_TOKEN}"},
        )

    caplog.set_level(logging.DEBUG)
    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(BankAuthenticationError) as exc_info:
            client.list_payments()

    assert TEST_BANK_API_TOKEN not in str(exc_info.value)
    assert TEST_BANK_API_TOKEN not in repr(exc_info.value)
    assert TEST_BANK_API_TOKEN not in caplog.text


def test_client_does_not_store_token_in_default_headers_or_follow_redirects(
    agent_settings: AgentSettings,
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={})

    with BankApiClient(agent_settings, transport=httpx.MockTransport(handler)) as client:
        assert "authorization" not in {k.lower() for k in client._http.headers.keys()}
        assert client._http.follow_redirects is False
        assert client._http.trust_env is False

        # Ensure correlation_id header injection with CRLF is rejected client-side.
        proposal = PaymentPropose(
            idempotency_key="idem-crlf-test",
            invoice_id=sample_invoice_id,
            beneficiary_id=sample_beneficiary_id,
            source_account_id=sample_account_id,
            amount_minor=100,
        )
        with pytest.raises(ValueError):
            client.submit_payment_proposal(
                proposal, correlation_id="corr-1\r\nX-Injected: evil"
            )
