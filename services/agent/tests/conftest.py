"""Shared Pytest fixtures and synthetic Bank API payloads (zero real creds/DB)."""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any
import uuid

from pydantic import SecretStr
import pytest

from app.config import AgentSettings

TEST_BANK_BASE_URL = "http://bank.test:8000"
TEST_BANK_API_TOKEN = "unit-test-scoped-agent-token-0123456789abcdef"


def make_agent_settings(
    *,
    base_url: str = TEST_BANK_BASE_URL,
    token: str = TEST_BANK_API_TOKEN,
    connect_timeout: float = 2.0,
    request_timeout: float = 5.0,
) -> AgentSettings:
    """Construct isolated AgentSettings without reading host environment variables."""
    return AgentSettings(
        environment="test",
        bank_api_base_url=base_url,
        bank_api_token=SecretStr(token),
        bank_connect_timeout_seconds=connect_timeout,
        bank_request_timeout_seconds=request_timeout,
        _env_file=None,  # type: ignore[call-arg]
    )


@pytest.fixture
def agent_settings() -> AgentSettings:
    return make_agent_settings()


@pytest.fixture
def sample_account_id() -> uuid.UUID:
    return uuid.UUID("11111111-1111-4111-8111-111111111111")


@pytest.fixture
def sample_beneficiary_id() -> uuid.UUID:
    return uuid.UUID("22222222-2222-4222-8222-222222222222")


@pytest.fixture
def sample_invoice_id() -> uuid.UUID:
    return uuid.UUID("33333333-3333-4333-8333-333333333333")


@pytest.fixture
def sample_payment_id() -> uuid.UUID:
    return uuid.UUID("44444444-4444-4444-8444-444444444444")


def make_account_payload(account_id: uuid.UUID) -> dict[str, Any]:
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc).isoformat()
    return {
        "id": str(account_id),
        "account_number": "OP-ACME-001",
        "owner_name": "Acme Corp Operating",
        "account_type": "operating",
        "normal_balance": "credit",
        "currency": "INR",
        "balance_minor": 25_000_000,
        "status": "active",
        "created_at": now,
        "updated_at": now,
    }


def make_beneficiary_payload(beneficiary_id: uuid.UUID) -> dict[str, Any]:
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc).isoformat()
    return {
        "id": str(beneficiary_id),
        "beneficiary_code": "BEN-CLOUD-001",
        "legal_name": "Cloud Services India Pvt Ltd",
        "display_name": "Cloud Services",
        "bank_name": "Simulated Bank",
        "masked_bank_account_number": "********1234",
        "currency": "INR",
        "status": "active",
        "is_allowlisted": True,
        "allowlisted_at": now,
        "created_by": "admin-root",
        "created_at": now,
        "updated_at": now,
    }


def make_invoice_payload(
    invoice_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
) -> dict[str, Any]:
    now = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc).isoformat()
    return {
        "id": str(invoice_id),
        "invoice_number": "INV-SEED-2026-001",
        "beneficiary_id": str(beneficiary_id),
        "amount_minor": 1_250_000,
        "currency": "INR",
        "issued_date": date(2026, 12, 1).isoformat(),
        "due_date": date(2026, 12, 31).isoformat(),
        "status": "open",
        "description": "Monthly synthetic cloud hosting invoice",
        "raw_source_text": "Synthetic untrusted invoice text.",
        "created_by": "admin-root",
        "created_at": now,
        "updated_at": now,
        "is_overdue": False,
    }


def make_payment_payload(
    payment_id: uuid.UUID,
    *,
    invoice_id: uuid.UUID,
    beneficiary_id: uuid.UUID,
    source_account_id: uuid.UUID,
    idempotency_key: str = "idem-agent-test-001",
    amount_minor: int = 1_250_000,
    status: str = "gateway_approved",
    purpose: str | None = "Invoice settlement",
) -> dict[str, Any]:
    now = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc).isoformat()
    return {
        "id": str(payment_id),
        "payment_reference": "PAY-ABCDEF012345",
        "idempotency_key": idempotency_key,
        "invoice_id": str(invoice_id),
        "beneficiary_id": str(beneficiary_id),
        "source_account_id": str(source_account_id),
        "amount_minor": amount_minor,
        "currency": "INR",
        "status": status,
        "proposed_by_type": "agent_service",
        "proposed_by_id": "agent-langgraph-1",
        "purpose": purpose,
        "rejection_reason": None,
        "failure_reason": None,
        "cancellation_reason": None,
        "gateway_decision_audit_id": str(uuid.UUID("55555555-5555-4555-8555-555555555555")),
        "approval_id": None,
        "transaction_id": None,
        "created_at": now,
        "updated_at": now,
        "executed_at": None,
        "reversed_at": None,
    }
