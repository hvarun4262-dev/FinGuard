"""Live PostgreSQL integration tests for Stage 2 Section 6D API routes.

Exercises the real FastAPI app (with ``verify_runtime_database_privileges()``,
``finguard_bank_runtime`` role, column-level ``UPDATE`` grants from ``0008``,
payment state-transition trigger from ``0005``, deferred ledger reconciliation
from ``0006``, and hash-chain trigger from ``0007``) against the isolated
disposable ``finguard_bank_test`` database only.
"""

from collections.abc import Generator
import os
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import text

from app.auth import PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import create_db_engine, create_session_factory
from app.main import create_app
from app.models.enums import TransactionType
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"

_POSTGRES_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
)
_MISSING_POSTGRES_TEST_ENV = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)

PG_TEST_TOKENS: dict[str, str] = {
    "agent_service": "pg-agent-service-token-0123456789abcdef",
    "operator": "pg-operator-token-0123456789abcdefghij",
    "admin": "pg-admin-root-token-0123456789abcdefgh",
}


@pytest.fixture
def migrated_api_postgres(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> Generator[IsolatedPostgresTestUrls, None, None]:
    """Migrate isolated ``finguard_bank_test`` to head (0008) and reset to base."""
    assert postgres_test_migrator_url
    config = Config(str(ALEMBIC_INI_PATH))
    command.upgrade(config, "head")
    try:
        yield postgres_test_all_urls
    finally:
        command.downgrade(config, "base")


def _pg_headers(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {PG_TEST_TOKENS[role]}"}


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_api_routes_enforce_runtime_grants_triggers_and_audit_chain(
    migrated_api_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Verify full API workflows commit and roll back cleanly under PostgreSQL 0008."""
    assert migrated_api_postgres.runtime_url is not None

    principals = (
        AuthPrincipalConfig(
            principal_id="agent-pg-1",
            principal_type=PrincipalType.AGENT_SERVICE.value,
            token_digests=(SecretStr(hash_bearer_token(PG_TEST_TOKENS["agent_service"])),),
        ),
        AuthPrincipalConfig(
            principal_id="op-pg-1",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(PG_TEST_TOKENS["operator"])),),
        ),
        AuthPrincipalConfig(
            principal_id="admin-pg-1",
            principal_type=PrincipalType.ADMIN.value,
            token_digests=(SecretStr(hash_bearer_token(PG_TEST_TOKENS["admin"])),),
        ),
    )
    settings = Settings(
        environment="test",
        database_url=SecretStr(migrated_api_postgres.runtime_url),
        auth_principals=principals,
        _env_file=None,
    )
    application = create_app(settings=settings)

    with TestClient(application) as client:
        # 1. Create accounts (clearing + operating) and update operating status via API.
        cl_res = client.post(
            "/api/v1/accounts",
            json={
                "account_number": "CL-PG-API-001",
                "owner_name": "Clearing Reserve",
                "account_type": "clearing",
            },
            headers=_pg_headers("admin"),
        )
        assert cl_res.status_code == 201
        clearing_id = cl_res.json()["id"]

        op_res = client.post(
            "/api/v1/accounts",
            json={
                "account_number": "OP-PG-API-001",
                "owner_name": "Operating Deposit",
                "account_type": "operating",
            },
            headers=_pg_headers("admin"),
        )
        assert op_res.status_code == 201
        operating_id = op_res.json()["id"]

        # Duplicate account_number hits PostgreSQL UNIQUE constraint -> mapped 409 + clean rollback.
        dup_acct = client.post(
            "/api/v1/accounts",
            json={
                "account_number": "OP-PG-API-001",
                "owner_name": "Duplicate",
                "account_type": "operating",
            },
            headers=_pg_headers("admin"),
        )
        assert dup_acct.status_code == 409

        # 2. Create beneficiary, update status/allowlist, create invoice, propose & cancel payment.
        ben_res = client.post(
            "/api/v1/beneficiaries",
            json={
                "beneficiary_code": "BEN-PG-001",
                "legal_name": "PG Vendor Pvt Ltd",
                "display_name": "PG Vendor",
                "bank_name": "Simulated Bank",
                "bank_account_number": "501000889977",
                "routing_code": "SBIN0004455",
                "is_allowlisted": False,
            },
            headers=_pg_headers("admin"),
        )
        assert ben_res.status_code == 201
        ben_id = ben_res.json()["id"]

        ben_patch = client.patch(
            f"/api/v1/beneficiaries/{ben_id}/status",
            json={"is_allowlisted": True},
            headers=_pg_headers("admin"),
        )
        assert ben_patch.status_code == 200
        assert ben_patch.json()["is_allowlisted"] is True

        inv_res = client.post(
            "/api/v1/invoices",
            json={
                "invoice_number": "INV-PG-001",
                "beneficiary_id": ben_id,
                "amount_minor": 150_000,
                "issued_date": "2026-12-01",
                "due_date": "2026-12-31",
                "description": "PG integration invoice",
            },
            headers=_pg_headers("admin"),
        )
        assert inv_res.status_code == 201
        inv_id = inv_res.json()["id"]

        pay_res = client.post(
            "/api/v1/payments",
            json={
                "idempotency_key": "idem-pg-api-1",
                "invoice_id": inv_id,
                "beneficiary_id": ben_id,
                "source_account_id": operating_id,
                "amount_minor": 150_000,
                "purpose": "Pay vendor",
            },
            headers={**_pg_headers("agent_service"), "X-Correlation-ID": "pg-corr-1"},
        )
        assert pay_res.status_code == 201
        pay_id = pay_res.json()["id"]

        cancel_res = client.post(
            f"/api/v1/payments/{pay_id}/cancel",
            json={"cancellation_reason": "Cancelled during Stage 2 test"},
            headers={**_pg_headers("operator"), "X-Correlation-ID": "pg-corr-2"},
        )
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == "cancelled"

        # Second cancel fails PostgreSQL/service state check -> 409 + denied audit event committed.
        second_cancel = client.post(
            f"/api/v1/payments/{pay_id}/cancel",
            json={"cancellation_reason": "Repeat cancel"},
            headers=_pg_headers("operator"),
        )
        assert second_cancel.status_code == 409

        # 3. Post a balanced opening transaction via LedgerService, then read via API.
        runtime_engine = create_db_engine(
            Settings(database_url=SecretStr(migrated_api_postgres.runtime_url))
        )
        session_factory = create_session_factory(runtime_engine)
        try:
            with session_factory() as session:
                tx = LedgerService.post_internal_transaction(
                    session,
                    InternalTransactionCreate(
                        idempotency_key="pg-api-open-1",
                        source_account_id=uuid.UUID(clearing_id),
                        destination_account_id=uuid.UUID(operating_id),
                        transaction_type=TransactionType.OPENING_BALANCE,
                        amount_minor=500_000,
                        description="PG opening balance",
                    ),
                    ActorContext.system("bank-seeder", correlation_id="pg-corr-seed"),
                )
                tx_id = str(tx.id)

            tx_get = client.get(
                f"/api/v1/transactions/{tx_id}",
                headers=_pg_headers("agent_service"),
            )
            assert tx_get.status_code == 200
            assert tx_get.json()["status"] == "executed"

            ledger_res = client.get(
                "/api/v1/ledger-entries",
                params={"transaction_id": tx_id},
                headers=_pg_headers("operator"),
            )
            assert ledger_res.status_code == 200
            assert len(ledger_res.json()) == 2

            audit_res = client.get(
                "/api/v1/audit-events",
                params={"payment_id": pay_id},
                headers=_pg_headers("admin"),
            )
            assert audit_res.status_code == 200
            assert [ev["event_type"] for ev in audit_res.json()] == [
                "payment.proposed",
                "payment.cancelled",
                "payment.cancel.denied",
            ]

            # 4. Verify PostgreSQL audit hash-chain & ledger reconciliation remain valid.
            with session_factory() as session:
                chain_check = AuditService.verify_chain(session)
                recon_check = LedgerService.verify_reconciliation(session)
                tx_count = session.execute(
                    text("SELECT COUNT(*) FROM public.transactions")
                ).scalar_one()
            assert chain_check.is_valid is True
            assert chain_check.checked_events >= 9
            assert recon_check.is_balanced is True
            assert tx_count == 1
        finally:
            runtime_engine.dispose()
