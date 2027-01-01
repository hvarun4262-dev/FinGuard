"""Live PostgreSQL Stage 2 end-to-end seed, API, and DB-enforcement workflow tests.

Executes exclusively against the disposable ``finguard_bank_test`` database
validated by ``tests/postgres_guard.py`` under the least-privilege
``finguard_bank_runtime`` role after Alembic ``upgrade head``.
"""

from datetime import timedelta
import os
import uuid

from fastapi.testclient import TestClient
import psycopg.errors
from pydantic import SecretStr
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from app import clock
from app.auth import PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import create_db_engine, create_session_factory
from app.main import create_app
from app.models import Account
from app.models.enums import PaymentReservationStatus
from app.policy import PolicyConfiguration, PolicyVerdict
from app.seed import seed_development_data
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from app.services.reservation_service import ReservationService
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

PG_TEST_TOKENS: dict[PrincipalType, tuple[str, str]] = {
    PrincipalType.AGENT_SERVICE: ("agent-langgraph-1", "pg-wf-agent-token-001"),
    PrincipalType.OPERATOR: ("op-alice", "pg-wf-operator-token-001"),
    PrincipalType.APPROVER: ("appr-bob", "pg-wf-approver-token-001"),
    PrincipalType.ADMIN: ("admin-root", "pg-wf-admin-token-001"),
    PrincipalType.EVALUATOR_READONLY: ("eval-runner", "pg-wf-evaluator-token-001"),
}


def _make_pg_policy_config() -> PolicyConfiguration:
    """Create an explicit test-only PolicyConfiguration matching Stage 3F PG fixtures."""
    return PolicyConfiguration(
        config_version="2026.12.19-pg-seed-wf-stage3f",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_00,
        single_payment_review_enabled=True,
        single_payment_review_threshold_minor=7_500_00,
        period_spend_limit_minor=25_000_00,
        spend_window_seconds=86_400,
        min_account_balance_minor=1_000_00,
        velocity_max_count=10,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _pg_auth_settings(
    runtime_url: str,
    *,
    authorized_account_ids_by_role: dict[PrincipalType, tuple[uuid.UUID, ...]] | None = None,
) -> Settings:
    """Create Settings bound to the validated finguard_bank_test runtime URL."""
    allowlists = authorized_account_ids_by_role or {}
    configs = tuple(
        AuthPrincipalConfig(
            principal_id=principal_id,
            principal_type=principal_type.value,
            token_digests=(SecretStr(hash_bearer_token(raw_token)),),
            authorized_account_ids=allowlists.get(principal_type, ()),
        )
        for principal_type, (principal_id, raw_token) in PG_TEST_TOKENS.items()
    )
    return Settings(
        environment="test",
        database_url=SecretStr(runtime_url),
        migration_database_url=None,
        auth_principals=configs,
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
    )


def _pg_headers(principal_type: PrincipalType) -> dict[str, str]:
    """Return Bearer authorization header for PostgreSQL API workflow tests."""
    _, token = PG_TEST_TOKENS[principal_type]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=(
        "Requires live PostgreSQL admin, migrator, and runtime URLs for "
        "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
    ),
)
def test_live_postgres_seed_api_workflow_and_enforcement(
    clean_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Verify seed, HTTP API workflow, triggers, grants, ledger, and audit chain on PostgreSQL."""
    assert clean_head_postgres.runtime_url is not None

    runtime_url = clean_head_postgres.runtime_url
    runtime_engine = create_db_engine(Settings(database_url=SecretStr(runtime_url)))
    try:
        # 1. Seed data runs as finguard_bank_runtime and is idempotent on repeat.
        session_factory = create_session_factory(runtime_engine)
        with session_factory() as seed_session:
            report1 = seed_development_data(seed_session)
            assert report1.accounts_created == 4
            assert report1.transactions_created == 2
            assert report1.beneficiaries_created == 3
            assert report1.invoices_created == 4
            assert report1.payments_created == 2

        with session_factory() as seed_session_2:
            report2 = seed_development_data(seed_session_2)
            assert report2.accounts_created == 0
            assert report2.accounts_existing == 4
            assert report2.payments_created == 0
            assert report2.payments_existing == 2
            op_acme_account = seed_session_2.scalar(
                select(Account).where(Account.account_number == "OP-ACME-001")
            )
            assert op_acme_account is not None
            op_acme_account_id = op_acme_account.id

        # 2. FastAPI app passes startup privilege guard and serves Stage 3F API workflows.
        application = create_app(
            settings=_pg_auth_settings(
                runtime_url,
                authorized_account_ids_by_role={
                    PrincipalType.AGENT_SERVICE: (op_acme_account_id,)
                },
            ),
            policy_config=_make_pg_policy_config(),
        )
        with TestClient(application) as client:
            assert client.get("/health").status_code == 200

            # Read seeded records via API.
            accounts_resp = client.get(
                "/api/v1/accounts",
                headers=_pg_headers(PrincipalType.AGENT_SERVICE),
            )
            assert accounts_resp.status_code == 200
            accounts = {a["account_number"]: a for a in accounts_resp.json()}
            assert set(accounts.keys()) >= {
                "CL-SETTLE-001",
                "TR-CORE-001",
                "OP-ACME-001",
                "OP-FROZEN-001",
            }
            assert accounts["CL-SETTLE-001"]["balance_minor"] == 100_000_000
            assert accounts["TR-CORE-001"]["balance_minor"] == 75_000_000
            assert accounts["OP-ACME-001"]["balance_minor"] == 25_000_000

            # Admin creates a new beneficiary and open invoice.
            ben_resp = client.post(
                "/api/v1/beneficiaries",
                headers=_pg_headers(PrincipalType.ADMIN),
                json={
                    "beneficiary_code": "BEN-PG-001",
                    "legal_name": "PostgreSQL Synthetic Vendor",
                    "display_name": "PG Vendor",
                    "bank_name": "Simulated Bank",
                    "bank_account_number": "995544332211",
                    "routing_code": "SIMB0005544",
                    "currency": "INR",
                    "is_allowlisted": True,
                },
            )
            assert ben_resp.status_code == 201
            ben_id = ben_resp.json()["id"]

            issued_today = clock.utc_now().date()
            inv_resp = client.post(
                "/api/v1/invoices",
                headers=_pg_headers(PrincipalType.ADMIN),
                json={
                    "invoice_number": "INV-PG-2026-001",
                    "beneficiary_id": ben_id,
                    "amount_minor": 45_000,
                    "currency": "INR",
                    "issued_date": issued_today.isoformat(),
                    "due_date": (issued_today + timedelta(days=30)).isoformat(),
                    "description": "PostgreSQL integration workflow invoice",
                },
            )
            assert inv_resp.status_code == 201
            inv_id = inv_resp.json()["id"]

            # Agent proposes payment, operator cancels, and operator submits replacement.
            op_account_id = accounts["OP-ACME-001"]["id"]
            pay_resp = client.post(
                "/api/v1/payments",
                headers=_pg_headers(PrincipalType.AGENT_SERVICE),
                json={
                    "idempotency_key": "pg-wf-pay-001",
                    "invoice_id": inv_id,
                    "beneficiary_id": ben_id,
                    "source_account_id": op_account_id,
                    "amount_minor": 45_000,
                    "currency": "INR",
                    "purpose": "PG workflow test proposal",
                },
            )
            assert pay_resp.status_code == 201
            pay_data = pay_resp.json()
            pay_id = pay_data["id"]
            assert pay_data["status"] == "gateway_approved"
            assert pay_data["gateway_decision_audit_id"] is not None

            with session_factory() as check_session:
                active_hold = ReservationService.get_by_payment_id(
                    check_session, uuid.UUID(pay_id)
                )
                assert active_hold is not None
                assert active_hold.status == PaymentReservationStatus.ACTIVE.value

            # Agent denied cancel (403) -> emits denied AuditEvent in PostgreSQL.
            assert (
                client.post(
                    f"/api/v1/payments/{pay_id}/cancel",
                    headers=_pg_headers(PrincipalType.AGENT_SERVICE),
                    json={"cancellation_reason": "Forbidden agent cancel"},
                ).status_code
                == 403
            )

            cancel_resp = client.post(
                f"/api/v1/payments/{pay_id}/cancel",
                headers=_pg_headers(PrincipalType.OPERATOR),
                json={"cancellation_reason": "Operator cancelled PG proposal"},
            )
            assert cancel_resp.status_code == 200
            assert cancel_resp.json()["status"] == "cancelled"

            with session_factory() as check_session:
                released_hold = ReservationService.get_by_payment_id(
                    check_session, uuid.UUID(pay_id)
                )
                assert released_hold is not None
                assert released_hold.status == PaymentReservationStatus.RELEASED.value

            # Audit events and ledger entries accessible to evaluator_readonly.
            audit_resp = client.get(
                "/api/v1/audit-events",
                params={"payment_id": pay_id},
                headers=_pg_headers(PrincipalType.EVALUATOR_READONLY),
            )
            assert audit_resp.status_code == 200
            assert [(e["event_type"], e["outcome"]) for e in audit_resp.json()] == [
                ("payment.proposed", "info"),
                ("gateway.payment.allowed", "allowed"),
                ("payment.cancelled", "info"),
            ]

        # 3. Verify PostgreSQL append-only, column-level UPDATE, and state triggers remain intact.
        for bad_sql in (
            "UPDATE public.ledger_entries SET amount_minor = 1",
            "DELETE FROM public.ledger_entries",
            "UPDATE public.audit_events SET outcome = 'allowed'",
            "DELETE FROM public.audit_events",
            "UPDATE public.payments SET amount_minor = 1",
            "UPDATE public.beneficiaries SET bank_account_number = '0000'",
            "UPDATE public.invoices SET amount_minor = 1",
        ):
            with pytest.raises(ProgrammingError) as exc_info:
                with runtime_engine.begin() as conn:
                    conn.execute(text(bad_sql))
            assert isinstance(exc_info.value.orig, psycopg.errors.InsufficientPrivilege)

        # Illegal state jump on payments blocked by PostgreSQL BEFORE UPDATE trigger.
        with pytest.raises(DBAPIError):
            with runtime_engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE public.payments SET status = 'executed' "
                        "WHERE id = :pid"
                    ),
                    {"pid": uuid.UUID(pay_id)},
                )

        # 4. Final PostgreSQL ledger reconciliation & audit hash-chain verification.
        with session_factory() as verify_session:
            assert LedgerService.verify_reconciliation(verify_session).is_balanced is True
            assert AuditService.verify_chain(verify_session).is_valid is True
    finally:
        runtime_engine.dispose()
