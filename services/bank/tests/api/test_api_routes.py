"""Comprehensive API tests for all 20 Stage 2 Section 6D Bank Service endpoints."""

from collections.abc import Generator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import event, text
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.auth import PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory, get_db
from app.exceptions import PersistenceError
from app.main import create_app
from app.models.enums import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    InvoiceStatus,
    LedgerEntryType,
    PaymentReservationStatus,
    PaymentStatus,
    TransactionType,
)
from app.money import INT64_MAX
from app.policy import PolicyConfiguration, PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.ledger_service import LedgerService
from app.services.reservation_service import ReservationService
from tests.api.test_route_permission_matrix import (
    ROUTE_PERMISSION_MATRIX as CANONICAL_ROUTE_PERMISSION_MATRIX,
)

TEST_TOKENS: dict[str, str] = {
    "agent_service": "test-agent-service-token-0123456789abcdef",
    "operator": "test-operator-token-0123456789abcdefghij",
    "approver": "test-approver-token-0123456789abcdefghij",
    "admin": "test-admin-root-token-0123456789abcdefgh",
    "evaluator_readonly": "test-evaluator-ro-token-0123456789abcd",
}

EXPECTED_STAGE2_ROUTES: set[tuple[str, str]] = {
    ("GET", "/api/v1/accounts"),
    ("GET", "/api/v1/accounts/{account_id}"),
    ("POST", "/api/v1/accounts"),
    ("PATCH", "/api/v1/accounts/{account_id}/status"),
    ("GET", "/api/v1/beneficiaries"),
    ("GET", "/api/v1/beneficiaries/{beneficiary_id}"),
    ("POST", "/api/v1/beneficiaries"),
    ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status"),
    ("GET", "/api/v1/invoices"),
    ("GET", "/api/v1/invoices/{invoice_id}"),
    ("POST", "/api/v1/invoices"),
    ("PATCH", "/api/v1/invoices/{invoice_id}/status"),
    ("GET", "/api/v1/payments"),
    ("GET", "/api/v1/payments/{payment_id}"),
    ("POST", "/api/v1/payments"),
    ("POST", "/api/v1/payments/{payment_id}/cancel"),
    ("GET", "/api/v1/transactions"),
    ("GET", "/api/v1/transactions/{transaction_id}"),
    ("GET", "/api/v1/ledger-entries"),
    ("GET", "/api/v1/audit-events"),
}

EXPECTED_STAGE3_ROUTES: set[tuple[str, str]] = {
    ("GET", "/api/v1/audit-events/verify"),
}

EXPECTED_STAGE4E_ROUTES: set[tuple[str, str]] = {
    ("POST", "/api/v1/payments/{payment_id}/execute"),
}

EXPECTED_STAGE4F_PHASE2_ROUTES: set[tuple[str, str]] = {
    ("POST", "/api/v1/payments/{payment_id}/reconcile"),
}

EXPECTED_STAGE4F_PHASE3_ROUTES: set[tuple[str, str]] = {
    ("POST", "/api/v1/payments/{payment_id}/reverse"),
    ("POST", "/api/v1/transactions/{transaction_id}/reverse"),
}

EXPECTED_STAGE4C_ROUTES: set[tuple[str, str]] = (
    set(CANONICAL_ROUTE_PERMISSION_MATRIX.keys())
    - EXPECTED_STAGE2_ROUTES
    - EXPECTED_STAGE3_ROUTES
    - EXPECTED_STAGE4E_ROUTES
    - EXPECTED_STAGE4F_PHASE2_ROUTES
    - EXPECTED_STAGE4F_PHASE3_ROUTES
)

EXPECTED_EXPOSED_PROTECTED_ROUTES: set[tuple[str, str]] = (
    EXPECTED_STAGE2_ROUTES
    | EXPECTED_STAGE3_ROUTES
    | EXPECTED_STAGE4C_ROUTES
    | EXPECTED_STAGE4E_ROUTES
    | EXPECTED_STAGE4F_PHASE2_ROUTES
    | EXPECTED_STAGE4F_PHASE3_ROUTES
)


def _auth_header(role: str) -> dict[str, str]:
    """Return Bearer Authorization header for a configured test principal."""
    return {"Authorization": f"Bearer {TEST_TOKENS[role]}"}


def _make_test_policy_config() -> PolicyConfiguration:
    """Explicit test PolicyConfiguration for Stage 3F API integration tests."""
    return PolicyConfiguration(
        config_version="2026.12.19-api-routes-test",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_000,
        single_payment_review_enabled=False,
        period_spend_limit_minor=20_000_000,
        spend_window_seconds=86_400,
        min_account_balance_minor=0,
        velocity_max_count=10,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _build_test_settings(
    authorized_account_ids_by_role: dict[str, tuple[uuid.UUID, ...]] | None = None,
) -> Settings:
    """Create isolated test Settings with hashed bearer tokens for all 5 principals."""
    acl_map = authorized_account_ids_by_role or {}
    principals = (
        AuthPrincipalConfig(
            principal_id="agent-langgraph-1",
            principal_type=PrincipalType.AGENT_SERVICE.value,
            token_digests=(SecretStr(hash_bearer_token(TEST_TOKENS["agent_service"])),),
            authorized_account_ids=acl_map.get("agent_service", ()),
        ),
        AuthPrincipalConfig(
            principal_id="op-alice",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(TEST_TOKENS["operator"])),),
            authorized_account_ids=acl_map.get("operator", ()),
        ),
        AuthPrincipalConfig(
            principal_id="appr-bob",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(TEST_TOKENS["approver"])),),
        ),
        AuthPrincipalConfig(
            principal_id="admin-root",
            principal_type=PrincipalType.ADMIN.value,
            token_digests=(SecretStr(hash_bearer_token(TEST_TOKENS["admin"])),),
        ),
        AuthPrincipalConfig(
            principal_id="eval-runner",
            principal_type=PrincipalType.EVALUATOR_READONLY.value,
            token_digests=(
                SecretStr(hash_bearer_token(TEST_TOKENS["evaluator_readonly"])),
            ),
        ),
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=principals,
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
    )


@contextmanager
def _gateway_api_env(
    *,
    account_number: str = "OP-PAY-001",
    balance_minor: int = 1_000_000,
) -> Generator[tuple[TestClient, sessionmaker[Session], uuid.UUID], None, None]:
    """Yield TestClient + session_factory with a funded, authorized operating account & policy."""
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(
        dbapi_connection: Any,
        _connection_record: Any,
    ) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    setup_admin = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")
    with session_factory() as setup_session:
        clearing = AccountService.create_account(
            setup_session,
            AccountCreate(
                account_number=f"CL-{account_number}",
                owner_name="Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            setup_admin,
        )
        operating = AccountService.create_account(
            setup_session,
            AccountCreate(
                account_number=account_number,
                owner_name="Authorized Ops",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            setup_admin,
        )
        LedgerService.post_internal_transaction(
            setup_session,
            InternalTransactionCreate(
                idempotency_key=f"fund-{account_number}",
                source_account_id=clearing.id,
                destination_account_id=operating.id,
                transaction_type=TransactionType.SIMULATED_CREDIT,
                amount_minor=balance_minor,
                currency="INR",
            ),
            setup_admin,
        )
        operating_id = operating.id

    application = create_app(
        settings=_build_test_settings(
            authorized_account_ids_by_role={
                "agent_service": (operating_id,),
                "operator": (operating_id,),
            }
        ),
        policy_config=_make_test_policy_config(),
    )

    def _override_get_db() -> Generator[Session, None, None]:
        session = session_factory()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    application.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(application) as test_client:
            yield test_client, session_factory, operating_id
    finally:
        application.dependency_overrides.clear()
        engine.dispose()


@pytest.fixture
def api_env() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Yield a FastAPI TestClient backed by an isolated in-memory SQLite session."""
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(
        dbapi_connection: Any,
        _connection_record: Any,
    ) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    application = create_app(settings=_build_test_settings())

    def _override_get_db() -> Generator[Session, None, None]:
        session = session_factory()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    application.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(application) as test_client:
            yield test_client, session_factory
    finally:
        application.dependency_overrides.clear()
        with engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as teardown_conn:
            teardown_conn.execute(text("PRAGMA foreign_keys=OFF"))
            try:
                Base.metadata.drop_all(bind=teardown_conn)
            finally:
                teardown_conn.execute(text("PRAGMA foreign_keys=ON"))
        engine.dispose()


def _create_account_via_api(
    client: TestClient,
    *,
    account_number: str,
    owner_name: str = "Simulated Owner",
    account_type: str = AccountType.OPERATING.value,
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/accounts",
        json={
            "account_number": account_number,
            "owner_name": owner_name,
            "account_type": account_type,
            "currency": "INR",
        },
        headers=_auth_header("admin"),
    )
    assert response.status_code == 201
    return response.json()


def _create_beneficiary_via_api(
    client: TestClient,
    *,
    code: str,
    bank_account_number: str,
    routing_code: str,
    is_allowlisted: bool = True,
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/beneficiaries",
        json={
            "beneficiary_code": code,
            "legal_name": f"{code} Private Limited",
            "display_name": code,
            "bank_name": "Simulated National Bank",
            "bank_account_number": bank_account_number,
            "routing_code": routing_code,
            "currency": "INR",
            "is_allowlisted": is_allowlisted,
        },
        headers=_auth_header("admin"),
    )
    assert response.status_code == 201
    return response.json()


def _create_invoice_via_api(
    client: TestClient,
    *,
    invoice_number: str,
    beneficiary_id: str,
    amount_minor: int = 125_000,
    issued_date: str = "2026-12-01",
    due_date: str = "2026-12-31",
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/invoices",
        json={
            "invoice_number": invoice_number,
            "beneficiary_id": beneficiary_id,
            "amount_minor": amount_minor,
            "currency": "INR",
            "issued_date": issued_date,
            "due_date": due_date,
            "description": f"Invoice {invoice_number}",
            "raw_source_text": "Synthetic vendor text",
        },
        headers=_auth_header("admin"),
    )
    assert response.status_code == 201
    return response.json()


def _propose_payment_via_api(
    client: TestClient,
    *,
    role: str = "operator",
    idempotency_key: str,
    invoice_id: str,
    beneficiary_id: str,
    source_account_id: str,
    amount_minor: int = 125_000,
    purpose: str | None = "Settle vendor invoice",
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/payments",
        json={
            "idempotency_key": idempotency_key,
            "invoice_id": invoice_id,
            "beneficiary_id": beneficiary_id,
            "source_account_id": source_account_id,
            "amount_minor": amount_minor,
            "currency": "INR",
            "purpose": purpose,
        },
        headers=_auth_header(role),
    )
    assert response.status_code == 201
    return response.json()


# ---------------------------------------------------------------------------
# 9.1 Route Registration Tests
# ---------------------------------------------------------------------------


def test_all_20_stage2_routes_registered_without_duplicates_or_stage34_routes() -> None:
    """Stage 2 (20), Stage 3 (1), Stage 4C/4D (6), and Stage 4E (1) routes plus /health are exposed without Stage 4F routes.

    Note: ``application.openapi()["paths"]`` validates the resulting OpenAPI
    schema (paths and HTTP methods) rather than guaranteeing detection of every
    underlying duplicate route object.
    """
    application = create_app(settings=_build_test_settings())
    http_methods = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}

    schema = application.openapi()
    paths = schema["paths"]

    schema_routes: set[tuple[str, str]] = set()
    for path, path_item in paths.items():
        for method in path_item:
            if method.lower() in http_methods:
                schema_routes.add((method.upper(), path))

    assert len(EXPECTED_STAGE2_ROUTES) == 20
    assert len(EXPECTED_STAGE3_ROUTES) == 1
    assert len(EXPECTED_STAGE4C_ROUTES) == 6
    assert len(EXPECTED_STAGE4E_ROUTES) == 1
    assert len(EXPECTED_STAGE4F_PHASE2_ROUTES) == 1
    assert len(EXPECTED_STAGE4F_PHASE3_ROUTES) == 2
    assert ("GET", "/health") in schema_routes
    assert schema_routes - {("GET", "/health")} == EXPECTED_EXPOSED_PROTECTED_ROUTES

    # Verify /health separately and ensure deferred internal-transfer route remains unexposed.
    with TestClient(application) as client:
        health_res = client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "ok"
        for method, path in (
            ("POST", "/api/v1/transactions/internal-transfers"),
        ):
            assert path not in paths
            res = client.request(method, path, headers=_auth_header("admin"))
            assert res.status_code in {404, 405}


def test_all_20_stage2_routes_require_valid_bearer_authentication(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Every protected route fails closed with 401 when unauthenticated."""
    client, _ = api_env
    sample_id = str(uuid.uuid4())
    for method, path in EXPECTED_EXPOSED_PROTECTED_ROUTES:
        concrete_path = (
            path.replace("{account_id}", sample_id)
            .replace("{approval_id}", sample_id)
            .replace("{beneficiary_id}", sample_id)
            .replace("{invoice_id}", sample_id)
            .replace("{payment_id}", sample_id)
            .replace("{transaction_id}", sample_id)
        )
        missing_auth = client.request(method, concrete_path)
        assert missing_auth.status_code == 401
        bad_auth = client.request(
            method,
            concrete_path,
            headers={"Authorization": "Bearer invalid-token-value"},
        )
        assert bad_auth.status_code == 401


# ---------------------------------------------------------------------------
# 9.3 Success-Path Tests Across All 20 Documented Endpoints
# ---------------------------------------------------------------------------


def test_accounts_endpoints_end_to_end(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """POST, GET list/by-id, and PATCH status work via AccountService."""
    client, _ = api_env

    created = _create_account_via_api(
        client,
        account_number="OP-ACME-001",
        owner_name="Acme Operations",
        account_type=AccountType.OPERATING.value,
    )
    assert created["account_number"] == "OP-ACME-001"
    assert created["normal_balance"] == "credit"
    assert created["balance_minor"] == 0
    assert created["status"] == AccountStatus.ACTIVE.value

    clearing = _create_account_via_api(
        client,
        account_number="CL-SETTLE-001",
        owner_name="Clearing Reserve",
        account_type=AccountType.CLEARING.value,
    )
    assert clearing["normal_balance"] == "debit"

    list_res = client.get(
        "/api/v1/accounts",
        params={"account_type": "operating", "status": "active", "currency": "INR"},
        headers=_auth_header("evaluator_readonly"),
    )
    assert list_res.status_code == 200
    assert [row["id"] for row in list_res.json()] == [created["id"]]

    get_res = client.get(
        f"/api/v1/accounts/{created['id']}",
        headers=_auth_header("agent_service"),
    )
    assert get_res.status_code == 200
    assert get_res.json()["account_number"] == "OP-ACME-001"

    patch_res = client.patch(
        f"/api/v1/accounts/{created['id']}/status",
        json={"status": "frozen"},
        headers=_auth_header("admin"),
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "frozen"


def test_beneficiaries_endpoints_end_to_end(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """POST, GET list/by-id, and PATCH status/allowlist work via BeneficiaryService."""
    client, _ = api_env

    ben = _create_beneficiary_via_api(
        client,
        code="BEN-ALPHA",
        bank_account_number="501000112233",
        routing_code="SBIN0001234",
        is_allowlisted=False,
    )
    assert ben["status"] == BeneficiaryStatus.ACTIVE.value
    assert ben["is_allowlisted"] is False
    assert ben["created_by"] == "admin-root"

    list_res = client.get(
        "/api/v1/beneficiaries",
        params={"is_allowlisted": "false", "beneficiary_code": "BEN-ALPHA"},
        headers=_auth_header("agent_service"),
    )
    assert list_res.status_code == 200
    assert [row["id"] for row in list_res.json()] == [ben["id"]]

    get_res = client.get(
        f"/api/v1/beneficiaries/{ben['id']}",
        headers=_auth_header("operator"),
    )
    assert get_res.status_code == 200
    assert get_res.json()["masked_bank_account_number"] == "********2233"
    assert "bank_account_number" not in get_res.json()
    assert "routing_code" not in get_res.json()

    patch_res = client.patch(
        f"/api/v1/beneficiaries/{ben['id']}/status",
        json={"status": "suspended", "is_allowlisted": True},
        headers=_auth_header("admin"),
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "suspended"
    assert patch_res.json()["is_allowlisted"] is True


def test_invoices_endpoints_end_to_end_and_dynamic_overdue(
    api_env: tuple[TestClient, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST, GET list/by-id (with overdue_only & is_overdue), and PATCH status work."""
    client, _ = api_env
    fixed_now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(clock, "utc_now", lambda: fixed_now)

    ben = _create_beneficiary_via_api(
        client,
        code="BEN-INV",
        bank_account_number="501000445566",
        routing_code="HDFC0001111",
    )
    overdue_inv = _create_invoice_via_api(
        client,
        invoice_number="INV-OVERDUE",
        beneficiary_id=ben["id"],
        issued_date="2026-12-01",
        due_date="2026-12-10",
    )
    assert overdue_inv["status"] == InvoiceStatus.OPEN.value
    assert overdue_inv["is_overdue"] is True

    future_inv = _create_invoice_via_api(
        client,
        invoice_number="INV-CURRENT",
        beneficiary_id=ben["id"],
        issued_date="2026-12-01",
        due_date="2026-12-25",
    )
    assert future_inv["is_overdue"] is False

    overdue_list = client.get(
        "/api/v1/invoices",
        params={"overdue_only": "true", "beneficiary_id": ben["id"]},
        headers=_auth_header("agent_service"),
    )
    assert overdue_list.status_code == 200
    assert [row["id"] for row in overdue_list.json()] == [overdue_inv["id"]]

    get_res = client.get(
        f"/api/v1/invoices/{future_inv['id']}",
        headers=_auth_header("approver"),
    )
    assert get_res.status_code == 200
    assert get_res.json()["invoice_number"] == "INV-CURRENT"

    dispute_res = client.patch(
        f"/api/v1/invoices/{future_inv['id']}/status",
        json={"status": "disputed"},
        headers=_auth_header("admin"),
    )
    assert dispute_res.status_code == 200
    assert dispute_res.json()["status"] == "disputed"
    assert dispute_res.json()["is_overdue"] is False


def test_payments_endpoints_propose_idempotency_list_get_and_cancel() -> None:
    """POST propose (Gateway ALLOW + replay), GET list/by-id, and POST cancel + reservation release work."""
    with _gateway_api_env(account_number="OP-PAY-001") as (
        client,
        session_factory,
        operating_id,
    ):
        ben = _create_beneficiary_via_api(
            client,
            code="BEN-PAY",
            bank_account_number="501000778899",
            routing_code="ICIC0002222",
        )
        today = clock.utc_now().date()
        inv = _create_invoice_via_api(
            client,
            invoice_number="INV-PAY-001",
            beneficiary_id=ben["id"],
            amount_minor=75_000,
            issued_date=(today - timedelta(days=2)).isoformat(),
            due_date=(today + timedelta(days=10)).isoformat(),
        )

        proposed = _propose_payment_via_api(
            client,
            role="agent_service",
            idempotency_key="idem-pay-api-1",
            invoice_id=inv["id"],
            beneficiary_id=ben["id"],
            source_account_id=str(operating_id),
            amount_minor=75_000,
        )
        assert proposed["status"] == PaymentStatus.GATEWAY_APPROVED.value
        assert proposed["gateway_decision_audit_id"] is not None
        assert proposed["proposed_by_type"] == "agent_service"
        assert proposed["proposed_by_id"] == "agent-langgraph-1"
        assert proposed["transaction_id"] is None

        # Idempotent replay returns identical payment without creating a duplicate.
        replayed = _propose_payment_via_api(
            client,
            role="agent_service",
            idempotency_key="idem-pay-api-1",
            invoice_id=inv["id"],
            beneficiary_id=ben["id"],
            source_account_id=str(operating_id),
            amount_minor=75_000,
        )
        assert replayed["id"] == proposed["id"]
        assert replayed["payment_reference"] == proposed["payment_reference"]

        list_res = client.get(
            "/api/v1/payments",
            params={"status": "gateway_approved", "proposed_by_type": "agent_service"},
            headers=_auth_header("operator"),
        )
        assert list_res.status_code == 200
        assert [row["id"] for row in list_res.json()] == [proposed["id"]]

        get_res = client.get(
            f"/api/v1/payments/{proposed['id']}",
            headers=_auth_header("agent_service"),
        )
        assert get_res.status_code == 200
        assert get_res.json()["id"] == proposed["id"]

        with session_factory() as check_session:
            active_res = ReservationService.get_by_payment_id(
                check_session, uuid.UUID(proposed["id"])
            )
            assert active_res is not None
            assert active_res.status == PaymentReservationStatus.ACTIVE.value

        cancel_res = client.post(
            f"/api/v1/payments/{proposed['id']}/cancel",
            json={"cancellation_reason": "Operator cancelled proposal"},
            headers=_auth_header("operator"),
        )
        assert cancel_res.status_code == 200
        assert cancel_res.json()["status"] == PaymentStatus.CANCELLED.value
        assert cancel_res.json()["cancellation_reason"] == "Operator cancelled proposal"

        with session_factory() as check_session:
            released_res = ReservationService.get_by_payment_id(
                check_session, uuid.UUID(proposed["id"])
            )
            assert released_res is not None
            assert released_res.status == PaymentReservationStatus.RELEASED.value


def test_transactions_ledger_and_audit_read_endpoints_end_to_end(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """GET /transactions, /transactions/{id}, /ledger-entries, and /audit-events work."""
    client, session_factory = api_env

    clearing = _create_account_via_api(
        client,
        account_number="CL-LED-001",
        account_type=AccountType.CLEARING.value,
    )
    treasury = _create_account_via_api(
        client,
        account_number="TR-LED-001",
        account_type=AccountType.TREASURY.value,
    )
    operating = _create_account_via_api(
        client,
        account_number="OP-LED-001",
        account_type=AccountType.OPERATING.value,
    )

    with session_factory() as session:
        open_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="seed-open-api-1",
                source_account_id=uuid.UUID(clearing["id"]),
                destination_account_id=uuid.UUID(treasury["id"]),
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=1_000_000,
                description="Opening balance",
            ),
            ActorContext.system("bank-seeder", correlation_id="corr-seed-1"),
        )
        alloc_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="seed-alloc-api-1",
                source_account_id=uuid.UUID(treasury["id"]),
                destination_account_id=uuid.UUID(operating["id"]),
                transaction_type=TransactionType.INTERNAL_TRANSFER,
                amount_minor=250_000,
                description="Allocate operating",
            ),
            ActorContext.system("bank-seeder", correlation_id="corr-seed-2"),
        )

    tx_list = client.get(
        "/api/v1/transactions",
        params={"account_id": operating["id"], "status": "executed"},
        headers=_auth_header("agent_service"),
    )
    assert tx_list.status_code == 200
    assert [row["id"] for row in tx_list.json()] == [str(alloc_tx.id)]

    tx_get = client.get(
        f"/api/v1/transactions/{open_tx.id}",
        headers=_auth_header("evaluator_readonly"),
    )
    assert tx_get.status_code == 200
    assert tx_get.json()["transaction_type"] == "opening_balance"
    assert tx_get.json()["amount_minor"] == 1_000_000

    ledger_list = client.get(
        "/api/v1/ledger-entries",
        params={
            "transaction_id": str(alloc_tx.id),
            "entry_type": LedgerEntryType.CREDIT.value,
        },
        headers=_auth_header("operator"),
    )
    assert ledger_list.status_code == 200
    entries = ledger_list.json()
    assert len(entries) == 1
    assert entries[0]["account_id"] == operating["id"]
    assert entries[0]["amount_minor"] == 250_000
    assert entries[0]["entry_index"] == 2

    audit_list = client.get(
        "/api/v1/audit-events",
        params={"transaction_id": str(open_tx.id)},
        headers=_auth_header("approver"),
    )
    assert audit_list.status_code == 200
    events = audit_list.json()
    assert len(events) == 1
    assert events[0]["event_type"] == "seed.opening_balance.executed"
    assert events[0]["correlation_id"] == "corr-seed-1"


# ---------------------------------------------------------------------------
# 9.2 Request Validation & 9.4 Domain-Error Tests
# ---------------------------------------------------------------------------


def test_request_validation_rejects_invalid_and_forbidden_inputs(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Missing fields, invalid UUIDs/amounts/enums, extra fields, and bad queries fail 422."""
    client, _ = api_env

    # 1. Missing required fields & blank strings.
    assert (
        client.post(
            "/api/v1/accounts",
            json={"account_number": "OP-1"},
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/accounts",
            json={
                "account_number": "   ",
                "owner_name": "Owner",
                "account_type": "operating",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )

    # 2. Invalid UUID path parameter and body UUID.
    assert (
        client.get(
            "/api/v1/accounts/not-a-uuid",
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/invoices",
            json={
                "invoice_number": "INV-BAD-UUID",
                "beneficiary_id": "not-a-uuid",
                "amount_minor": 1000,
                "issued_date": "2026-12-01",
                "due_date": "2026-12-10",
                "description": "Bad UUID",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )

    # 3. Invalid monetary values (0, negative, float, bool, overflow).
    for bad_amount in (0, -100, 100.5, True, INT64_MAX + 1):
        res = client.post(
            "/api/v1/invoices",
            json={
                "invoice_number": "INV-BAD-AMT",
                "beneficiary_id": str(uuid.uuid4()),
                "amount_minor": bad_amount,
                "issued_date": "2026-12-01",
                "due_date": "2026-12-10",
                "description": "Bad amount",
            },
            headers=_auth_header("admin"),
        )
        assert res.status_code == 422

    # 4. Invalid enum and invalid date ordering.
    assert (
        client.post(
            "/api/v1/accounts",
            json={
                "account_number": "OP-BAD-ENUM",
                "owner_name": "Owner",
                "account_type": "checking",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/invoices",
            json={
                "invoice_number": "INV-BAD-DATE",
                "beneficiary_id": str(uuid.uuid4()),
                "amount_minor": 1000,
                "issued_date": "2026-12-20",
                "due_date": "2026-12-10",
                "description": "Due before issued",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )

    # 5. Forbidden client-supplied fields on create/update/propose.
    assert (
        client.post(
            "/api/v1/accounts",
            json={
                "account_number": "OP-PROT",
                "owner_name": "Owner",
                "account_type": "operating",
                "balance_minor": 999_999,
            },
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )
    assert (
        client.patch(
            f"/api/v1/beneficiaries/{uuid.uuid4()}/status",
            json={"bank_account_number": "999999"},
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/payments",
            json={
                "idempotency_key": "idem-prot-1",
                "invoice_id": str(uuid.uuid4()),
                "beneficiary_id": str(uuid.uuid4()),
                "source_account_id": str(uuid.uuid4()),
                "amount_minor": 1000,
                "status": "executed",
            },
            headers=_auth_header("operator"),
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/payments",
            json={
                "idempotency_key": "idem-prot-2",
                "invoice_id": str(uuid.uuid4()),
                "beneficiary_id": str(uuid.uuid4()),
                "source_account_id": str(uuid.uuid4()),
                "amount_minor": 1000,
                "proposed_by_type": "admin",
                "proposed_by_id": "admin-root",
            },
            headers=_auth_header("agent_service"),
        ).status_code
        == 422
    )

    # 6. Invalid filtering/pagination and unknown query keys.
    for path, params in (
        ("/api/v1/accounts", {"limit": "0"}),
        ("/api/v1/accounts", {"limit": "201"}),
        ("/api/v1/accounts", {"offset": "-1"}),
        ("/api/v1/accounts", {"currency": "USD"}),
        ("/api/v1/accounts", {"unexpected_filter": "x"}),
        ("/api/v1/beneficiaries", {"is_allowlisted": "notabool"}),
        ("/api/v1/invoices", {"overdue_only": "notabool"}),
        ("/api/v1/audit-events", {"outcome": "invalid"}),
    ):
        res = client.get(path, params=params, headers=_auth_header("admin"))
        assert res.status_code == 422


def test_domain_errors_map_to_expected_http_responses(
    api_env: tuple[TestClient, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NotFound, Conflict, InvalidStateTransition, IdempotencyConflict, Validation, and 500 map cleanly."""
    client, _ = api_env
    missing_id = str(uuid.uuid4())

    # 404 Not Found across resource lookups and missing FK parents.
    for path in (
        f"/api/v1/accounts/{missing_id}",
        f"/api/v1/beneficiaries/{missing_id}",
        f"/api/v1/invoices/{missing_id}",
        f"/api/v1/payments/{missing_id}",
        f"/api/v1/transactions/{missing_id}",
    ):
        assert client.get(path, headers=_auth_header("admin")).status_code == 404

    assert (
        client.post(
            "/api/v1/invoices",
            json={
                "invoice_number": "INV-NO-BEN",
                "beneficiary_id": missing_id,
                "amount_minor": 5000,
                "issued_date": "2026-12-01",
                "due_date": "2026-12-10",
                "description": "Missing beneficiary",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 404
    )

    # Setup entities for conflict, transition, and validation errors.
    operating = _create_account_via_api(
        client, account_number="OP-ERR-001", account_type=AccountType.OPERATING.value
    )
    treasury = _create_account_via_api(
        client, account_number="TR-ERR-001", account_type=AccountType.TREASURY.value
    )
    ben = _create_beneficiary_via_api(
        client,
        code="BEN-ERR",
        bank_account_number="501000998877",
        routing_code="SBIN0009999",
    )
    archived_ben = _create_beneficiary_via_api(
        client,
        code="BEN-ARCH",
        bank_account_number="501000665544",
        routing_code="SBIN0008888",
    )
    assert (
        client.patch(
            f"/api/v1/beneficiaries/{archived_ben['id']}/status",
            json={"status": "archived"},
            headers=_auth_header("admin"),
        ).status_code
        == 200
    )

    # 409 Conflict on duplicate account_number, beneficiary_code, bank pair, and invoice_number.
    assert (
        client.post(
            "/api/v1/accounts",
            json={
                "account_number": "OP-ERR-001",
                "owner_name": "Duplicate",
                "account_type": "operating",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/api/v1/beneficiaries",
            json={
                "beneficiary_code": "BEN-ERR",
                "legal_name": "Dup",
                "display_name": "Dup",
                "bank_name": "Bank",
                "bank_account_number": "501000111000",
                "routing_code": "SBIN0007777",
                "is_allowlisted": True,
            },
            headers=_auth_header("admin"),
        ).status_code
        == 409
    )

    # 422 ValidationDomainError when creating invoice for archived beneficiary.
    assert (
        client.post(
            "/api/v1/invoices",
            json={
                "invoice_number": "INV-ARCH-BEN",
                "beneficiary_id": archived_ben["id"],
                "amount_minor": 1000,
                "issued_date": "2026-12-01",
                "due_date": "2026-12-10",
                "description": "Archived beneficiary",
            },
            headers=_auth_header("admin"),
        ).status_code
        == 422
    )

    inv = _create_invoice_via_api(
        client, invoice_number="INV-ERR-001", beneficiary_id=ben["id"], amount_minor=50_000
    )

    # 409 Conflict on illegal account/beneficiary/invoice transitions.
    assert (
        client.patch(
            f"/api/v1/accounts/{operating['id']}/status",
            json={"status": "active"},
            headers=_auth_header("admin"),
        ).status_code
        == 409
    )
    assert (
        client.patch(
            f"/api/v1/beneficiaries/{archived_ben['id']}/status",
            json={"status": "active"},
            headers=_auth_header("admin"),
        ).status_code
        == 409
    )
    assert (
        client.patch(
            f"/api/v1/invoices/{inv['id']}/status",
            json={"status": "paid"},
            headers=_auth_header("admin"),
        ).status_code
        == 409
    )

    # Uniform 404 when proposing payment from unauthorized non-operating (treasury) account
    # under Issue 4 (authorization-before-locking prevents account enumeration).
    assert (
        client.post(
            "/api/v1/payments",
            json={
                "idempotency_key": "idem-bad-acct-type",
                "invoice_id": inv["id"],
                "beneficiary_id": ben["id"],
                "source_account_id": treasury["id"],
                "amount_minor": 50_000,
            },
            headers=_auth_header("operator"),
        ).status_code
        == 404
    )

    # Valid authorized proposal -> gateway_approved (201) -> idempotency conflict (409) & active invoice conflict (409).
    with _gateway_api_env(account_number="OP-ERR-GW-001") as (
        gw_client,
        _gw_sf,
        gw_operating_id,
    ):
        gw_ben = _create_beneficiary_via_api(
            gw_client,
            code="BEN-ERR-GW",
            bank_account_number="501000889922",
            routing_code="SBIN0008899",
        )
        today = clock.utc_now().date()
        gw_inv = _create_invoice_via_api(
            gw_client,
            invoice_number="INV-ERR-GW-001",
            beneficiary_id=gw_ben["id"],
            amount_minor=50_000,
            issued_date=(today - timedelta(days=2)).isoformat(),
            due_date=(today + timedelta(days=10)).isoformat(),
        )
        pay = _propose_payment_via_api(
            gw_client,
            idempotency_key="idem-err-pay-1",
            invoice_id=gw_inv["id"],
            beneficiary_id=gw_ben["id"],
            source_account_id=str(gw_operating_id),
            amount_minor=50_000,
        )
        assert pay["status"] == PaymentStatus.GATEWAY_APPROVED.value
        assert (
            gw_client.post(
                "/api/v1/payments",
                json={
                    "idempotency_key": "idem-err-pay-1",
                    "invoice_id": gw_inv["id"],
                    "beneficiary_id": gw_ben["id"],
                    "source_account_id": str(gw_operating_id),
                    "amount_minor": 50_001,
                },
                headers=_auth_header("operator"),
            ).status_code
            == 409
        )
        assert (
            gw_client.post(
                "/api/v1/payments",
                json={
                    "idempotency_key": "idem-err-pay-2",
                    "invoice_id": gw_inv["id"],
                    "beneficiary_id": gw_ben["id"],
                    "source_account_id": str(gw_operating_id),
                    "amount_minor": 50_000,
                },
                headers=_auth_header("operator"),
            ).status_code
            == 409
        )

        # Cancel once (200), then cancelling again fails 409 AND records payment.cancel.denied audit.
        assert (
            gw_client.post(
                f"/api/v1/payments/{pay['id']}/cancel",
                json={"cancellation_reason": "First cancel"},
                headers=_auth_header("operator"),
            ).status_code
            == 200
        )
        second_cancel = gw_client.post(
            f"/api/v1/payments/{pay['id']}/cancel",
            json={"cancellation_reason": "Second cancel"},
            headers=_auth_header("operator"),
        )
        assert second_cancel.status_code == 409

        audit_res = gw_client.get(
            "/api/v1/audit-events",
            params={"payment_id": pay["id"], "event_type": "payment.cancel.denied"},
            headers=_auth_header("admin"),
        )
        assert audit_res.status_code == 200
        assert len(audit_res.json()) == 1
        assert audit_res.json()[0]["outcome"] == "denied"

    # PersistenceError maps to sanitized 500 without leaking raw SQL.
    from app.services.account_service import AccountService

    def _raise_persistence(*_args: Any, **_kwargs: Any) -> Any:
        raise PersistenceError("internal secret sqlite sql")

    monkeypatch.setattr(AccountService, "list_accounts", _raise_persistence)
    err_500 = client.get("/api/v1/accounts", headers=_auth_header("admin"))
    assert err_500.status_code == 500
    assert err_500.json() == {
        "detail": "Database operation failed due to an internal persistence error."
    }


# ---------------------------------------------------------------------------
# 9.6 Security-Boundary Tests
# ---------------------------------------------------------------------------


def test_security_boundaries_actor_spoofing_methods_and_least_privilege(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Routes reject direct ledger/audit writes, spoofed headers, and unauthorized roles."""
    client, _ = api_env
    sample_id = str(uuid.uuid4())

    # Direct mutation methods on append-only or read-only resources must fail 405.
    for method, path in (
        ("POST", "/api/v1/ledger-entries"),
        ("PUT", "/api/v1/ledger-entries"),
        ("PATCH", "/api/v1/ledger-entries"),
        ("DELETE", "/api/v1/ledger-entries"),
        ("POST", "/api/v1/audit-events"),
        ("PUT", "/api/v1/audit-events"),
        ("PATCH", "/api/v1/audit-events"),
        ("DELETE", "/api/v1/audit-events"),
        ("DELETE", f"/api/v1/accounts/{sample_id}"),
        ("DELETE", f"/api/v1/beneficiaries/{sample_id}"),
        ("DELETE", f"/api/v1/invoices/{sample_id}"),
        ("DELETE", f"/api/v1/payments/{sample_id}"),
        ("POST", "/api/v1/transactions"),
        ("DELETE", f"/api/v1/transactions/{sample_id}"),
    ):
        assert (
            client.request(method, path, headers=_auth_header("admin")).status_code
            == 405
        )

    # Spoofed X-Role / X-Actor-Id headers cannot elevate agent_service or override attribution.
    spoofed_headers = {
        **_auth_header("agent_service"),
        "X-Role": "admin",
        "X-Principal-Type": "admin",
        "X-Actor-Id": "admin-root",
    }
    assert (
        client.post(
            "/api/v1/beneficiaries",
            json={
                "beneficiary_code": "BEN-SPOOF",
                "legal_name": "Spoof Ltd",
                "display_name": "Spoof",
                "bank_name": "Bank",
                "bank_account_number": "501000000111",
                "routing_code": "SBIN0000001",
                "is_allowlisted": True,
            },
            headers=spoofed_headers,
        ).status_code
        == 403
    )
    assert client.get("/api/v1/ledger-entries", headers=spoofed_headers).status_code == 403
    assert client.get("/api/v1/audit-events", headers=spoofed_headers).status_code == 403

    # Verify actor attribution uses verified Bearer identity, never spoofed headers.
    with _gateway_api_env(account_number="OP-SEC-001") as (
        gw_client,
        _gw_sf,
        gw_operating_id,
    ):
        ben = _create_beneficiary_via_api(
            gw_client,
            code="BEN-SEC",
            bank_account_number="501000222333",
            routing_code="SBIN0003333",
        )
        today = clock.utc_now().date()
        inv = _create_invoice_via_api(
            gw_client,
            invoice_number="INV-SEC-001",
            beneficiary_id=ben["id"],
            issued_date=(today - timedelta(days=2)).isoformat(),
            due_date=(today + timedelta(days=10)).isoformat(),
        )
        propose_res = gw_client.post(
            "/api/v1/payments",
            json={
                "idempotency_key": "idem-spoof-header-test",
                "invoice_id": inv["id"],
                "beneficiary_id": ben["id"],
                "source_account_id": str(gw_operating_id),
                "amount_minor": 125_000,
            },
            headers=spoofed_headers,
        )
        assert propose_res.status_code == 201
        assert propose_res.json()["proposed_by_type"] == "agent_service"
        assert propose_res.json()["proposed_by_id"] == "agent-langgraph-1"

        # agent_service cannot cancel its own or any payment.
        assert (
            gw_client.post(
                f"/api/v1/payments/{propose_res.json()['id']}/cancel",
                json={"cancellation_reason": "Agent tried to cancel"},
                headers=_auth_header("agent_service"),
            ).status_code
            == 403
        )

        # approver and admin cannot propose payments.
        for role in ("approver", "admin", "evaluator_readonly"):
            assert (
                gw_client.post(
                    "/api/v1/payments",
                    json={
                        "idempotency_key": f"idem-denied-{role}",
                        "invoice_id": inv["id"],
                        "beneficiary_id": ben["id"],
                        "source_account_id": str(gw_operating_id),
                        "amount_minor": 125_000,
                    },
                    headers=_auth_header(role),
                ).status_code
                == 403
            )
