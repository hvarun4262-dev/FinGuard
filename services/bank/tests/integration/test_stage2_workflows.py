"""End-to-end Stage 2 seed, API, ledger, audit, and authorization workflow tests.

Exercises the complete Stage 2 Bank Service stack (FastAPI routers, bearer-token
authentication, RBAC permission matrix, Pydantic schemas, domain services,
LedgerService, AuditService hash chain, and Seed loader) against isolated
in-memory SQLite persistence without requiring a live PostgreSQL server or
manual seed setup.
"""

from collections.abc import Generator
from datetime import timedelta
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - register all 7 Stage 2 ORM tables on Base.metadata
from app import clock
from app.auth import PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, get_db
from app.exceptions import (
    AuditIntegrityError,
    AuthorizationRequiredError,
    ConflictError,
    LedgerIntegrityError,
)
from app.main import create_app
from app.models import (
    Account,
    AuditEvent,
    Beneficiary,
    Invoice,
    LedgerEntry,
    Payment,
    Transaction,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    PaymentReservationStatus,
    PaymentStatus,
    TransactionStatus,
    TransactionType,
)
from app.policy import PolicyConfiguration, PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate, ReversalTransactionCreate
from app.seed import SeedSafetyError, seed_development_data, validate_cli_seed_target
from app.services.account_service import AccountService
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from app.services.reservation_service import ReservationService

TEST_TOKENS: dict[PrincipalType, tuple[str, str]] = {
    PrincipalType.AGENT_SERVICE: ("agent-langgraph-1", "wf-agent-token-001"),
    PrincipalType.OPERATOR: ("op-alice", "wf-operator-token-001"),
    PrincipalType.APPROVER: ("appr-bob", "wf-approver-token-001"),
    PrincipalType.ADMIN: ("admin-root", "wf-admin-token-001"),
    PrincipalType.EVALUATOR_READONLY: ("eval-runner", "wf-evaluator-token-001"),
}


def _make_test_policy_config() -> PolicyConfiguration:
    """Explicit test PolicyConfiguration for Stage 3F workflow tests."""
    return PolicyConfiguration(
        config_version="2026.12.19-stage2-wf-test",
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


def _auth_settings(
    authorized_account_ids_by_role: dict[PrincipalType, tuple[uuid.UUID, ...]] | None = None,
) -> Settings:
    """Build isolated Settings with SHA-256 token digests for all 5 HTTP principals."""
    acl_map = authorized_account_ids_by_role or {}
    configs = tuple(
        AuthPrincipalConfig(
            principal_id=principal_id,
            principal_type=principal_type.value,
            token_digests=(SecretStr(hash_bearer_token(raw_token)),),
            authorized_account_ids=acl_map.get(principal_type, ()),
        )
        for principal_type, (principal_id, raw_token) in TEST_TOKENS.items()
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=configs,
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
    )


def _create_isolated_gateway_env(
    *,
    operating_account_number: str = "OP-WF-PRE-001",
    operating_balance_minor: int = 1_000_000,
) -> tuple[TestClient, sessionmaker[Session], Account, Account]:
    """Create SQLite DB with funded clearing/operating accounts, explicit ACLs, and policy."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    setup_admin = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")
    with session_factory() as setup_session:
        clearing = AccountService.create_account(
            setup_session,
            AccountCreate(
                account_number=f"CL-{operating_account_number}",
                owner_name="Workflow Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            setup_admin,
        )
        operating = AccountService.create_account(
            setup_session,
            AccountCreate(
                account_number=operating_account_number,
                owner_name="Workflow Operations",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            setup_admin,
        )
        if operating_balance_minor > 0:
            LedgerService.post_internal_transaction(
                setup_session,
                InternalTransactionCreate(
                    idempotency_key=f"wf-fund-{operating_account_number}",
                    source_account_id=clearing.id,
                    destination_account_id=operating.id,
                    transaction_type=TransactionType.SIMULATED_CREDIT,
                    amount_minor=operating_balance_minor,
                    currency="INR",
                ),
                setup_admin,
            )

    application = create_app(
        settings=_auth_settings(
            authorized_account_ids_by_role={
                PrincipalType.AGENT_SERVICE: (operating.id,),
                PrincipalType.OPERATOR: (operating.id,),
            }
        ),
        policy_config=_make_test_policy_config(),
    )

    def _override_get_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_db] = _override_get_db
    return TestClient(application), session_factory, clearing, operating


def _headers(principal_type: PrincipalType, *, correlation_id: str | None = None) -> dict[str, str]:
    """Return Bearer authorization headers for a test principal."""
    _, token = TEST_TOKENS[principal_type]
    headers = {"Authorization": f"Bearer {token}"}
    if correlation_id is not None:
        headers["X-Correlation-ID"] = correlation_id
    return headers


def _create_isolated_env() -> tuple[TestClient, sessionmaker[Session]]:
    """Create a fresh SQLite DB, sessionmaker, and FastAPI TestClient per test."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    application = create_app(settings=_auth_settings())

    def _override_get_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_db] = _override_get_db
    return TestClient(application), session_factory


# ---------------------------------------------------------------------------
# 1. Stage 2 Seed Data: Determinism, Idempotency, Integrity & Safety Guards
# ---------------------------------------------------------------------------


def test_seed_development_data_is_deterministic_reconciled_and_idempotent() -> None:
    """Seeding creates Stage 2-valid data, reconciles ledger/audit, and is idempotent."""
    client, session_factory = _create_isolated_env()

    # Normal FastAPI startup must NOT insert seed rows automatically.
    with client:
        assert client.get("/health").status_code == 200
    with session_factory() as check_session:
        assert check_session.scalars(select(Account)).all() == []
        assert check_session.scalars(select(AuditEvent)).all() == []

    # Add a pre-existing user-created account to verify non-seed data is untouched.
    with session_factory() as user_session:
        user_acct = AccountService.create_account(
            user_session,
            AccountCreate(
                account_number="OP-USER-999",
                owner_name="User Created Operating",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root"),
        )

    # First seed run.
    with session_factory() as seed_session:
        report1 = seed_development_data(seed_session)

    assert report1.accounts_created == 4
    assert report1.accounts_existing == 0
    assert report1.transactions_created == 2
    assert report1.beneficiaries_created == 3
    assert report1.invoices_created == 4
    assert report1.payments_created == 2
    assert report1.clearing_total_minor == 100_000_000
    assert report1.treasury_total_minor == 75_000_000
    assert report1.operating_total_minor == 25_000_000

    # Second seed run must be completely idempotent and leave user data untouched.
    with session_factory() as seed_session_2:
        report2 = seed_development_data(seed_session_2)

    assert report2.accounts_created == 0
    assert report2.accounts_existing == 4
    assert report2.transactions_created == 0
    assert report2.transactions_existing == 2
    assert report2.beneficiaries_created == 0
    assert report2.beneficiaries_existing == 3
    assert report2.invoices_created == 0
    assert report2.invoices_existing == 4
    assert report2.payments_created == 0
    assert report2.payments_existing == 2

    # Inspect persisted entities in a fresh session and via API.
    with session_factory() as verify_session:
        reconciliation = LedgerService.verify_reconciliation(verify_session, currency="INR")
        assert reconciliation.is_balanced is True
        audit_check = AuditService.verify_chain(verify_session)
        assert audit_check.is_valid is True

        preserved_user_acct = verify_session.get(Account, user_acct.id)
        assert preserved_user_acct is not None
        assert preserved_user_acct.owner_name == "User Created Operating"
        assert preserved_user_acct.balance_minor == 0

        txs = list(verify_session.scalars(select(Transaction)).all())
        assert {tx.transaction_type for tx in txs} == {
            TransactionType.OPENING_BALANCE.value,
            TransactionType.INTERNAL_TRANSFER.value,
        }
        assert all(tx.status == TransactionStatus.EXECUTED.value for tx in txs)
        assert all(tx.initiated_by == "system_seed" for tx in txs)

        payments = list(verify_session.scalars(select(Payment)).all())
        assert {p.status for p in payments} == {
            PaymentStatus.PROPOSED.value,
            PaymentStatus.CANCELLED.value,
        }
        assert all(p.transaction_id is None for p in payments)

    with client:
        resp_accounts = client.get(
            "/api/v1/accounts", headers=_headers(PrincipalType.EVALUATOR_READONLY)
        )
        assert resp_accounts.status_code == 200
        assert len(resp_accounts.json()) == 5  # 4 seeded + 1 user-created

        resp_ledger = client.get(
            "/api/v1/ledger-entries", headers=_headers(PrincipalType.EVALUATOR_READONLY)
        )
        assert resp_ledger.status_code == 200
        assert len(resp_ledger.json()) == 4


def test_seed_refuses_conflicting_existing_records_or_broken_invariants() -> None:
    """Seeding fails safely if existing data conflicts with seed spec or ledger/audit invariants."""
    _, session_factory = _create_isolated_env()

    with session_factory() as session:
        # Conflicting account with same account_number but wrong account_type.
        AccountService.create_account(
            session,
            AccountCreate(
                account_number="CL-SETTLE-001",
                owner_name="Wrong Type Account",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            ActorContext.system("bank-seeder"),
        )
        with pytest.raises(ConflictError):
            seed_development_data(session)

    # Test unbalanced ledger refusal.
    _, session_factory_2 = _create_isolated_env()
    with session_factory_2() as session:
        bad_acct = Account(
            account_number="OP-ROGUE-001",
            owner_name="Rogue Balance",
            account_type=AccountType.OPERATING.value,
            normal_balance="credit",
            currency="INR",
            balance_minor=5000,
            status=AccountStatus.ACTIVE.value,
        )
        session.add(bad_acct)
        session.commit()
        with pytest.raises(LedgerIntegrityError):
            seed_development_data(session)

    # Test broken audit chain refusal.
    _, session_factory_3 = _create_isolated_env()
    with session_factory_3() as session:
        seed_development_data(session)
        first_event = session.scalars(
            select(AuditEvent).order_by(AuditEvent.seq.asc())
        ).first()
        assert first_event is not None
        first_event.event_hash = "f" * 64
        session.commit()
        with pytest.raises(AuditIntegrityError):
            seed_development_data(session)


def test_cli_seed_safety_guard_rejects_unsafe_targets() -> None:
    """CLI seed target validator rejects test DBs, production env, missing URLs, and SQLite."""
    # 1. Non-development environments rejected.
    for bad_env in ("production", "test", "staging"):
        with pytest.raises(SeedSafetyError):
            validate_cli_seed_target(
                Settings(
                    environment=bad_env,
                    database_url=SecretStr(
                        "postgresql+psycopg://finguard_bank_runtime:pw@127.0.0.1:5432/finguard_bank"
                    ),
                    _env_file=None,
                )
            )

    # 2. Missing database_url rejected.
    with pytest.raises(SeedSafetyError):
        validate_cli_seed_target(
            Settings(environment="development", database_url=None, _env_file=None)
        )

    # 3. Dedicated test DB and *_test DBs rejected even in development environment.
    for bad_db in ("finguard_bank_test", "my_custom_test"):
        with pytest.raises(SeedSafetyError):
            validate_cli_seed_target(
                Settings(
                    environment="development",
                    database_url=SecretStr(
                        f"postgresql+psycopg://finguard_bank_runtime:pw@127.0.0.1:5432/{bad_db}"
                    ),
                    _env_file=None,
                )
            )

    # 4. Non-PostgreSQL backend rejected for CLI seed.
    with pytest.raises(SeedSafetyError):
        validate_cli_seed_target(
            Settings(
                environment="development",
                database_url=SecretStr("sqlite:///:memory:"),
                _env_file=None,
            )
        )

    # 5. Valid development PostgreSQL target passes validation (without connecting).
    validate_cli_seed_target(
        Settings(
            environment="development",
            database_url=SecretStr(
                "postgresql+psycopg://finguard_bank_runtime:pw@127.0.0.1:5432/finguard_bank"
            ),
            _env_file=None,
        )
    )


# ---------------------------------------------------------------------------
# 2. End-to-End API Workflow + Cross-Request Persistence + Stage 2 Boundaries
# ---------------------------------------------------------------------------


def test_end_to_end_stage2_api_workflow_across_requests() -> None:
    """Exercise full Bank API workflow across principals, Stage 3F Gateway ALLOW, reservations, and cancel."""
    client, session_factory, _, authorized_operating = _create_isolated_gateway_env(
        operating_account_number="OP-WF-AUTH-001",
        operating_balance_minor=1_000_000,
    )
    account_id = str(authorized_operating.id)
    today = clock.utc_now().date()
    issued_str = (today - timedelta(days=2)).isoformat()
    due_str = (today + timedelta(days=10)).isoformat()

    with client:
        # 1. Public health check works without authentication.
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # 2. Admin creates and retrieves an operating account (balance == 0).
        acct_resp = client.post(
            "/api/v1/accounts",
            headers=_headers(PrincipalType.ADMIN, correlation_id="wf-corr-01"),
            json={
                "account_number": "OP-WF-001",
                "owner_name": "Workflow Operations",
                "account_type": "operating",
                "currency": "INR",
            },
        )
        assert acct_resp.status_code == 201
        created_account_id = acct_resp.json()["id"]
        assert acct_resp.json()["balance_minor"] == 0
        assert acct_resp.json()["status"] == "active"

        acct_get = client.get(
            f"/api/v1/accounts/{created_account_id}",
            headers=_headers(PrincipalType.AGENT_SERVICE),
        )
        assert acct_get.status_code == 200
        assert acct_get.json()["account_number"] == "OP-WF-001"

        # 3. Admin creates and retrieves an allowlisted beneficiary.
        ben_resp = client.post(
            "/api/v1/beneficiaries",
            headers=_headers(PrincipalType.ADMIN, correlation_id="wf-corr-02"),
            json={
                "beneficiary_code": "BEN-WF-001",
                "legal_name": "Workflow Vendor Pvt Ltd",
                "display_name": "Workflow Vendor",
                "bank_name": "Simulated Bank",
                "bank_account_number": "991122334455",
                "routing_code": "SIMB0009911",
                "currency": "INR",
                "is_allowlisted": True,
            },
        )
        assert ben_resp.status_code == 201
        beneficiary_id = ben_resp.json()["id"]
        assert ben_resp.json()["created_by"] == "admin-root"

        ben_get = client.get(
            f"/api/v1/beneficiaries/{beneficiary_id}",
            headers=_headers(PrincipalType.AGENT_SERVICE),
        )
        assert ben_get.status_code == 200
        assert ben_get.json()["beneficiary_code"] == "BEN-WF-001"
        assert ben_get.json()["masked_bank_account_number"] == "********4455"
        assert "bank_account_number" not in ben_get.json()
        assert "routing_code" not in ben_get.json()

        # 4. Admin creates and retrieves an open invoice.
        inv_resp = client.post(
            "/api/v1/invoices",
            headers=_headers(PrincipalType.ADMIN, correlation_id="wf-corr-03"),
            json={
                "invoice_number": "INV-WF-2026-001",
                "beneficiary_id": beneficiary_id,
                "amount_minor": 125_000,
                "currency": "INR",
                "issued_date": issued_str,
                "due_date": due_str,
                "description": "Workflow cloud service invoice",
                "raw_source_text": "Pay INR 1250.00 to BEN-WF-001",
            },
        )
        assert inv_resp.status_code == 201
        invoice_id = inv_resp.json()["id"]
        assert inv_resp.json()["status"] == "open"
        assert inv_resp.json()["created_by"] == "admin-root"

        inv_get = client.get(
            f"/api/v1/invoices/{invoice_id}",
            headers=_headers(PrincipalType.AGENT_SERVICE),
        )
        assert inv_get.status_code == 200
        assert inv_get.json()["amount_minor"] == 125_000

        # 5. Agent proposes payment (with spoofed headers that must be ignored) -> gateway_approved.
        propose_payload = {
            "idempotency_key": "wf-idem-pay-001",
            "invoice_id": invoice_id,
            "beneficiary_id": beneficiary_id,
            "source_account_id": account_id,
            "amount_minor": 125_000,
            "currency": "INR",
            "purpose": "Settle INV-WF-2026-001",
        }
        pay_resp = client.post(
            "/api/v1/payments",
            headers={
                **_headers(PrincipalType.AGENT_SERVICE, correlation_id="wf-corr-04"),
                "X-Role": "admin",
                "X-Actor-Id": "admin-root",
            },
            json=propose_payload,
        )
        assert pay_resp.status_code == 201
        pay_data = pay_resp.json()
        payment_id = pay_data["id"]
        assert pay_data["status"] == "gateway_approved"
        assert pay_data["gateway_decision_audit_id"] is not None
        assert pay_data["proposed_by_type"] == "agent_service"
        assert pay_data["proposed_by_id"] == "agent-langgraph-1"
        assert pay_data["transaction_id"] is None
        assert pay_data["executed_at"] is None

        # 6. Idempotent replay returns the same gateway_approved proposal without creating duplicates.
        replay_resp = client.post(
            "/api/v1/payments",
            headers=_headers(PrincipalType.AGENT_SERVICE),
            json=propose_payload,
        )
        assert replay_resp.status_code == 201
        assert replay_resp.json()["id"] == payment_id

        # 7. Separate request verifies persistence and ZERO simulated_payout transactions.
        pay_get = client.get(
            f"/api/v1/payments/{payment_id}",
            headers=_headers(PrincipalType.OPERATOR),
        )
        assert pay_get.status_code == 200
        assert pay_get.json()["status"] == "gateway_approved"

        tx_list = client.get(
            "/api/v1/transactions",
            params={"transaction_type": "simulated_payout"},
            headers=_headers(PrincipalType.OPERATOR),
        )
        assert tx_list.status_code == 200
        assert tx_list.json() == []

        # 8. Agent cannot cancel its own or any proposal (403); operator cancels it (200) and releases hold.
        agent_cancel = client.post(
            f"/api/v1/payments/{payment_id}/cancel",
            headers=_headers(PrincipalType.AGENT_SERVICE),
            json={"cancellation_reason": "Agent attempting unauthorized cancel"},
        )
        assert agent_cancel.status_code == 403

        op_cancel = client.post(
            f"/api/v1/payments/{payment_id}/cancel",
            headers=_headers(PrincipalType.OPERATOR, correlation_id="wf-corr-05"),
            json={"cancellation_reason": "Cancelled by finance operator"},
        )
        assert op_cancel.status_code == 200
        assert op_cancel.json()["status"] == "cancelled"
        assert op_cancel.json()["cancellation_reason"] == "Cancelled by finance operator"

        # 9. Retrieve payment again in separate request to confirm persisted cancellation.
        pay_after_cancel = client.get(
            f"/api/v1/payments/{payment_id}",
            headers=_headers(PrincipalType.EVALUATOR_READONLY),
        )
        assert pay_after_cancel.status_code == 200
        assert pay_after_cancel.json()["status"] == "cancelled"

        # 10. Invoice remains open, so operator can submit a new proposal after cancellation.
        pay2_resp = client.post(
            "/api/v1/payments",
            headers=_headers(PrincipalType.OPERATOR, correlation_id="wf-corr-06"),
            json={
                "idempotency_key": "wf-idem-pay-002",
                "invoice_id": invoice_id,
                "beneficiary_id": beneficiary_id,
                "source_account_id": account_id,
                "amount_minor": 125_000,
                "currency": "INR",
                "purpose": "Re-proposed by operator",
            },
        )
        assert pay2_resp.status_code == 201
        assert pay2_resp.json()["status"] == "gateway_approved"
        assert pay2_resp.json()["proposed_by_type"] == "operator"
        assert pay2_resp.json()["proposed_by_id"] == "op-alice"

        # 11. Query audit events for payment_id and verify proposal + gateway + cancellation events.
        audit_for_pay1 = client.get(
            "/api/v1/audit-events",
            params={"payment_id": payment_id},
            headers=_headers(PrincipalType.EVALUATOR_READONLY),
        )
        assert audit_for_pay1.status_code == 200
        pay1_events = audit_for_pay1.json()
        assert [(e["event_type"], e["outcome"]) for e in pay1_events] == [
            ("payment.proposed", "info"),
            ("gateway.payment.allowed", "allowed"),
            ("payment.cancelled", "info"),
        ]
        assert pay1_events[0]["actor_type"] == "agent_service"
        assert pay1_events[0]["actor_id"] == "agent-langgraph-1"
        assert pay1_events[1]["actor_type"] == "system"
        assert pay1_events[1]["actor_id"] == "bank-gateway"
        assert pay1_events[2]["actor_type"] == "operator"
        assert pay1_events[2]["actor_id"] == "op-alice"

    # 12. Independent DB session verifies audit hash chain, reservation release, and ledger reconciliation.
    with session_factory() as verify_session:
        chain_result = AuditService.verify_chain(verify_session)
        assert chain_result.is_valid is True
        pay1_res = ReservationService.get_by_payment_id(
            verify_session, uuid.UUID(payment_id)
        )
        assert pay1_res is not None
        assert pay1_res.status == PaymentReservationStatus.RELEASED.value
        pay2_res = ReservationService.get_by_payment_id(
            verify_session, uuid.UUID(pay2_resp.json()["id"])
        )
        assert pay2_res is not None
        assert pay2_res.status == PaymentReservationStatus.ACTIVE.value

        all_events = list(
            verify_session.scalars(select(AuditEvent).order_by(AuditEvent.seq.asc())).all()
        )
        assert [(e.event_type, e.outcome) for e in all_events[-9:]] == [
            ("account.created", AuditOutcome.ALLOWED.value),
            ("beneficiary.created", AuditOutcome.ALLOWED.value),
            ("invoice.created", AuditOutcome.ALLOWED.value),
            ("payment.proposed", AuditOutcome.INFO.value),
            ("gateway.payment.allowed", AuditOutcome.ALLOWED.value),
            ("auth.authorization.denied", AuditOutcome.DENIED.value),
            ("payment.cancelled", AuditOutcome.INFO.value),
            ("payment.proposed", AuditOutcome.INFO.value),
            ("gateway.payment.allowed", AuditOutcome.ALLOWED.value),
        ]
        assert LedgerService.verify_reconciliation(verify_session).is_balanced is True


# ---------------------------------------------------------------------------
# 3. Ledger & Reversal Service Integration + API Query Verification
# ---------------------------------------------------------------------------


def test_ledger_posting_reversal_and_api_query_workflow() -> None:
    """Verify LedgerService posting, reversal, reconciliation, and API retrieval."""
    client, session_factory = _create_isolated_env()
    system_actor = ActorContext.system("bank-seeder")
    admin_actor = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")

    with session_factory() as session:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number="CL-LED-001",
                owner_name="Clearing",
                account_type=AccountType.CLEARING,
            ),
            admin_actor,
        )
        treasury = AccountService.create_account(
            session,
            AccountCreate(
                account_number="TR-LED-001",
                owner_name="Treasury",
                account_type=AccountType.TREASURY,
            ),
            admin_actor,
        )
        operating = AccountService.create_account(
            session,
            AccountCreate(
                account_number="OP-LED-001",
                owner_name="Operating",
                account_type=AccountType.OPERATING,
            ),
            admin_actor,
        )

        # Opening balance (SYSTEM only) + internal transfer (ADMIN).
        open_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="led-open-001",
                source_account_id=clearing.id,
                destination_account_id=treasury.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=500_000,
                currency="INR",
            ),
            system_actor,
        )
        alloc_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="led-alloc-001",
                source_account_id=treasury.id,
                destination_account_id=operating.id,
                transaction_type=TransactionType.INTERNAL_TRANSFER,
                amount_minor=200_000,
                currency="INR",
            ),
            admin_actor,
        )
        assert LedgerService.get_account_ledger_balance(session, treasury.id) == 300_000
        assert LedgerService.get_account_ledger_balance(session, operating.id) == 200_000

        # Full reversal of internal_transfer restores treasury and operating balances.
        rev_tx = LedgerService.post_reversal_transaction(
            session,
            ReversalTransactionCreate(
                original_transaction_id=alloc_tx.id,
                idempotency_key="led-rev-001",
                description="Reverse allocation",
            ),
            admin_actor,
        )
        assert rev_tx.reverses_transaction_id == alloc_tx.id
        assert LedgerService.get_account_ledger_balance(session, treasury.id) == 500_000
        assert LedgerService.get_account_ledger_balance(session, operating.id) == 0
        assert LedgerService.verify_reconciliation(session).is_balanced is True

        # Stage 2 boundaries: simulated_payout forbidden; non-system opening_balance forbidden;
        # reversing opening_balance or reversal forbidden; overdraft forbidden.
        with pytest.raises(AuthorizationRequiredError):
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="led-bad-payout",
                    source_account_id=operating.id,
                    destination_account_id=clearing.id,
                    transaction_type=TransactionType.SIMULATED_PAYOUT,
                    amount_minor=1_000,
                ),
                admin_actor,
            )
        with pytest.raises(AuthorizationRequiredError):
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="led-bad-open",
                    source_account_id=clearing.id,
                    destination_account_id=treasury.id,
                    transaction_type=TransactionType.OPENING_BALANCE,
                    amount_minor=1_000,
                ),
                admin_actor,
            )
        with pytest.raises(LedgerIntegrityError):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=open_tx.id,
                    idempotency_key="led-bad-rev-open",
                ),
                admin_actor,
            )
        with pytest.raises(LedgerIntegrityError):
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="led-bad-overdraft",
                    source_account_id=operating.id,
                    destination_account_id=treasury.id,
                    transaction_type=TransactionType.INTERNAL_TRANSFER,
                    amount_minor=10_000,
                ),
                admin_actor,
            )

    # Verify transactions and balanced ledger postings are queryable via API,
    # while agent_service is denied ledger-entries and audit-events.
    with client:
        tx_resp = client.get(
            "/api/v1/transactions",
            headers=_headers(PrincipalType.AGENT_SERVICE),
        )
        assert tx_resp.status_code == 200
        assert len(tx_resp.json()) == 3

        assert (
            client.get(
                "/api/v1/ledger-entries",
                headers=_headers(PrincipalType.AGENT_SERVICE),
            ).status_code
            == 403
        )

        entries_resp = client.get(
            "/api/v1/ledger-entries",
            headers=_headers(PrincipalType.EVALUATOR_READONLY),
        )
        assert entries_resp.status_code == 200
        assert len(entries_resp.json()) == 6


# ---------------------------------------------------------------------------
# 4. Negative & Failure Workflows
# ---------------------------------------------------------------------------


def test_negative_domain_and_state_transition_workflows() -> None:
    """Verify invalid FKs, duplicate active payments, idempotency conflicts, and illegal transitions."""
    client, session_factory, _, authorized_operating = _create_isolated_gateway_env(
        operating_account_number="OP-NEG-001",
        operating_balance_minor=1_000_000,
    )
    operating_id = str(authorized_operating.id)
    today = clock.utc_now().date()
    issued_str = (today - timedelta(days=2)).isoformat()
    due_str = (today + timedelta(days=10)).isoformat()

    with client:
        admin_h = _headers(PrincipalType.ADMIN)
        op_h = _headers(PrincipalType.OPERATOR)

        # Create treasury account (cannot be payment source_account_id).
        treasury_id = client.post(
            "/api/v1/accounts",
            headers=admin_h,
            json={
                "account_number": "TR-NEG-001",
                "owner_name": "Treasury",
                "account_type": "treasury",
            },
        ).json()["id"]

        # Create and archive a beneficiary -> creating an invoice for it must fail (422).
        ben_archived_id = client.post(
            "/api/v1/beneficiaries",
            headers=admin_h,
            json={
                "beneficiary_code": "BEN-NEG-ARCH",
                "legal_name": "Archived Co",
                "display_name": "Archived",
                "bank_name": "SimBank",
                "bank_account_number": "998877665501",
                "routing_code": "SIMB0000011",
                "is_allowlisted": False,
            },
        ).json()["id"]
        assert (
            client.patch(
                f"/api/v1/beneficiaries/{ben_archived_id}/status",
                headers=admin_h,
                json={"status": "archived"},
            ).status_code
            == 200
        )
        assert (
            client.patch(
                f"/api/v1/beneficiaries/{ben_archived_id}/status",
                headers=admin_h,
                json={"status": "active"},
            ).status_code
            == 409
        )

        inv_for_archived = client.post(
            "/api/v1/invoices",
            headers=admin_h,
            json={
                "invoice_number": "INV-NEG-ARCH",
                "beneficiary_id": ben_archived_id,
                "amount_minor": 10_000,
                "issued_date": issued_str,
                "due_date": due_str,
                "description": "Should fail",
            },
        )
        assert inv_for_archived.status_code == 422

        # Create valid active beneficiary & invoice.
        ben_id = client.post(
            "/api/v1/beneficiaries",
            headers=admin_h,
            json={
                "beneficiary_code": "BEN-NEG-OK",
                "legal_name": "Valid Co",
                "display_name": "Valid",
                "bank_name": "SimBank",
                "bank_account_number": "998877665502",
                "routing_code": "SIMB0000012",
                "is_allowlisted": True,
            },
        ).json()["id"]
        inv_id = client.post(
            "/api/v1/invoices",
            headers=admin_h,
            json={
                "invoice_number": "INV-NEG-OK",
                "beneficiary_id": ben_id,
                "amount_minor": 10_000,
                "issued_date": issued_str,
                "due_date": due_str,
                "description": "Valid invoice",
            },
        ).json()["id"]

        # Invoice status cannot jump directly to 'paid' via API.
        assert (
            client.patch(
                f"/api/v1/invoices/{inv_id}/status",
                headers=admin_h,
                json={"status": "paid"},
            ).status_code
            == 409
        )

        # Payment referencing nonexistent invoice or treasury source account fails.
        assert (
            client.post(
                "/api/v1/payments",
                headers=op_h,
                json={
                    "idempotency_key": "neg-pay-404",
                    "invoice_id": str(uuid.uuid4()),
                    "beneficiary_id": ben_id,
                    "source_account_id": operating_id,
                    "amount_minor": 10_000,
                },
            ).status_code
            == 404
        )
        # Unauthorized treasury source account returns uniform 404 before locking (Issue 4).
        assert (
            client.post(
                "/api/v1/payments",
                headers=op_h,
                json={
                    "idempotency_key": "neg-pay-treasury",
                    "invoice_id": inv_id,
                    "beneficiary_id": ben_id,
                    "source_account_id": treasury_id,
                    "amount_minor": 10_000,
                },
            ).status_code
            == 404
        )

        # Valid authorized proposal reaches gateway_approved -> active invoice lock holds.
        pay_res = client.post(
            "/api/v1/payments",
            headers=op_h,
            json={
                "idempotency_key": "neg-pay-active",
                "invoice_id": inv_id,
                "beneficiary_id": ben_id,
                "source_account_id": operating_id,
                "amount_minor": 10_000,
            },
        )
        assert pay_res.status_code == 201
        assert pay_res.json()["status"] == "gateway_approved"
        pay_id = pay_res.json()["id"]

        # Reusing idempotency key with different amount -> 409 conflict.
        assert (
            client.post(
                "/api/v1/payments",
                headers=op_h,
                json={
                    "idempotency_key": "neg-pay-active",
                    "invoice_id": inv_id,
                    "beneficiary_id": ben_id,
                    "source_account_id": operating_id,
                    "amount_minor": 99_999,
                },
            ).status_code
            == 409
        )

        # Different idempotency key for same active invoice -> 409 conflict.
        assert (
            client.post(
                "/api/v1/payments",
                headers=op_h,
                json={
                    "idempotency_key": "neg-pay-duplicate-invoice",
                    "invoice_id": inv_id,
                    "beneficiary_id": ben_id,
                    "source_account_id": operating_id,
                    "amount_minor": 10_000,
                },
            ).status_code
            == 409
        )

        # Cancel once (200), then attempt second cancel (409 + denied audit event).
        assert (
            client.post(
                f"/api/v1/payments/{pay_id}/cancel",
                headers=op_h,
                json={"cancellation_reason": "First cancel"},
            ).status_code
            == 200
        )
        second_cancel = client.post(
            f"/api/v1/payments/{pay_id}/cancel",
            headers=op_h,
            json={"cancellation_reason": "Duplicate cancel"},
        )
        assert second_cancel.status_code == 409

        # Closed account cannot transition back to active (409).
        assert (
            client.patch(
                f"/api/v1/accounts/{operating_id}/status",
                headers=admin_h,
                json={"status": "closed"},
            ).status_code
            == 200
        )
        assert (
            client.patch(
                f"/api/v1/accounts/{operating_id}/status",
                headers=admin_h,
                json={"status": "active"},
            ).status_code
            == 409
        )

    with session_factory() as verify_session:
        denied_cancel_events = list(
            verify_session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == uuid.UUID(pay_id),
                    AuditEvent.event_type == "payment.cancel.denied",
                )
            ).all()
        )
        assert len(denied_cancel_events) == 1
        assert denied_cancel_events[0].outcome == AuditOutcome.DENIED.value
        assert AuditService.verify_chain(verify_session).is_valid is True
