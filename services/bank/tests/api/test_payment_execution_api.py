"""API integration tests for Stage 4E ``POST /api/v1/payments/{payment_id}/execute``."""

from collections.abc import Generator
from datetime import timedelta, timezone
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory, get_db
from app.main import create_app
from app.models import (
    Account,
    AuditEvent,
    Beneficiary,
    Invoice,
    LedgerEntry,
    Payment,
    PaymentReservation,
    Transaction,
)
from app.models.enums import (
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
    SigningAlgorithm,
    SigningKeyStatus,
    TransactionType,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.audit_service import AuditService
from app.services.execution_service import DEFAULT_CLEARING_ACCOUNT_NUMBER
from app.services.ledger_service import LedgerService
from tests.api.test_route_permission_matrix import assert_app_route_permission_matrix

# Test-only bearer tokens and HMAC secret.
_SECRET_HEX = "aa" * 32
_TOKENS = {
    "agent": "api4e-agent-token-0123456789abcdef",
    "op_prop": "api4e-op-prop-token-0123456789abcd",
    "op_exec": "api4e-op-exec-token-0123456789abcd",
    "op_unscoped": "api4e-op-nosc-token-0123456789abcd",
    "appr_ga": "api4e-appr-ga-token-0123456789abcd",
    "appr_a": "api4e-appr-a-token-0123456789abcde",
    "appr_r": "api4e-appr-r-token-0123456789abcde",
    "admin": "api4e-admin-token-0123456789abcdef",
    "eval": "api4e-eval-ro-token-0123456789abcd",
}


def _auth(name: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKENS[name]}"}


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="api4e-policy-v1",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_000,
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=50_000_000,
        spend_window_seconds=86400,
        min_account_balance_minor=0,
        velocity_max_count=10,
        velocity_window_seconds=3600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="api4e-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="api4e-k1",
    )


def _build_settings(
    *,
    authorized_account_ids: tuple[uuid.UUID, ...],
    with_key: bool = True,
) -> Settings:
    principals = (
        AuthPrincipalConfig(
            principal_id="agent-4e",
            principal_type=PrincipalType.AGENT_SERVICE.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["agent"])),),
            authorized_account_ids=authorized_account_ids,
        ),
        AuthPrincipalConfig(
            principal_id="op-prop-4e",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_prop"])),),
            authorized_account_ids=authorized_account_ids,
        ),
        AuthPrincipalConfig(
            principal_id="op-exec-4e",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_exec"])),),
            authorized_account_ids=authorized_account_ids,
        ),
        AuthPrincipalConfig(
            principal_id="op-nosc-4e",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_unscoped"])),),
            authorized_account_ids=(),
        ),
        AuthPrincipalConfig(
            principal_id="appr-ga-4e",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_ga"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-a-4e",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_a"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-r-4e",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_r"])),),
        ),
        AuthPrincipalConfig(
            principal_id="admin-4e",
            principal_type=PrincipalType.ADMIN.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["admin"])),),
            authorized_account_ids=authorized_account_ids,
        ),
        AuthPrincipalConfig(
            principal_id="eval-4e",
            principal_type=PrincipalType.EVALUATOR_READONLY.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["eval"])),),
        ),
    )
    keys = (
        (
            ApprovalSigningKeyConfig(
                key_id="api4e-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        )
        if with_key
        else ()
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=principals,
        approval_ttl_seconds=900,
        review_ttl_seconds=900,
        approval_signing_active_key_id="api4e-k1" if with_key else None,
        approval_signing_keys=keys,
        _env_file=None,
    )


def _create_seeded_env(
    *,
    with_key: bool = True,
) -> tuple[FastAPI, sessionmaker[Session], uuid.UUID, Any]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    sf = create_session_factory(engine)
    with sf() as session:
        seed_actor = ActorContext.system(actor_id="bank-seeder")
        AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="API 4E Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
        op_acct = AccountService.create_account(
            session,
            AccountCreate(
                account_number=f"OP4E-{uuid.uuid4().hex[:8]}",
                owner_name="API 4E Ops",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            seed_actor,
        )
        clearing = session.scalar(
            select(Account).where(Account.account_number == DEFAULT_CLEARING_ACCOUNT_NUMBER)
        )
        assert clearing is not None
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=f"api4e-fund-{uuid.uuid4().hex[:8]}",
                source_account_id=clearing.id,
                destination_account_id=op_acct.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=5_000_000,
                currency="INR",
                description="API 4E opening balance",
            ),
            seed_actor,
        )
        account_id = op_acct.id

    app = create_app(
        settings=_build_settings(authorized_account_ids=(account_id,), with_key=with_key),
        policy_config=_policy_config(),
        approval_keyring=_keyring() if with_key else None,
    )

    def _override_get_db() -> Generator[Session, None, None]:
        session = sf()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_get_db
    return app, sf, account_id, engine


@pytest.fixture
def api_env() -> Generator[tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID], None, None]:
    app, sf, account_id, engine = _create_seeded_env(with_key=True)
    try:
        with TestClient(app) as client:
            yield app, client, sf, account_id
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _seed_api_payment(
    sf: sessionmaker[Session],
    account_id: uuid.UUID,
    *,
    status: PaymentStatus = PaymentStatus.GATEWAY_APPROVED,
    event_type: str = "gateway.payment.allowed",
    outcome: AuditOutcome = AuditOutcome.ALLOWED,
    proposed_by_id: str = "op-prop-4e",
) -> tuple[uuid.UUID, str]:
    now = clock.utc_now()
    cfg = _policy_config()
    suffix = uuid.uuid4().hex[:8]
    raw_bank_account = f"9911{suffix}"
    with sf() as session:
        beneficiary = Beneficiary(
            beneficiary_code=f"BEN4E-{suffix}",
            legal_name="API 4E Vendor Pvt Ltd",
            display_name="API 4E Vendor",
            bank_name="Synthetic Bank",
            bank_account_number=raw_bank_account,
            routing_code=f"SY4E{suffix[:7].upper()}",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=True,
            allowlisted_at=now - timedelta(days=3),
            created_by="admin-4e",
            created_at=now - timedelta(days=3),
            updated_at=now - timedelta(days=3),
        )
        invoice = Invoice(
            invoice_number=f"INV4E-{suffix}",
            beneficiary_id=beneficiary.id,
            amount_minor=150_000,
            currency="INR",
            issued_date=now.date() - timedelta(days=2),
            due_date=now.date() + timedelta(days=10),
            status=InvoiceStatus.OPEN.value,
            description="API 4E invoice",
            created_by="admin-4e",
            created_at=now,
            updated_at=now,
        )
        session.add_all([beneficiary, invoice])
        session.flush()
        payment = Payment(
            payment_reference=f"PAY4E-{suffix}",
            idempotency_key=f"idem4e-{uuid.uuid4().hex[:10]}",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account_id,
            amount_minor=150_000,
            currency="INR",
            status=status.value,
            proposed_by_type=PrincipalType.OPERATOR.value,
            proposed_by_id=proposed_by_id,
            purpose="API 4E payout",
            created_at=now,
            updated_at=now,
        )
        session.add(payment)
        session.flush()
        gw_audit = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type=event_type,
                outcome=outcome,
                actor_type=PrincipalType.SYSTEM.value,
                actor_id="bank-gateway",
                account_id=account_id,
                payment_id=payment.id,
                details={
                    "policy_config_version": cfg.config_version,
                    "policy_config_hash": cfg.compute_hash(),
                    "reason_codes": (
                        ["GATEWAY_REVIEW_REQUIRED"]
                        if status == PaymentStatus.PENDING_REVIEW
                        else ["GATEWAY_ALLOW"]
                    ),
                },
            ),
        )
        payment.gateway_decision_audit_id = gw_audit.id
        session.add(
            PaymentReservation(
                payment_id=payment.id,
                source_account_id=account_id,
                amount_minor=150_000,
                currency="INR",
                status=PaymentReservationStatus.ACTIVE.value,
                created_at=now,
                released_at=None,
            )
        )
        session.commit()
        return payment.id, raw_bank_account


def _approve_and_clear_gate_b(
    client: TestClient,
    payment_id: uuid.UUID,
) -> tuple[str, str]:
    appr = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        headers=_auth("appr_a"),
        json={},
    )
    assert appr.status_code == 201
    payload_hash = appr.json()["approval"]["payload_hash"]

    gb = client.post(
        f"/api/v1/payments/{payment_id}/review",
        headers=_auth("appr_r"),
        json={
            "decision": "cleared",
            "decision_reason": "API 4E Gate B clear",
            "expected_payload_hash": payload_hash,
        },
    )
    assert gb.status_code == 201
    return appr.json()["approval"]["id"], gb.json()["review_clearance"]["id"]


def test_execution_route_permission_matrix(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID],
) -> None:
    app, _client, _sf, _acct_id = api_env
    assert_app_route_permission_matrix(app)


def test_execute_api_happy_path_replay_and_conflicts(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID],
) -> None:
    _app, client, sf, account_id = api_env
    p1, raw_bank_1 = _seed_api_payment(sf, account_id)
    p2, _raw_bank_2 = _seed_api_payment(sf, account_id)
    _approve_and_clear_gate_b(client, p1)
    _approve_and_clear_gate_b(client, p2)

    # First execution -> 201 Created.
    res1 = client.post(
        f"/api/v1/payments/{p1}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4e-idem-1"},
    )
    assert res1.status_code == 201
    body1 = res1.json()
    assert body1["replayed"] is False
    assert body1["payment_status"] == "executed"
    assert body1["invoice_status"] == "paid"
    assert body1["approval_status"] == "consumed"
    assert body1["review_clearance_status"] == "consumed"
    assert body1["execution"]["status"] == "succeeded"
    assert _SECRET_HEX not in res1.text
    assert raw_bank_1 not in res1.text

    # Idempotent replay -> 200 OK with identical transaction_id.
    res_replay = client.post(
        f"/api/v1/payments/{p1}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4e-idem-1"},
    )
    assert res_replay.status_code == 200
    body_r = res_replay.json()
    assert body_r["replayed"] is True
    assert body_r["transaction_id"] == body1["transaction_id"]

    # Different key on executed payment -> 409 Conflict.
    res_diff = client.post(
        f"/api/v1/payments/{p1}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4e-idem-other"},
    )
    assert res_diff.status_code == 409

    # Same key reused across different payment -> 409 Conflict.
    res_reuse = client.post(
        f"/api/v1/payments/{p2}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4e-idem-1"},
    )
    assert res_reuse.status_code == 409

    with sf() as session:
        assert len(
            list(
                session.scalars(
                    select(Transaction).where(
                        Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                    )
                ).all()
            )
        ) == 1
        assert len(
            list(
                session.scalars(
                    select(LedgerEntry).where(
                        LedgerEntry.transaction_id == uuid.UUID(body1["transaction_id"])
                    )
                ).all()
            )
        ) == 2
        assert AuditService.verify_chain(session).is_valid is True


def test_execute_api_auth_scope_spoofing_sod_and_invalid_states(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _app, client, sf, account_id = api_env
    payment_id, _raw_bank = _seed_api_payment(sf, account_id)

    # Unauthenticated -> 401.
    assert client.post(
        f"/api/v1/payments/{payment_id}/execute",
        json={"execution_idempotency_key": "unauth-1"},
    ).status_code == 401

    # Wrong roles -> 403.
    for role in ("agent", "appr_a", "appr_r", "eval"):
        resp = client.post(
            f"/api/v1/payments/{payment_id}/execute",
            headers=_auth(role),
            json={"execution_idempotency_key": f"bad-role-{role}"},
        )
        assert resp.status_code == 403

    # Unscoped operator -> non-enumerating 404.
    assert client.post(
        f"/api/v1/payments/{payment_id}/execute",
        headers=_auth("op_unscoped"),
        json={"execution_idempotency_key": "nosc-1"},
    ).status_code == 404

    # Extra spoofed fields rejected -> 422.
    for extra_key, extra_val in (
        ("executor_id", "admin-4e"),
        ("approval_id", str(uuid.uuid4())),
        ("review_clearance_id", str(uuid.uuid4())),
        ("execution_fingerprint", "a" * 64),
        ("destination_account_id", str(uuid.uuid4())),
        ("amount_minor", 1),
        ("currency", "USD"),
        ("status", "executed"),
    ):
        resp = client.post(
            f"/api/v1/payments/{payment_id}/execute",
            headers=_auth("op_exec"),
            json={"execution_idempotency_key": "spoof-1", extra_key: extra_val},
        )
        assert resp.status_code == 422

    # Unapproved payment -> 409.
    assert client.post(
        f"/api/v1/payments/{payment_id}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "unapproved-1"},
    ).status_code == 409

    # Approved without Gate B -> 409.
    appr = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        headers=_auth("appr_a"),
        json={},
    )
    assert appr.status_code == 201
    assert client.post(
        f"/api/v1/payments/{payment_id}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "no-gb-1"},
    ).status_code == 409

    # Clear Gate B, then verify proposer self-execution -> 403 (SoD).
    payload_hash = appr.json()["approval"]["payload_hash"]
    gb = client.post(
        f"/api/v1/payments/{payment_id}/review",
        headers=_auth("appr_r"),
        json={
            "decision": "cleared",
            "decision_reason": "Clear for SoD test",
            "expected_payload_hash": payload_hash,
        },
    )
    assert gb.status_code == 201
    sod_resp = client.post(
        f"/api/v1/payments/{payment_id}/execute",
        headers=_auth("op_prop"),
        json={"execution_idempotency_key": "sod-prop-1"},
    )
    assert sod_resp.status_code == 403

    # Expired Gate B clearance -> 409.
    future = clock.utc_now() + timedelta(seconds=1200)
    monkeypatch.setattr(clock, "utc_now", lambda: future.replace(tzinfo=timezone.utc))
    try:
        exp_resp = client.post(
            f"/api/v1/payments/{payment_id}/execute",
            headers=_auth("op_exec"),
            json={"execution_idempotency_key": "expired-1"},
        )
        assert exp_resp.status_code == 409
    finally:
        monkeypatch.undo()

    # Error responses never leak secrets or SQL internals.
    assert _SECRET_HEX not in exp_resp.text
    assert "SELECT" not in exp_resp.text


def test_execute_api_missing_keyring_returns_503_and_health_stays_200() -> None:
    app, sf, account_id, engine = _create_seeded_env(with_key=False)
    try:
        payment_id, _raw_bank = _seed_api_payment(sf, account_id)
        # Seed minimal approved state directly to hit keyring check on /execute.
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            # Re-attach a temporary keyring solely to approve & clear Gate B, then remove it.
            app.state.approval_keyring = _keyring()
            _approve_and_clear_gate_b(client, payment_id)
            app.state.approval_keyring = None

            resp = client.post(
                f"/api/v1/payments/{payment_id}/execute",
                headers=_auth("op_exec"),
                json={"execution_idempotency_key": "nokey-exec-1"},
            )
            assert resp.status_code == 503
            assert _SECRET_HEX not in resp.text
            assert client.get("/health").status_code == 200
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
