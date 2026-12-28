"""API integration tests for Stage 4D Gate B pre-execution review endpoints."""

from collections.abc import Generator
from datetime import timedelta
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
from app.models import Account, AuditEvent, Beneficiary, Invoice, Payment, PaymentReservation
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    NormalBalance,
    PaymentReservationStatus,
    PaymentStatus,
    SigningAlgorithm,
    SigningKeyStatus,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.audit import AuditEventCreate
from app.services.audit_service import AuditService
from tests.api.test_route_permission_matrix import assert_app_route_permission_matrix

# Test-only bearer tokens and HMAC secret.
_SECRET_HEX = "ee" * 32
_TOKENS = {
    "agent": "api4d-agent-token-0123456789abcdef",
    "op": "api4d-operator-token-0123456789abc",
    "appr_ga": "api4d-appr-ga-token-0123456789abcd",
    "appr_bob": "api4d-appr-bob-token-0123456789abc",
    "appr_dave": "api4d-appr-dave-token-0123456789ab",
    "admin": "api4d-admin-token-0123456789abcdef",
    "eval": "api4d-eval-ro-token-0123456789abcd",
}


def _auth(name: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKENS[name]}"}


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="api4d-policy-v1",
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
                key_id="api4d-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="api4d-k1",
    )


def _settings(*, with_key: bool = True) -> Settings:
    principals = (
        AuthPrincipalConfig(
            principal_id="agent-1",
            principal_type=PrincipalType.AGENT_SERVICE.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["agent"])),),
        ),
        AuthPrincipalConfig(
            principal_id="op-1",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-ga",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_ga"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-bob",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_bob"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-dave",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_dave"])),),
        ),
        AuthPrincipalConfig(
            principal_id="admin-1",
            principal_type=PrincipalType.ADMIN.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["admin"])),),
        ),
        AuthPrincipalConfig(
            principal_id="eval-1",
            principal_type=PrincipalType.EVALUATOR_READONLY.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["eval"])),),
        ),
    )
    keys = (
        (
            ApprovalSigningKeyConfig(
                key_id="api4d-k1",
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
        approval_signing_active_key_id="api4d-k1" if with_key else None,
        approval_signing_keys=keys,
        _env_file=None,
    )


@pytest.fixture
def api_env() -> Generator[tuple[FastAPI, TestClient, sessionmaker[Session]], None, None]:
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
    app = create_app(
        settings=_settings(with_key=True),
        policy_config=_policy_config(),
        approval_keyring=_keyring(),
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
    try:
        with TestClient(app) as client:
            yield app, client, sf
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _seed_api_payment(
    sf: sessionmaker[Session],
    *,
    status: PaymentStatus = PaymentStatus.GATEWAY_APPROVED,
    event_type: str = "gateway.payment.allowed",
    outcome: AuditOutcome = AuditOutcome.ALLOWED,
) -> tuple[uuid.UUID, Beneficiary]:
    now = clock.utc_now()
    policy_cfg = _policy_config()
    with sf() as session:
        account = Account(
            account_number=f"OP4D-{uuid.uuid4().hex[:8]}",
            owner_name="API 4D Ops",
            account_type=AccountType.OPERATING.value,
            normal_balance=NormalBalance.CREDIT.value,
            currency="INR",
            balance_minor=2_000_000,
            status=AccountStatus.ACTIVE.value,
            created_at=now,
            updated_at=now,
        )
        suffix = uuid.uuid4().hex[:8]
        beneficiary = Beneficiary(
            beneficiary_code=f"BEN4D-{suffix}",
            legal_name="API 4D Vendor Pvt Ltd",
            display_name="API 4D Vendor",
            bank_name="Synthetic Bank",
            bank_account_number=f"5544{suffix}",
            routing_code=f"SYNB{suffix[:7].upper()}",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=True,
            allowlisted_at=now - timedelta(days=5),
            created_by="admin-1",
            created_at=now - timedelta(days=5),
            updated_at=now - timedelta(days=5),
        )
        invoice = Invoice(
            invoice_number=f"INV4D-{uuid.uuid4().hex[:8]}",
            beneficiary_id=beneficiary.id,
            amount_minor=150_000,
            currency="INR",
            issued_date=now.date() - timedelta(days=3),
            due_date=now.date() + timedelta(days=7),
            status=InvoiceStatus.OPEN.value,
            description="API 4D invoice",
            created_by="admin-1",
            created_at=now,
            updated_at=now,
        )
        session.add_all([account, beneficiary, invoice])
        session.flush()
        payment = Payment(
            payment_reference=f"PAY4D-{uuid.uuid4().hex[:8]}",
            idempotency_key=f"idem4d-{uuid.uuid4().hex[:10]}",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=150_000,
            currency="INR",
            status=status.value,
            proposed_by_type=PrincipalType.OPERATOR.value,
            proposed_by_id="op-1",
            purpose="API 4D payout",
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
                account_id=account.id,
                payment_id=payment.id,
                details={
                    "policy_config_version": policy_cfg.config_version,
                    "policy_config_hash": policy_cfg.compute_hash(),
                    "reason_codes": ["GATEWAY_ALLOW"],
                },
            ),
        )
        payment.gateway_decision_audit_id = gw_audit.id
        session.add(
            PaymentReservation(
                payment_id=payment.id,
                source_account_id=account.id,
                amount_minor=150_000,
                currency="INR",
                status=PaymentReservationStatus.ACTIVE.value,
                created_at=now,
                released_at=None,
            )
        )
        session.commit()
        return payment.id, beneficiary


def test_gate_b_route_registration_and_permission_matrix(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
) -> None:
    app, _, _ = api_env
    assert_app_route_permission_matrix(app)


def test_gate_b_api_clearance_and_duplicate_conflict(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
) -> None:
    _, client, sf = api_env
    payment_id, beneficiary = _seed_api_payment(sf)

    appr = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert appr.status_code == 201
    approval_payload_hash = appr.json()["approval"]["payload_hash"]

    # Retrieve masked Gate B review package as independent reviewer.
    pkg_res = client.get(
        f"/api/v1/payments/{payment_id}/review-package",
        headers=_auth("appr_dave"),
    )
    assert pkg_res.status_code == 200
    pkg = pkg_res.json()
    assert pkg["review_phase"] == "pre_execution_review"
    assert pkg["bound_payload_hash"] == approval_payload_hash
    assert pkg["approval"]["signature_verification_status"] == "valid"
    assert pkg["sod_eligibility"]["is_eligible"] is True
    assert "signature" not in pkg["approval"]
    assert _SECRET_HEX not in pkg_res.text
    assert beneficiary.bank_account_number not in pkg_res.text
    assert beneficiary.routing_code not in pkg_res.text

    # Approver sees sod_eligibility.is_eligible = False on own approval.
    self_pkg = client.get(
        f"/api/v1/payments/{payment_id}/review-package",
        headers=_auth("appr_bob"),
    )
    assert self_pkg.status_code == 200
    assert self_pkg.json()["sod_eligibility"]["is_eligible"] is False
    assert self_pkg.json()["sod_eligibility"]["violated_rule_code"] == "SOD_APPROVER_SELF_REVIEW"

    # Approver cannot self-clear at Gate B (403).
    self_clear = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "cleared",
            "decision_reason": "Self review attempt",
            "expected_payload_hash": approval_payload_hash,
        },
        headers=_auth("appr_bob"),
    )
    assert self_clear.status_code == 403

    # Independent reviewer clears Gate B.
    clear_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "cleared",
            "decision_reason": "Verified payment and approval independently",
            "expected_payload_hash": approval_payload_hash,
        },
        headers=_auth("appr_dave"),
    )
    assert clear_res.status_code == 201
    body = clear_res.json()
    assert body["payment_status"] == "approved"
    assert body["approval_status"] == "active"
    assert body["approval_revoked"] is False
    assert body["reservation_released"] is False
    assert body["review_clearance"]["review_phase"] == "pre_execution_review"
    assert body["review_clearance"]["status"] == "cleared"
    assert body["review_clearance"]["reviewer_id"] == "appr-dave"
    assert _SECRET_HEX not in clear_res.text

    # Repeated clearance while active returns 409 Conflict.
    dup_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "cleared",
            "decision_reason": "Duplicate Gate B clear",
            "expected_payload_hash": approval_payload_hash,
        },
        headers=_auth("appr_dave"),
    )
    assert dup_res.status_code == 409


def test_gate_b_api_rejection_and_repeated_terminal_decision(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
) -> None:
    _, client, sf = api_env
    payment_id, _ = _seed_api_payment(sf)
    appr = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert appr.status_code == 201

    rej_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "rejected",
            "decision_reason": "Gate B rejected due to unconfirmed invoice",
        },
        headers=_auth("appr_dave"),
    )
    assert rej_res.status_code == 201
    body = rej_res.json()
    assert body["payment_status"] == "rejected"
    assert body["approval_status"] == "revoked"
    assert body["approval_revoked"] is True
    assert body["reservation_released"] is True
    assert body["review_clearance"]["status"] == "rejected"

    # Repeated review on rejected payment returns 409.
    repeat = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "rejected",
            "decision_reason": "Repeat rejection",
        },
        headers=_auth("appr_dave"),
    )
    assert repeat.status_code == 409


def test_gate_b_api_blocks_spoofing_unauth_agent_and_non_approvers(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
) -> None:
    _, client, sf = api_env
    payment_id, _ = _seed_api_payment(sf)
    appr = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert appr.status_code == 201
    payload_hash = appr.json()["approval"]["payload_hash"]

    # Unauthenticated -> 401.
    assert client.get(f"/api/v1/payments/{payment_id}/review-package").status_code == 401
    assert (
        client.post(
            f"/api/v1/payments/{payment_id}/review",
            json={
                "decision": "cleared",
                "decision_reason": "No auth",
                "expected_payload_hash": payload_hash,
            },
        ).status_code
        == 401
    )

    # Agent, operator, admin, evaluator -> 403.
    for role in ("agent", "op", "admin", "eval"):
        assert (
            client.get(
                f"/api/v1/payments/{payment_id}/review-package",
                headers=_auth(role),
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/payments/{payment_id}/review",
                json={
                    "decision": "cleared",
                    "decision_reason": "Unauthorized role",
                    "expected_payload_hash": payload_hash,
                },
                headers=_auth(role),
            ).status_code
            == 403
        )

    # Spoofed trusted/identity fields rejected with 422.
    spoof_payloads = [
        {"reviewer_id": "appr-fake"},
        {"reviewer_type": "approver"},
        {"amount_minor": 1},
        {"currency": "INR"},
        {"payment_status": "approved"},
        {"approval_status": "active"},
        {"approval_signature": "f" * 64},
        {"approver_id": "appr-other"},
        {"proposed_by_id": "op-other"},
        {"reviewed_at": "2026-12-28T00:00:00Z"},
        {"expires_at": "2099-01-01T00:00:00Z"},
    ]
    for extra in spoof_payloads:
        res = client.post(
            f"/api/v1/payments/{payment_id}/review",
            json={
                "decision": "cleared",
                "decision_reason": "Attempt spoof",
                "expected_payload_hash": payload_hash,
                **extra,
            },
            headers=_auth("appr_dave"),
        )
        assert res.status_code == 422, f"Expected 422 for spoof field {extra}"

    # Missing expected_payload_hash on clear returns 422.
    missing_hash = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={"decision": "cleared", "decision_reason": "Missing hash"},
        headers=_auth("appr_dave"),
    )
    assert missing_hash.status_code == 422


def test_gate_b_api_invalid_state_and_missing_keyring_behavior(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session]],
) -> None:
    _, client, sf = api_env
    gw_payment_id, _ = _seed_api_payment(sf, status=PaymentStatus.GATEWAY_APPROVED)
    assert (
        client.get(
            f"/api/v1/payments/{gw_payment_id}/review-package",
            headers=_auth("appr_dave"),
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/api/v1/payments/{gw_payment_id}/review",
            json={"decision": "rejected", "decision_reason": "Wrong state"},
            headers=_auth("appr_dave"),
        ).status_code
        == 409
    )

    # Approve with keyring present, then serve without keyring -> 503 on clear.
    approved_payment_id, _ = _seed_api_payment(sf)
    appr = client.post(
        f"/api/v1/payments/{approved_payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert appr.status_code == 201
    payload_hash = appr.json()["approval"]["payload_hash"]

    app_no_key = create_app(
        settings=_settings(with_key=False),
        policy_config=_policy_config(),
        approval_keyring=None,
    )

    def _override_get_db() -> Generator[Session, None, None]:
        session = sf()
        try:
            yield session
        finally:
            session.close()

    app_no_key.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app_no_key) as client_no_key:
            assert client_no_key.get("/health").status_code == 200
            pkg = client_no_key.get(
                f"/api/v1/payments/{approved_payment_id}/review-package",
                headers=_auth("appr_dave"),
            )
            assert pkg.status_code == 200
            assert pkg.json()["approval"]["signature_verification_status"] == "key_unavailable"
            clear = client_no_key.post(
                f"/api/v1/payments/{approved_payment_id}/review",
                json={
                    "decision": "cleared",
                    "decision_reason": "Missing keyring",
                    "expected_payload_hash": payload_hash,
                },
                headers=_auth("appr_dave"),
            )
            assert clear.status_code == 503
    finally:
        app_no_key.dependency_overrides.clear()
