"""API integration tests for Stage 4C approval and Gate A review endpoints."""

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
from app.services.audit_service import AuditService
from app.schemas.audit import AuditEventCreate

# Test-only bearer tokens and HMAC secret.
_SECRET_HEX = "cc" * 32
_TOKENS = {
    "agent": "api4c-agent-token-0123456789abcdef",
    "op": "api4c-operator-token-0123456789abc",
    "appr_ga": "api4c-appr-ga-token-0123456789abcd",
    "appr_bob": "api4c-appr-bob-token-0123456789abc",
    "appr_peer": "api4c-appr-peer-token-0123456789ab",
    "appr_same_op": "api4c-appr-same-op-token-012345678",
    "admin": "api4c-admin-token-0123456789abcdef",
    "eval": "api4c-eval-ro-token-0123456789abcd",
}


def _auth(name: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKENS[name]}"}


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="api4c-policy-v1",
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
                key_id="api4c-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="api4c-k1",
    )


def _settings(with_key: bool = True) -> Settings:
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
            principal_id="appr-peer",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_peer"])),),
        ),
        AuthPrincipalConfig(
            principal_id="shared-proposer",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_same_op"])),),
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
                key_id="api4c-k1",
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
        approval_signing_active_key_id="api4c-k1" if with_key else None,
        approval_signing_keys=keys,
        _env_file=None,
    )


@pytest.fixture
def api_env() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    app: FastAPI = create_app(
        settings=_settings(with_key=True),
        policy_config=_policy_config(),
        approval_keyring=_keyring(),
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

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield client, session_factory
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _seed_api_payment(
    session_factory: sessionmaker[Session],
    *,
    status: PaymentStatus = PaymentStatus.GATEWAY_APPROVED,
    event_type: str = "gateway.payment.allowed",
    outcome: AuditOutcome = AuditOutcome.ALLOWED,
    proposed_by_id: str = "op-1",
    proposed_by_type: str = PrincipalType.OPERATOR.value,
) -> tuple[uuid.UUID, Beneficiary]:
    now = clock.utc_now()
    policy_cfg = _policy_config()
    with session_factory() as session:
        account = Account(
            account_number=f"OP-{uuid.uuid4().hex[:8]}",
            owner_name="API Ops",
            account_type=AccountType.OPERATING.value,
            normal_balance=NormalBalance.CREDIT.value,
            currency="INR",
            balance_minor=2_000_000,
            status=AccountStatus.ACTIVE.value,
            created_at=now,
            updated_at=now,
        )
        beneficiary = Beneficiary(
            beneficiary_code=f"BEN-{uuid.uuid4().hex[:8]}",
            legal_name="API Vendor Pvt Ltd",
            display_name="API Vendor",
            bank_name="Synthetic Bank",
            bank_account_number="776655443322",
            routing_code="SYNB9990001",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=True,
            allowlisted_at=now - timedelta(days=5),
            created_by="admin-1",
            created_at=now - timedelta(days=5),
            updated_at=now - timedelta(days=5),
        )
        invoice = Invoice(
            invoice_number=f"INV-{uuid.uuid4().hex[:8]}",
            beneficiary_id=beneficiary.id,
            amount_minor=150_000,
            currency="INR",
            issued_date=now.date() - timedelta(days=3),
            due_date=now.date() + timedelta(days=7),
            status=InvoiceStatus.OPEN.value,
            description="API test invoice",
            created_by="admin-1",
            created_at=now,
            updated_at=now,
        )
        session.add_all([account, beneficiary, invoice])
        session.flush()
        payment = Payment(
            payment_reference=f"PAY-{uuid.uuid4().hex[:8]}",
            idempotency_key=f"idem-{uuid.uuid4().hex[:10]}",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=150_000,
            currency="INR",
            status=status.value,
            proposed_by_type=proposed_by_type,
            proposed_by_id=proposed_by_id,
            purpose="API test payout",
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
                    "reason_codes": ["GATEWAY_REVIEW_REQUIRED"]
                    if status == PaymentStatus.PENDING_REVIEW
                    else ["GATEWAY_ALLOW"],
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


def test_approve_get_and_revoke_lifecycle_without_secret_leakage(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, sf = api_env
    payment_id, beneficiary = _seed_api_payment(sf)

    # Approve via server-verified approver principal.
    approve_res = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert approve_res.status_code == 201
    body = approve_res.json()
    assert body["payment_status"] == "approved"
    approval_id = body["approval"]["id"]
    assert body["approval"]["approver_id"] == "appr-bob"
    assert body["approval"]["signature_verification_status"] == "valid"
    assert _SECRET_HEX not in approve_res.text
    assert "signature" not in body["approval"]
    assert beneficiary.bank_account_number not in approve_res.text
    assert beneficiary.routing_code not in approve_res.text

    # Retrieve approval status as read-only evaluator.
    get_res = client.get(f"/api/v1/approvals/{approval_id}", headers=_auth("eval"))
    assert get_res.status_code == 200
    assert get_res.json()["status"] == "active"
    assert get_res.json()["signature_verification_status"] == "valid"
    assert _SECRET_HEX not in get_res.text

    # Peer approver revokes approval.
    revoke_res = client.post(
        f"/api/v1/approvals/{approval_id}/revoke",
        json={"revocation_reason": "Peer controller stop"},
        headers=_auth("appr_peer"),
    )
    assert revoke_res.status_code == 200
    rev_body = revoke_res.json()
    assert rev_body["revocation_kind"] == "peer_approver"
    assert rev_body["payment_status"] == "cancelled"
    assert rev_body["approval"]["status"] == "revoked"
    assert rev_body["reservation_released"] is True


def test_identity_spoofing_and_unauthorized_agent_and_roles_blocked(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, sf = api_env
    payment_id, _ = _seed_api_payment(sf)

    # Extra/spoofed identity and crypto fields rejected with 422.
    spoof_res = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={"approver_id": "forged", "signature": "a" * 64, "key_id": "evil"},
        headers=_auth("appr_bob"),
    )
    assert spoof_res.status_code == 422

    # Unauthenticated returns 401.
    assert client.post(f"/api/v1/payments/{payment_id}/approve", json={}).status_code == 401

    # Agent, operator, admin, and evaluator are 403-denied on approve/reject/review.
    for role in ("agent", "op", "admin", "eval"):
        assert (
            client.post(
                f"/api/v1/payments/{payment_id}/approve",
                json={},
                headers=_auth(role),
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/payments/{payment_id}/reject",
                json={"rejection_reason": "Unauthorized"},
                headers=_auth(role),
            ).status_code
            == 403
        )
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
                json={"decision": "rejected", "decision_reason": "Unauthorized"},
                headers=_auth(role),
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/approvals/{uuid.uuid4()}/revoke",
                json={"revocation_reason": "Unauthorized"},
                headers=_auth(role),
            ).status_code
            == 403
        )


def test_gate_a_review_api_workflow_and_sod_enforcement(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, sf = api_env
    payment_id, beneficiary = _seed_api_payment(
        sf,
        status=PaymentStatus.PENDING_REVIEW,
        event_type="gateway.payment.review_required",
        outcome=AuditOutcome.INFO,
        proposed_by_id="shared-proposer",
        proposed_by_type=PrincipalType.OPERATOR.value,
    )

    # Spoofed reviewer_id rejected with 422.
    spoof_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "rejected",
            "decision_reason": "Attempt spoof",
            "reviewer_id": "appr-other",
        },
        headers=_auth("appr_ga"),
    )
    assert spoof_res.status_code == 422

    # Masked review package excludes raw bank account number & routing code.
    pkg_res = client.get(
        f"/api/v1/payments/{payment_id}/review-package",
        headers=_auth("appr_ga"),
    )
    assert pkg_res.status_code == 200
    pkg = pkg_res.json()
    assert pkg["review_phase"] == "gateway_exception_review"
    assert beneficiary.bank_account_number not in pkg_res.text
    assert beneficiary.routing_code not in pkg_res.text
    bound_hash = pkg["bound_payload_hash"]

    # Same actor as proposer receives 403 SoD violation.
    sod_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "cleared",
            "decision_reason": "Self review attempt",
            "expected_payload_hash": bound_hash,
        },
        headers=_auth("appr_same_op"),
    )
    assert sod_res.status_code == 403

    # Clear Gate A without echoing expected_payload_hash fails 422.
    missing_hash_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={"decision": "cleared", "decision_reason": "Missing hash"},
        headers=_auth("appr_ga"),
    )
    assert missing_hash_res.status_code == 422

    # Independent Gate A clearance transitions to gateway_approved (NOT approved).
    clear_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "cleared",
            "decision_reason": "Cleared overdue exception",
            "expected_payload_hash": bound_hash,
        },
        headers=_auth("appr_ga"),
    )
    assert clear_res.status_code == 201
    assert clear_res.json()["payment_status"] == "gateway_approved"

    # Gate A reviewer cannot approve the same payment (403 GA != A).
    ga_approve_res = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_ga"),
    )
    assert ga_approve_res.status_code == 403

    # Separate approver succeeds.
    ok_approve_res = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert ok_approve_res.status_code == 201
    assert ok_approve_res.json()["payment_status"] == "approved"

    # Gate B review is mandatory for approved payments and requires a 3rd distinct approver (GA != A != R).
    gate_b_pkg_res = client.get(
        f"/api/v1/payments/{payment_id}/review-package",
        headers=_auth("appr_peer"),
    )
    assert gate_b_pkg_res.status_code == 200
    gate_b_pkg = gate_b_pkg_res.json()
    assert gate_b_pkg["review_phase"] == "pre_execution_review"
    assert gate_b_pkg["bound_payload_hash"] == ok_approve_res.json()["approval"]["payload_hash"]
    assert gate_b_pkg["approval"]["signature_verification_status"] == "valid"
    assert gate_b_pkg["gate_a_clearance"]["review_phase"] == "gateway_exception_review"
    assert gate_b_pkg["sod_eligibility"]["is_eligible"] is True
    assert beneficiary.bank_account_number not in gate_b_pkg_res.text
    assert beneficiary.routing_code not in gate_b_pkg_res.text

    gate_b_post_res = client.post(
        f"/api/v1/payments/{payment_id}/review",
        json={
            "decision": "cleared",
            "decision_reason": "Independent Gate B pre-execution clearance",
            "expected_payload_hash": gate_b_pkg["bound_payload_hash"],
        },
        headers=_auth("appr_peer"),
    )
    assert gate_b_post_res.status_code == 201
    gb_body = gate_b_post_res.json()
    assert gb_body["payment_status"] == "approved"
    assert gb_body["review_clearance"]["review_phase"] == "pre_execution_review"
    assert gb_body["review_clearance"]["status"] == "cleared"
    assert gb_body["approval_revoked"] is False
    assert gb_body["reservation_released"] is False


def test_admin_emergency_revocation_via_cancel_endpoint(
    api_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, sf = api_env
    payment_id, _ = _seed_api_payment(sf)
    approve_res = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        json={},
        headers=_auth("appr_bob"),
    )
    assert approve_res.status_code == 201

    # Admin is 403 on /approvals/{id}/revoke (must use /cancel).
    approval_id = approve_res.json()["approval"]["id"]
    assert (
        client.post(
            f"/api/v1/approvals/{approval_id}/revoke",
            json={"revocation_reason": "Wrong endpoint"},
            headers=_auth("admin"),
        ).status_code
        == 403
    )

    # Admin emergency cancel requires non-empty reason (422 if blank).
    assert (
        client.post(
            f"/api/v1/payments/{payment_id}/cancel",
            json={"cancellation_reason": "   "},
            headers=_auth("admin"),
        ).status_code
        == 422
    )

    cancel_res = client.post(
        f"/api/v1/payments/{payment_id}/cancel",
        json={"cancellation_reason": "Emergency incident hold"},
        headers=_auth("admin"),
    )
    assert cancel_res.status_code == 200
    assert cancel_res.json()["status"] == "cancelled"

    with sf() as session:
        em_audit = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == payment_id,
                AuditEvent.event_type == "payment.approval.emergency_revoked",
            )
        )
        assert em_audit is not None
        assert em_audit.details["revocation_kind"] == "admin_emergency"


def test_missing_keyring_returns_503_while_health_stays_200() -> None:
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

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            payment_id, _ = _seed_api_payment(sf)
            res = client.post(
                f"/api/v1/payments/{payment_id}/approve",
                json={},
                headers=_auth("appr_bob"),
            )
            assert res.status_code == 503
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
