"""API regression tests for Stage 4 Hardening Phase H1 (execution security)."""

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
from app.models import (
    Account,
    Approval,
    Beneficiary,
    Invoice,
    Payment,
    PaymentExecution,
    PaymentReservation,
    ReviewClearance,
    Transaction,
)
from app.models.enums import (
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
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

_SECRET_HEX = "bb" * 32
_TOKENS = {
    "op_prop": "apih1-op-prop-token-0123456789abcd",
    "op_exec": "apih1-op-exec-token-0123456789abcd",
    "appr_a": "apih1-appr-a-token-0123456789abcde",
    "appr_r": "apih1-appr-r-token-0123456789abcde",
}


def _hdr(name: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKENS[name]}"}


def _policy_config(**overrides: Any) -> PolicyConfiguration:
    base: dict[str, Any] = {
        "config_version": "apih1-policy-v1",
        "currency": "INR",
        "overdue_invoice_verdict": PolicyVerdict.REVIEW,
        "beneficiary_cooling_off_seconds": 0,
        "cooling_off_violation_verdict": PolicyVerdict.DENY,
        "single_payment_limit_minor": 500_000,
        "single_payment_review_enabled": False,
        "single_payment_review_threshold_minor": None,
        "period_spend_limit_minor": 2_000_000,
        "spend_window_seconds": 86400,
        "min_account_balance_minor": 0,
        "velocity_max_count": 10,
        "velocity_window_seconds": 3600,
        "velocity_violation_verdict": PolicyVerdict.DENY,
        "cross_invoice_duplicate_check_enabled": False,
        "duplicate_heuristic_window_seconds": None,
    }
    base.update(overrides)
    return PolicyConfiguration(**base)


def _keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="apih1-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="apih1-k1",
    )


@pytest.fixture
def h1_api_env() -> Generator[tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID, str], None, None]:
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
    opening_key = f"apih1-fund-{uuid.uuid4().hex[:8]}"
    with sf() as session:
        seed_actor = ActorContext.system(actor_id="bank-seeder")
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="API H1 Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
        op_acct = AccountService.create_account(
            session,
            AccountCreate(
                account_number=f"OPH1-{uuid.uuid4().hex[:8]}",
                owner_name="API H1 Ops",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            seed_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=opening_key,
                source_account_id=clearing.id,
                destination_account_id=op_acct.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=1_500_000,
                currency="INR",
            ),
            seed_actor,
        )
        acct_id = op_acct.id

    settings = Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="op-prop-h1",
                principal_type=PrincipalType.OPERATOR.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_prop"])),),
                authorized_account_ids=(acct_id,),
            ),
            AuthPrincipalConfig(
                principal_id="op-exec-h1",
                principal_type=PrincipalType.OPERATOR.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_exec"])),),
                authorized_account_ids=(acct_id,),
            ),
            AuthPrincipalConfig(
                principal_id="appr-a-h1",
                principal_type=PrincipalType.APPROVER.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_a"])),),
            ),
            AuthPrincipalConfig(
                principal_id="appr-r-h1",
                principal_type=PrincipalType.APPROVER.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_r"])),),
            ),
        ),
        approval_ttl_seconds=900,
        review_ttl_seconds=900,
        _env_file=None,
    )
    app = create_app(settings=settings, policy_config=_policy_config(), approval_keyring=_keyring())

    def _override_get_db() -> Generator[Session, None, None]:
        with sf() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield app, client, sf, acct_id, opening_key
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _seed_and_clear_payment(
    client: TestClient,
    sf: sessionmaker[Session],
    acct_id: uuid.UUID,
    cfg: PolicyConfiguration,
    *,
    amount_minor: int = 250_000,
) -> uuid.UUID:
    with sf() as session:
        now = clock.utc_now()
        suffix = uuid.uuid4().hex[:8]
        ben = Beneficiary(
            beneficiary_code=f"BEN-AH1-{suffix}",
            legal_name="AH1 Vendor Pvt Ltd",
            display_name="AH1 Vendor",
            bank_name="Synthetic Bank",
            bank_account_number=f"4433{suffix}",
            routing_code=f"SYA1{suffix[:7].upper()}",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=True,
            allowlisted_at=now - timedelta(days=2),
            created_by="admin-seed",
            created_at=now - timedelta(days=2),
            updated_at=now - timedelta(days=2),
        )
        inv = Invoice(
            invoice_number=f"INV-AH1-{suffix}",
            beneficiary_id=ben.id,
            amount_minor=amount_minor,
            currency="INR",
            issued_date=now.date() - timedelta(days=2),
            due_date=now.date() + timedelta(days=10),
            status=InvoiceStatus.OPEN.value,
            description="AH1 invoice",
            created_by="admin-seed",
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        )
        session.add_all([ben, inv])
        session.flush()
        pay = Payment(
            payment_reference=f"PAY-AH1-{suffix}",
            idempotency_key=f"idem-ah1-{suffix}",
            invoice_id=inv.id,
            beneficiary_id=ben.id,
            source_account_id=acct_id,
            amount_minor=amount_minor,
            currency="INR",
            status=PaymentStatus.PROPOSED.value,
            proposed_by_type=PrincipalType.OPERATOR.value,
            proposed_by_id="op-prop-h1",
            purpose="AH1 payout",
            created_at=now,
            updated_at=now,
        )
        session.add(pay)
        session.flush()
        gw = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="gateway.payment.allowed",
                outcome=AuditOutcome.ALLOWED,
                actor_type=PrincipalType.SYSTEM.value,
                actor_id="bank-gateway",
                account_id=acct_id,
                payment_id=pay.id,
                details={
                    "policy_config_version": cfg.config_version,
                    "policy_config_hash": cfg.compute_hash(),
                    "execution_policy_hash": cfg.compute_execution_policy_hash(),
                    "reason_codes": ["GATEWAY_ALLOW"],
                },
            ),
        )
        pay.status = PaymentStatus.GATEWAY_APPROVED.value
        pay.gateway_decision_audit_id = gw.id
        session.add(
            PaymentReservation(
                payment_id=pay.id,
                source_account_id=acct_id,
                amount_minor=amount_minor,
                currency="INR",
                status=PaymentReservationStatus.ACTIVE.value,
                created_at=now,
            )
        )
        session.commit()
        pay_id = pay.id

    appr = client.post(
        f"/api/v1/payments/{pay_id}/approve",
        headers=_hdr("appr_a"),
        json={},
    )
    assert appr.status_code == 201
    gb = client.post(
        f"/api/v1/payments/{pay_id}/review",
        headers=_hdr("appr_r"),
        json={
            "decision": "cleared",
            "decision_reason": "AH1 Gate B cleared",
            "expected_payload_hash": appr.json()["approval"]["payload_hash"],
        },
    )
    assert gb.status_code == 201
    return pay_id


def test_h1_api_missing_policy_503_limit_change_409_irrelevant_change_201_and_collision_409(
    h1_api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID, str],
) -> None:
    app, client, sf, acct_id, opening_key = h1_api_env
    base_cfg = _policy_config()
    pay_id = _seed_and_clear_payment(client, sf, acct_id, base_cfg)

    # 1. Missing policy configuration -> 503, approval & reservation preserved.
    app.state.policy_config = None
    app.state.policy_config_status = "missing"
    r_miss = client.post(
        f"/api/v1/payments/{pay_id}/execute",
        headers=_hdr("op_exec"),
        json={"execution_idempotency_key": "ah1-miss-1"},
    )
    assert r_miss.status_code == 503

    # 2. Invalid policy configuration -> 503.
    app.state.policy_config = base_cfg
    app.state.policy_config_status = "invalid"
    r_inv = client.post(
        f"/api/v1/payments/{pay_id}/execute",
        headers=_hdr("op_exec"),
        json={"execution_idempotency_key": "ah1-inv-1"},
    )
    assert r_inv.status_code == 503

    # 3. Lowered single-payment limit -> 409, zero posting.
    app.state.policy_config = _policy_config(single_payment_limit_minor=200_000)
    app.state.policy_config_status = "configured"
    r_low = client.post(
        f"/api/v1/payments/{pay_id}/execute",
        headers=_hdr("op_exec"),
        json={"execution_idempotency_key": "ah1-low-1"},
    )
    assert r_low.status_code == 409

    # 4. Idempotency-key collision with existing opening_balance tx -> 409, zero PaymentExecution!
    app.state.policy_config = base_cfg
    app.state.policy_config_status = "configured"
    r_col = client.post(
        f"/api/v1/payments/{pay_id}/execute",
        headers=_hdr("op_exec"),
        json={"execution_idempotency_key": opening_key},
    )
    assert r_col.status_code == 409

    with sf() as session:
        assert session.get(Payment, pay_id).status == PaymentStatus.APPROVED.value  # type: ignore[union-attr]
        assert (
            session.scalar(
                select(Approval.status).where(Approval.payment_id == pay_id)
            )
            == ApprovalStatus.ACTIVE.value
        )
        assert (
            session.scalar(
                select(ReviewClearance.status).where(ReviewClearance.payment_id == pay_id)
            )
            == ReviewClearanceStatus.CLEARED.value
        )
        assert (
            session.scalar(
                select(PaymentReservation.status).where(PaymentReservation.payment_id == pay_id)
            )
            == PaymentReservationStatus.ACTIVE.value
        )
        assert (
            session.scalar(
                select(PaymentExecution.id).where(PaymentExecution.payment_id == pay_id)
            )
            is None
        )

    # 5. Irrelevant policy field changed -> execution STILL succeeds 201!
    app.state.policy_config = _policy_config(
        config_version="apih1-policy-v2-label",
        velocity_max_count=1,
        velocity_window_seconds=60,
        overdue_invoice_verdict=PolicyVerdict.DENY,
    )
    r_ok = client.post(
        f"/api/v1/payments/{pay_id}/execute",
        headers=_hdr("op_exec"),
        json={"execution_idempotency_key": "ah1-valid-exec"},
    )
    assert r_ok.status_code == 201
    assert r_ok.json()["payment_status"] == "executed"
    with sf() as session:
        assert (
            len(
                list(
                    session.scalars(
                        select(Transaction).where(
                            Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                        )
                    ).all()
                )
            )
            == 1
        )
