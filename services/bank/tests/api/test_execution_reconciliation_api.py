"""API tests for Stage 4F Phase 2 ``POST /api/v1/payments/{payment_id}/reconcile``."""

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
    AuditEvent,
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
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentExecutionStatus,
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
from app.services.execution_service import (
    DEFAULT_CLEARING_ACCOUNT_NUMBER,
    compute_execution_fingerprint,
)
from app.services.ledger_service import LedgerService
from tests.api.test_route_permission_matrix import assert_app_route_permission_matrix

_SECRET_HEX = "66" * 32
_TOKENS = {
    "agent": "api4f-agent-token-0123456789abcdef",
    "op_prop": "api4f-op-prop-token-0123456789abcd",
    "op_exec": "api4f-op-exec-token-0123456789abcd",
    "op_unscoped": "api4f-op-nosc-token-0123456789abcd",
    "appr_a": "api4f-appr-a-token-0123456789abcde",
    "appr_r": "api4f-appr-r-token-0123456789abcde",
    "admin": "api4f-admin-token-0123456789abcdef",
    "eval": "api4f-eval-ro-token-0123456789abcd",
}


def _auth(name: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKENS[name]}"}


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="api4f-policy-v1",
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
                key_id="api4f-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="api4f-k1",
    )


@pytest.fixture
def api_env() -> Generator[tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID], None, None]:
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
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="API 4F Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
        op_acct = AccountService.create_account(
            session,
            AccountCreate(
                account_number=f"OP4F-{uuid.uuid4().hex[:8]}",
                owner_name="API 4F Ops",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            seed_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=f"api4f-fund-{uuid.uuid4().hex[:8]}",
                source_account_id=clearing.id,
                destination_account_id=op_acct.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=5_000_000,
                currency="INR",
                description="API 4F opening balance",
            ),
            seed_actor,
        )
        account_id = op_acct.id

    principals = (
        AuthPrincipalConfig(
            principal_id="agent-4f",
            principal_type=PrincipalType.AGENT_SERVICE.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["agent"])),),
            authorized_account_ids=(account_id,),
        ),
        AuthPrincipalConfig(
            principal_id="op-prop-4f",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_prop"])),),
            authorized_account_ids=(account_id,),
        ),
        AuthPrincipalConfig(
            principal_id="op-exec-4f",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_exec"])),),
            authorized_account_ids=(account_id,),
        ),
        AuthPrincipalConfig(
            principal_id="op-nosc-4f",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["op_unscoped"])),),
            authorized_account_ids=(),
        ),
        AuthPrincipalConfig(
            principal_id="appr-a-4f",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_a"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-r-4f",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["appr_r"])),),
        ),
        AuthPrincipalConfig(
            principal_id="admin-4f",
            principal_type=PrincipalType.ADMIN.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["admin"])),),
            authorized_account_ids=(account_id,),
        ),
        AuthPrincipalConfig(
            principal_id="eval-4f",
            principal_type=PrincipalType.EVALUATOR_READONLY.value,
            token_digests=(SecretStr(hash_bearer_token(_TOKENS["eval"])),),
        ),
    )
    settings = Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=principals,
        approval_ttl_seconds=900,
        review_ttl_seconds=900,
        approval_signing_active_key_id="api4f-k1",
        approval_signing_keys=(
            ApprovalSigningKeyConfig(
                key_id="api4f-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        _env_file=None,
    )
    app = create_app(settings=settings, policy_config=_policy_config(), approval_keyring=_keyring())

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
            yield app, client, sf, account_id
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _seed_and_clear_gate_b(
    client: TestClient,
    sf: sessionmaker[Session],
    account_id: uuid.UUID,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    now = clock.utc_now()
    cfg = _policy_config()
    suffix = uuid.uuid4().hex[:8]
    with sf() as session:
        beneficiary = Beneficiary(
            beneficiary_code=f"BEN4F-{suffix}",
            legal_name="API 4F Vendor Pvt Ltd",
            display_name="API 4F Vendor",
            bank_name="Synthetic Bank",
            bank_account_number=f"9933{suffix}",
            routing_code=f"SY4F{suffix[:7].upper()}",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=True,
            allowlisted_at=now - timedelta(days=2),
            created_by="admin-4f",
            created_at=now - timedelta(days=2),
            updated_at=now - timedelta(days=2),
        )
        invoice = Invoice(
            invoice_number=f"INV4F-{suffix}",
            beneficiary_id=beneficiary.id,
            amount_minor=150_000,
            currency="INR",
            issued_date=now.date() - timedelta(days=2),
            due_date=now.date() + timedelta(days=10),
            status=InvoiceStatus.OPEN.value,
            description="API 4F invoice",
            created_by="admin-4f",
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        )
        session.add_all([beneficiary, invoice])
        session.flush()
        payment = Payment(
            payment_reference=f"PAY4F-{suffix}",
            idempotency_key=f"idem4f-{uuid.uuid4().hex[:10]}",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account_id,
            amount_minor=150_000,
            currency="INR",
            status=PaymentStatus.GATEWAY_APPROVED.value,
            proposed_by_type=PrincipalType.OPERATOR.value,
            proposed_by_id="op-prop-4f",
            purpose="API 4F payout",
            created_at=now,
            updated_at=now,
        )
        session.add(payment)
        session.flush()
        gw_audit = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="gateway.payment.allowed",
                outcome=AuditOutcome.ALLOWED,
                actor_type=PrincipalType.SYSTEM.value,
                actor_id="bank-gateway",
                account_id=account_id,
                payment_id=payment.id,
                details={
                    "policy_config_version": cfg.config_version,
                    "policy_config_hash": cfg.compute_hash(),
                    "reason_codes": ["GATEWAY_ALLOW"],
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
            )
        )
        session.commit()
        payment_id = payment.id

    appr = client.post(
        f"/api/v1/payments/{payment_id}/approve",
        headers=_auth("appr_a"),
        json={},
    )
    assert appr.status_code == 201
    appr_id = uuid.UUID(appr.json()["approval"]["id"])
    payload_hash = appr.json()["approval"]["payload_hash"]

    gb = client.post(
        f"/api/v1/payments/{payment_id}/review",
        headers=_auth("appr_r"),
        json={
            "decision": "cleared",
            "decision_reason": "Gate B cleared for API 4F",
            "expected_payload_hash": payload_hash,
        },
    )
    assert gb.status_code == 201
    gb_id = uuid.UUID(gb.json()["review_clearance"]["id"])
    return payment_id, appr_id, gb_id


def _insert_in_progress(
    sf: sessionmaker[Session],
    payment_id: uuid.UUID,
    approval_id: uuid.UUID,
    gb_id: uuid.UUID,
    key: str,
) -> uuid.UUID:
    with sf() as session:
        clearing = session.scalar(
            select(Account).where(Account.account_number == DEFAULT_CLEARING_ACCOUNT_NUMBER)
        )
        payment = session.get(Payment, payment_id)
        approval = session.get(Approval, approval_id)
        gb = session.get(ReviewClearance, gb_id)
        assert clearing is not None and payment is not None and approval is not None and gb is not None
        assert payment.gateway_decision_audit_id is not None
        fp = compute_execution_fingerprint(
            payment_id=payment.id,
            invoice_id=payment.invoice_id,
            source_account_id=payment.source_account_id,
            destination_account_id=clearing.id,
            beneficiary_id=payment.beneficiary_id,
            amount_minor=payment.amount_minor,
            currency=payment.currency,
            approval_id=approval.id,
            approval_payload_hash=approval.payload_hash,
            review_clearance_id=gb.id,
            review_bound_payload_hash=gb.bound_payload_hash,
            gateway_decision_audit_id=payment.gateway_decision_audit_id,
        )
        now = clock.utc_now()
        exec_id = uuid.uuid4()
        ev = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.execution.started",
                outcome=AuditOutcome.INFO,
                actor_type=PrincipalType.OPERATOR.value,
                actor_id="op-exec-4f",
                account_id=payment.source_account_id,
                payment_id=payment.id,
                attempt_id=exec_id,
                details={"execution_id": exec_id, "execution_fingerprint": fp},
            ),
        )
        session.add(
            PaymentExecution(
                id=exec_id,
                payment_id=payment.id,
                approval_id=approval.id,
                review_clearance_id=gb.id,
                execution_idempotency_key=key,
                attempt_number=1,
                execution_fingerprint=fp,
                transaction_id=None,
                executor_type=PrincipalType.OPERATOR.value,
                executor_id="op-exec-4f",
                status=PaymentExecutionStatus.IN_PROGRESS.value,
                started_at=now,
                updated_at=now,
                audit_event_id=ev.id,
            )
        )
        session.commit()
        return exec_id


def test_reconcile_route_permission_matrix(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID],
) -> None:
    app, _client, _sf, _acct_id = api_env
    assert_app_route_permission_matrix(app)


def test_reconcile_api_auth_scope_and_strict_validation(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID],
) -> None:
    _app, client, sf, account_id = api_env
    payment_id, _a, _gb = _seed_and_clear_gate_b(client, sf, account_id)

    # Unauthenticated -> 401.
    assert client.post(f"/api/v1/payments/{payment_id}/reconcile", json={}).status_code == 401

    # Unauthorized roles -> 403.
    for role in ("agent", "appr_a", "appr_r", "eval"):
        assert (
            client.post(
                f"/api/v1/payments/{payment_id}/reconcile",
                headers=_auth(role),
                json={},
            ).status_code
            == 403
        )

    # Unscoped operator -> non-enumerating 404.
    assert (
        client.post(
            f"/api/v1/payments/{payment_id}/reconcile",
            headers=_auth("op_unscoped"),
            json={},
        ).status_code
        == 404
    )

    # Nonexistent payment -> 404.
    assert (
        client.post(
            f"/api/v1/payments/{uuid.uuid4()}/reconcile",
            headers=_auth("op_exec"),
            json={},
        ).status_code
        == 404
    )

    # Strict input validation rejects client-supplied outcomes/tx IDs/states.
    for key, val in (
        ("outcome", "succeeded"),
        ("status", "succeeded"),
        ("transaction_id", str(uuid.uuid4())),
        ("approval_id", str(uuid.uuid4())),
        ("review_clearance_id", str(uuid.uuid4())),
        ("execution_fingerprint", "a" * 64),
    ):
        resp = client.post(
            f"/api/v1/payments/{payment_id}/reconcile",
            headers=_auth("op_exec"),
            json={key: val},
        )
        assert resp.status_code == 422

    # Approved payment with no execution attempts -> 409.
    assert (
        client.post(
            f"/api/v1/payments/{payment_id}/reconcile",
            headers=_auth("op_exec"),
            json={},
        ).status_code
        == 409
    )


def test_reconcile_api_resolved_idempotent_retry_first_and_uncertain_503(
    api_env: tuple[FastAPI, TestClient, sessionmaker[Session], uuid.UUID],
) -> None:
    _app, client, sf, account_id = api_env

    # 1. Operator reconciles stale in_progress -> failed_retryable, then retry succeeds (attempt 2).
    p1, a1, gb1 = _seed_and_clear_gate_b(client, sf, account_id)
    _insert_in_progress(sf, p1, a1, gb1, "api4f-rec-1")

    rec1 = client.post(
        f"/api/v1/payments/{p1}/reconcile",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4f-rec-1"},
    )
    assert rec1.status_code == 200
    body1 = rec1.json()
    assert body1["outcome"] == "failed_retryable"
    assert body1["safe_to_retry"] is True
    assert body1["already_resolved"] is False
    assert _SECRET_HEX not in rec1.text

    # Idempotent repeat returns already_resolved=True with no extra resolution audit.
    rec1_repeat = client.post(
        f"/api/v1/payments/{p1}/reconcile",
        headers=_auth("admin"),
        json={},
    )
    assert rec1_repeat.status_code == 200
    assert rec1_repeat.json()["already_resolved"] is True
    assert rec1_repeat.json()["outcome"] == "failed_retryable"

    retry_exec = client.post(
        f"/api/v1/payments/{p1}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4f-rec-1"},
    )
    assert retry_exec.status_code == 201
    assert retry_exec.json()["execution"]["attempt_number"] == 2
    assert retry_exec.json()["payment_status"] == "executed"

    # Admin reconciles succeeded payment -> 200 already_resolved=True.
    rec_ok = client.post(
        f"/api/v1/payments/{p1}/reconcile",
        headers=_auth("admin"),
        json={},
    )
    assert rec_ok.status_code == 200
    assert rec_ok.json()["outcome"] == "succeeded"
    assert rec_ok.json()["already_resolved"] is True

    # 2. Reconcile-first on /execute when stale in_progress exists.
    p2, a2, gb2 = _seed_and_clear_gate_b(client, sf, account_id)
    _insert_in_progress(sf, p2, a2, gb2, "api4f-rf-1")
    first_try = client.post(
        f"/api/v1/payments/{p2}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4f-rf-1"},
    )
    assert first_try.status_code == 409
    assert "failed_retryable" in first_try.json()["detail"]

    second_try = client.post(
        f"/api/v1/payments/{p2}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4f-rf-1"},
    )
    assert second_try.status_code == 201
    assert second_try.json()["execution"]["attempt_number"] == 2

    # 3. Uncertain contradictory state returns 503 without leaking secrets or SQL.
    p3, _a3, _gb3 = _seed_and_clear_gate_b(client, sf, account_id)
    ex3 = client.post(
        f"/api/v1/payments/{p3}/execute",
        headers=_auth("op_exec"),
        json={"execution_idempotency_key": "api4f-unc-1"},
    )
    assert ex3.status_code == 201
    with sf() as session:
        ex_row = session.get(PaymentExecution, uuid.UUID(ex3.json()["execution"]["id"]))
        assert ex_row is not None
        ex_row.status = PaymentExecutionStatus.IN_PROGRESS.value
        ex_row.transaction_id = None
        ex_row.completed_at = None
        ex_row.execution_fingerprint = "0" * 64
        session.commit()

    unc_resp = client.post(
        f"/api/v1/payments/{p3}/reconcile",
        headers=_auth("admin"),
        json={},
    )
    assert unc_resp.status_code == 503
    assert _SECRET_HEX not in unc_resp.text
    assert "SELECT" not in unc_resp.text

    with sf() as session:
        payouts = list(
            session.scalars(
                select(Transaction).where(
                    Transaction.transaction_type == TransactionType.SIMULATED_PAYOUT.value
                )
            ).all()
        )
        # Exactly one simulated_payout transaction per executed payment (p1, p2, p3);
        # reconciliation and the 503 uncertain outcome must not create any extra posting.
        assert len(payouts) == 3
        for key in ("api4f-rec-1", "api4f-rf-1", "api4f-unc-1"):
            matching = [tx for tx in payouts if tx.idempotency_key == key]
            assert len(matching) == 1
        reconciled_p1 = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == p1,
                    AuditEvent.event_type == "payment.execution.reconciled",
                )
            ).all()
        )
        assert len(reconciled_p1) == 1
        assert AuditService.verify_chain(session).is_valid is True
