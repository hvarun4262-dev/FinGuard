"""API and adversarial security tests for Stage 4F Phase 3 reversal endpoints."""

from collections.abc import Generator
from datetime import timedelta
from typing import Any
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import Principal, PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory, get_db
from app.main import create_app
from app.models import (
    Account,
    AuditEvent,
    Beneficiary,
    Invoice,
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
from app.schemas.approval import PaymentApproveRequest, PaymentReviewRequest
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.execution import PaymentExecuteRequest
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.execution_service import (
    DEFAULT_CLEARING_ACCOUNT_NUMBER,
    ExecutionService,
)
from app.services.ledger_service import LedgerService

_KEY_HEX = "77" * 32
_TOKENS: dict[str, str] = {
    "agent_service": "revapi-agent-token-0123456789abcdef",
    "operator_p": "revapi-op-p-token-0123456789abcdefg",
    "operator_e": "revapi-op-e-token-0123456789abcdefg",
    "approver_a": "revapi-appr-a-token-0123456789abcde",
    "approver_r": "revapi-appr-r-token-0123456789abcde",
    "admin_e": "revapi-admin-e-token-0123456789abcd",
    "admin_rev": "revapi-admin-rev-token-0123456789ab",
    "admin_oos": "revapi-admin-oos-token-0123456789ab",
    "evaluator": "revapi-eval-token-0123456789abcdefg",
}


def _hdr(name: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TOKENS[name]}"}


def _make_keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="revapi-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_KEY_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="revapi-k1",
    )


def _make_policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="revapi-policy-v1",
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


@pytest.fixture
def rev_api_env() -> Generator[tuple[TestClient, sessionmaker[Session], dict[str, uuid.UUID]], None, None]:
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
    keyring = _make_keyring()
    cfg = _make_policy_config()

    seed_actor = ActorContext.system(actor_id="bank-seeder")
    with sf() as session:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number=DEFAULT_CLEARING_ACCOUNT_NUMBER,
                owner_name="Clearing",
                account_type=AccountType.CLEARING,
                currency="INR",
            ),
            seed_actor,
        )
        op1 = AccountService.create_account(
            session,
            AccountCreate(
                account_number="OP-RAPI-001",
                owner_name="Ops 1",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            seed_actor,
        )
        op2 = AccountService.create_account(
            session,
            AccountCreate(
                account_number="OP-RAPI-002",
                owner_name="Ops 2",
                account_type=AccountType.OPERATING,
                currency="INR",
            ),
            seed_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="rapi-seed-op1",
                source_account_id=clearing.id,
                destination_account_id=op1.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=2_000_000,
                currency="INR",
            ),
            seed_actor,
        )
        int_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="rapi-int-1",
                source_account_id=op1.id,
                destination_account_id=op2.id,
                transaction_type=TransactionType.INTERNAL_TRANSFER,
                amount_minor=150_000,
                currency="INR",
                description="Non-payment internal transfer",
            ),
            ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-tx-creator"),
        )
        now = clock.utc_now()
        ben = Beneficiary(
            beneficiary_code="BEN-RAPI-001",
            legal_name="RAPI Vendor Pvt Ltd",
            display_name="RAPI Vendor",
            bank_name="Synthetic Bank",
            bank_account_number="7711223344",
            routing_code="SYRA0001122",
            currency="INR",
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=True,
            allowlisted_at=now - timedelta(days=2),
            created_by="admin-seed",
            created_at=now - timedelta(days=2),
            updated_at=now - timedelta(days=2),
        )
        inv = Invoice(
            invoice_number="INV-RAPI-001",
            beneficiary_id=ben.id,
            amount_minor=200_000,
            currency="INR",
            issued_date=now.date() - timedelta(days=2),
            due_date=now.date() + timedelta(days=10),
            status=InvoiceStatus.OPEN.value,
            description="RAPI invoice",
            created_by="admin-seed",
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        )
        inv2 = Invoice(
            invoice_number="INV-RAPI-002",
            beneficiary_id=ben.id,
            amount_minor=50_000,
            currency="INR",
            issued_date=now.date() - timedelta(days=2),
            due_date=now.date() + timedelta(days=10),
            status=InvoiceStatus.OPEN.value,
            description="RAPI unexecuted invoice",
            created_by="admin-seed",
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        )
        session.add_all([ben, inv, inv2])
        session.flush()
        pay_exec = Payment(
            payment_reference="PAY-RAPI-EXEC",
            idempotency_key="rapi-pay-exec",
            invoice_id=inv.id,
            beneficiary_id=ben.id,
            source_account_id=op1.id,
            amount_minor=200_000,
            currency="INR",
            status=PaymentStatus.PROPOSED.value,
            proposed_by_type=PrincipalType.OPERATOR.value,
            proposed_by_id="op-p",
            purpose="Executed payment",
            created_at=now,
            updated_at=now,
        )
        pay_unexec = Payment(
            payment_reference="PAY-RAPI-UNEX",
            idempotency_key="rapi-pay-unex",
            invoice_id=inv2.id,
            beneficiary_id=ben.id,
            source_account_id=op1.id,
            amount_minor=50_000,
            currency="INR",
            status=PaymentStatus.PROPOSED.value,
            proposed_by_type=PrincipalType.OPERATOR.value,
            proposed_by_id="op-p",
            purpose="Unexecuted payment",
            created_at=now,
            updated_at=now,
        )
        session.add_all([pay_exec, pay_unexec])
        session.flush()
        gw = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="gateway.payment.allowed",
                outcome=AuditOutcome.ALLOWED,
                actor_type=PrincipalType.SYSTEM.value,
                actor_id="bank-gateway",
                account_id=op1.id,
                payment_id=pay_exec.id,
                details={
                    "policy_config_version": cfg.config_version,
                    "policy_config_hash": cfg.compute_hash(),
                    "reason_codes": ["GATEWAY_ALLOW"],
                },
            ),
        )
        pay_exec.status = PaymentStatus.GATEWAY_APPROVED.value
        pay_exec.gateway_decision_audit_id = gw.id
        session.add(
            PaymentReservation(
                payment_id=pay_exec.id,
                source_account_id=op1.id,
                amount_minor=200_000,
                currency="INR",
                status=PaymentReservationStatus.ACTIVE.value,
                created_at=now,
            )
        )
        session.commit()

        appr = ApprovalService.approve_payment(
            session,
            pay_exec.id,
            PaymentApproveRequest(),
            Principal(principal_id="appr-a", principal_type=PrincipalType.APPROVER),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        ApprovalService.submit_review(
            session,
            pay_exec.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Cleared for reversal API test",
                expected_payload_hash=appr.approval.payload_hash,
            ),
            Principal(principal_id="appr-r", principal_type=PrincipalType.APPROVER),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        exec_resp = ExecutionService.execute_payment(
            session,
            pay_exec.id,
            PaymentExecuteRequest(execution_idempotency_key="rapi-exec-1"),
            Principal(
                principal_id="admin-e",
                principal_type=PrincipalType.ADMIN,
                authorized_account_ids=frozenset({op1.id}),
            ),
            approval_keyring=keyring,
            policy_config=cfg,
        )
        ids = {
            "op1": op1.id,
            "op2": op2.id,
            "clearing": clearing.id,
            "int_tx": int_tx.id,
            "pay_exec": pay_exec.id,
            "pay_tx": exec_resp.transaction_id,
            "pay_unexec": pay_unexec.id,
        }

    settings = Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="agent-1",
                principal_type=PrincipalType.AGENT_SERVICE.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["agent_service"])),),
                authorized_account_ids=(ids["op1"], ids["op2"]),
            ),
            AuthPrincipalConfig(
                principal_id="op-p",
                principal_type=PrincipalType.OPERATOR.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["operator_p"])),),
                authorized_account_ids=(ids["op1"], ids["op2"]),
            ),
            AuthPrincipalConfig(
                principal_id="op-e",
                principal_type=PrincipalType.OPERATOR.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["operator_e"])),),
                authorized_account_ids=(ids["op1"], ids["op2"]),
            ),
            AuthPrincipalConfig(
                principal_id="appr-a",
                principal_type=PrincipalType.APPROVER.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["approver_a"])),),
            ),
            AuthPrincipalConfig(
                principal_id="appr-r",
                principal_type=PrincipalType.APPROVER.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["approver_r"])),),
            ),
            AuthPrincipalConfig(
                principal_id="admin-e",
                principal_type=PrincipalType.ADMIN.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["admin_e"])),),
                authorized_account_ids=(ids["op1"], ids["op2"], ids["clearing"]),
            ),
            AuthPrincipalConfig(
                principal_id="admin-rev",
                principal_type=PrincipalType.ADMIN.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["admin_rev"])),),
                authorized_account_ids=(ids["op1"], ids["op2"], ids["clearing"]),
            ),
            AuthPrincipalConfig(
                principal_id="admin-oos",
                principal_type=PrincipalType.ADMIN.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["admin_oos"])),),
                authorized_account_ids=(),
            ),
            AuthPrincipalConfig(
                principal_id="eval-1",
                principal_type=PrincipalType.EVALUATOR_READONLY.value,
                token_digests=(SecretStr(hash_bearer_token(_TOKENS["evaluator"])),),
            ),
        ),
        _env_file=None,
    )
    app = create_app(settings=settings, policy_config=cfg, approval_keyring=keyring)

    def _override_get_db() -> Generator[Session, None, None]:
        with sf() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield client, sf, ids
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_reversal_routes_auth_rbac_and_account_scope(
    rev_api_env: tuple[TestClient, sessionmaker[Session], dict[str, uuid.UUID]],
) -> None:
    client, _sf, ids = rev_api_env
    pay_url = f"/api/v1/payments/{ids['pay_exec']}/reverse"
    tx_url = f"/api/v1/transactions/{ids['int_tx']}/reverse"
    body = {"idempotency_key": "rbac-1", "reversal_reason": "Security check"}

    # Missing auth -> 401.
    assert client.post(pay_url, json=body).status_code == 401
    assert client.post(tx_url, json=body).status_code == 401

    # Non-admin principals (including agent_service) -> 403.
    for role in ("agent_service", "operator_p", "operator_e", "approver_a", "evaluator"):
        assert client.post(pay_url, json=body, headers=_hdr(role)).status_code == 403
        assert client.post(tx_url, json=body, headers=_hdr(role)).status_code == 403

    # Out-of-scope admin -> non-enumerating 404.
    assert client.post(pay_url, json=body, headers=_hdr("admin_oos")).status_code == 404
    assert client.post(tx_url, json=body, headers=_hdr("admin_oos")).status_code == 404


def test_reversal_routes_strict_validation_rejects_forged_fields(
    rev_api_env: tuple[TestClient, sessionmaker[Session], dict[str, uuid.UUID]],
) -> None:
    client, _sf, ids = rev_api_env
    pay_url = f"/api/v1/payments/{ids['pay_exec']}/reverse"
    tx_url = f"/api/v1/transactions/{ids['int_tx']}/reverse"

    forged_payloads = [
        {"idempotency_key": "f-1", "reversal_reason": "ok", "actor_id": "forged-admin"},
        {"idempotency_key": "f-2", "reversal_reason": "ok", "amount_minor": 1},
        {"idempotency_key": "f-3", "reversal_reason": "ok", "currency": "USD"},
        {"idempotency_key": "f-4", "reversal_reason": "ok", "source_account_id": str(uuid.uuid4())},
        {"idempotency_key": "f-5", "reversal_reason": "ok", "destination_account_id": str(uuid.uuid4())},
        {"idempotency_key": "f-6", "reversal_reason": "ok", "status": "reversed"},
        {"idempotency_key": "f-7", "reversal_reason": "   "},
    ]
    for payload in forged_payloads:
        assert client.post(pay_url, json=payload, headers=_hdr("admin_rev")).status_code == 422
        assert client.post(tx_url, json=payload, headers=_hdr("admin_rev")).status_code == 422


def test_reversal_api_anti_bypass_sod_ineligible_and_fail_closed_503(
    rev_api_env: tuple[TestClient, sessionmaker[Session], dict[str, uuid.UUID]],
) -> None:
    client, sf, ids = rev_api_env

    # 1. Generic route MUST reject payment-linked transaction (anti-bypass -> 403).
    bypass = client.post(
        f"/api/v1/transactions/{ids['pay_tx']}/reverse",
        json={"idempotency_key": "bypass-1", "reversal_reason": "Attempt bypass"},
        headers=_hdr("admin_rev"),
    )
    assert bypass.status_code == 403

    # 2. Unexecuted payment -> 409.
    unex = client.post(
        f"/api/v1/payments/{ids['pay_unexec']}/reverse",
        json={"idempotency_key": "unex-1", "reversal_reason": "Not executed"},
        headers=_hdr("admin_rev"),
    )
    assert unex.status_code == 409

    # 3. SoD collision: admin_e executed the payment and CANNOT reverse it (403 + payment.sod.denied).
    sod = client.post(
        f"/api/v1/payments/{ids['pay_exec']}/reverse",
        json={"idempotency_key": "sod-1", "reversal_reason": "Self reverse attempt"},
        headers=_hdr("admin_e"),
    )
    assert sod.status_code == 403

    # 4. Eligible payment reversal with independent admin fails closed 503 (unconfigured dual control).
    pay_fc = client.post(
        f"/api/v1/payments/{ids['pay_exec']}/reverse",
        json={"idempotency_key": "fc-pay-api", "reversal_reason": "Vendor refund"},
        headers=_hdr("admin_rev"),
    )
    assert pay_fc.status_code == 503
    assert "dual-control" in pay_fc.json()["detail"].lower()

    # 5. Eligible non-payment internal transaction reversal fails closed 503.
    tx_fc = client.post(
        f"/api/v1/transactions/{ids['int_tx']}/reverse",
        json={"idempotency_key": "fc-tx-api", "reversal_reason": "Correction"},
        headers=_hdr("admin_rev"),
    )
    assert tx_fc.status_code == 503

    # Verify ZERO reversal transactions, original payment stays executed, and audit chain is valid.
    with sf() as session:
        assert session.get(Payment, ids["pay_exec"]).status == PaymentStatus.EXECUTED.value  # type: ignore[union-attr]
        assert (
            session.scalar(
                select(Transaction.id).where(
                    Transaction.transaction_type == TransactionType.REVERSAL.value
                )
            )
            is None
        )
        sod_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == ids["pay_exec"],
                AuditEvent.event_type == "payment.sod.denied",
            )
        )
        assert sod_ev is not None
        assert sod_ev.actor_id == "admin-e"
        assert sod_ev.details.get("rule_code") == "SOD_EXECUTOR_CANNOT_REVERSE"
        assert AuditService.verify_chain(session).is_valid is True
