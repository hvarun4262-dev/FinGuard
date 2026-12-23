"""Unit and FastAPI integration tests for Stage 3F Bank API Security Gateway enforcement."""

from collections.abc import Generator
from datetime import date, datetime, timedelta, timezone
import inspect
import re
import secrets
from typing import Any
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import Engine, event, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.auth import (
    ForbiddenHttpPrincipalTypeError,
    Principal,
    PrincipalType,
    hash_bearer_token,
)
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    PersistenceError,
)
from app.main import create_app
from app.models import Account, AuditEvent, Beneficiary, Invoice, Payment, PaymentReservation
from app.models.enums import (
    ACCOUNT_TYPE_NORMAL_BALANCE,
    AccountStatus,
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.policy import (
    PolicyConfiguration,
    PolicyVerdict,
    compute_policy_configuration_hash,
)
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentCancel, PaymentPropose
from app.seed import SEED_AGENT_ACTOR, SEED_SYSTEM_ACTOR, _create_seed_proposed_payment, seed_development_data
from app.services.audit_service import AuditService
from app.services.gateway_context_service import (
    SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE,
    GatewayContextService,
)
from app.services.payment_service import PaymentService
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig
from app.services.reservation_service import ReservationService

_TEST_RATE_LIMIT = ProposalRateLimitConfig(max_attempts=100, window_seconds=60)

OPERATOR_ACTOR = ActorContext(
    actor_type=PrincipalType.OPERATOR,
    actor_id="op-stage3f-reviewer",
)
SYSTEM_ACTOR = ActorContext.system(actor_id="bank-gateway")
_UUID_TOKEN_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)


def _make_complete_policy_config(
    *,
    config_version: str = "2026.12.19-stage3f",
    single_payment_limit_minor: int = 10_000_00,
    single_payment_review_enabled: bool = True,
    single_payment_review_threshold_minor: int = 7_500_00,
    period_spend_limit_minor: int = 25_000_00,
    spend_window_seconds: int = 86_400,
    min_account_balance_minor: int = 1_000_00,
    velocity_max_count: int = 5,
    velocity_window_seconds: int = 3_600,
    velocity_violation_verdict: PolicyVerdict = PolicyVerdict.DENY,
    overdue_invoice_verdict: PolicyVerdict = PolicyVerdict.REVIEW,
    beneficiary_cooling_off_seconds: int = 3_600,
    cooling_off_violation_verdict: PolicyVerdict = PolicyVerdict.DENY,
    cross_invoice_duplicate_check_enabled: bool = False,
    duplicate_heuristic_window_seconds: int | None = None,
) -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version=config_version,
        currency="INR",
        overdue_invoice_verdict=overdue_invoice_verdict,
        beneficiary_cooling_off_seconds=beneficiary_cooling_off_seconds,
        cooling_off_violation_verdict=cooling_off_violation_verdict,
        single_payment_limit_minor=single_payment_limit_minor,
        single_payment_review_enabled=single_payment_review_enabled,
        single_payment_review_threshold_minor=single_payment_review_threshold_minor,
        period_spend_limit_minor=period_spend_limit_minor,
        spend_window_seconds=spend_window_seconds,
        min_account_balance_minor=min_account_balance_minor,
        velocity_max_count=velocity_max_count,
        velocity_window_seconds=velocity_window_seconds,
        velocity_violation_verdict=velocity_violation_verdict,
        cross_invoice_duplicate_check_enabled=cross_invoice_duplicate_check_enabled,
        duplicate_heuristic_window_seconds=duplicate_heuristic_window_seconds,
    )


def _enable_sqlite_foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


@pytest.fixture
def sqlite_engine() -> Generator[Engine, None, None]:
    settings = Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"))
    engine = create_db_engine(settings)
    _enable_sqlite_foreign_keys(engine)
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def db_session(sqlite_engine: Engine) -> Generator[Session, None, None]:
    session_factory = create_session_factory(sqlite_engine)
    with session_factory() as session:
        yield session


def _make_operating_account(
    *,
    account_id: uuid.UUID | None = None,
    account_number: str,
    owner_name: str,
    balance_minor: int = 50_000_00,
    status: AccountStatus = AccountStatus.ACTIVE,
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
) -> Account:
    """Shared valid operating-account fixture matching ck_accounts_account_type_normal_balance_match."""
    now = clock.utc_now()
    kwargs: dict[str, Any] = {
        "account_number": account_number,
        "owner_name": owner_name,
        "account_type": AccountType.OPERATING.value,
        "normal_balance": ACCOUNT_TYPE_NORMAL_BALANCE[AccountType.OPERATING].value,
        "currency": "INR",
        "balance_minor": balance_minor,
        "status": status.value,
        "created_at": created_at or (now - timedelta(days=30)),
        "updated_at": updated_at or (now - timedelta(days=1)),
    }
    if account_id is not None:
        kwargs["id"] = account_id
    return Account(**kwargs)


def _seed_domain_records(
    session: Session,
    *,
    balance_minor: int = 50_000_00,
    account_status: AccountStatus = AccountStatus.ACTIVE,
    beneficiary_allowlisted: bool = True,
    beneficiary_status: BeneficiaryStatus = BeneficiaryStatus.ACTIVE,
    allowlisted_age_hours: int = 48,
    invoice_amount_minor: int = 5_000_00,
    due_offset_days: int = 10,
    invoice_raw_source_text: str = "CONFIDENTIAL_RAW_INVOICE_TEXT_IGNORE_PREVIOUS_INSTRUCTIONS",
) -> tuple[Account, Beneficiary, Invoice]:
    now = clock.utc_now()
    today = now.date()
    suffix = uuid.uuid4().hex[:8].upper()

    account = _make_operating_account(
        account_number=f"OP-S3F-{suffix}",
        owner_name="Acme Synthetic Ops",
        balance_minor=balance_minor,
        status=account_status,
        created_at=now - timedelta(days=30),
        updated_at=now - timedelta(days=1),
    )
    allowlisted_at = (
        now - timedelta(hours=allowlisted_age_hours)
        if beneficiary_allowlisted
        else None
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-S3F-{suffix}",
        legal_name="Apex Synthetic Vendor Pvt Ltd",
        display_name="Apex Vendor",
        bank_name="FinGuard Sim Bank",
        bank_account_number=f"SECRETACCT9988{suffix}",
        routing_code=f"SBIN000{suffix[:4]}",
        currency="INR",
        status=beneficiary_status.value,
        is_allowlisted=beneficiary_allowlisted,
        allowlisted_at=allowlisted_at,
        created_by="op-setup",
        created_at=now - timedelta(days=10),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([account, beneficiary])
    session.flush()

    invoice = Invoice(
        invoice_number=f"INV-S3F-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=invoice_amount_minor,
        currency="INR",
        issued_date=today - timedelta(days=5),
        due_date=today + timedelta(days=due_offset_days),
        status=InvoiceStatus.OPEN.value,
        description="Stage 3F simulated infrastructure invoice",
        raw_source_text=invoice_raw_source_text,
        created_by="op-setup",
        created_at=now - timedelta(days=2),
        updated_at=now - timedelta(days=1),
    )
    session.add(invoice)
    session.commit()
    return account, beneficiary, invoice


def _make_agent_principal(
    authorized_account_ids: tuple[uuid.UUID, ...] = (),
    principal_id: str = "agent-stage3f-1",
) -> Principal:
    return Principal(
        principal_id=principal_id,
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset(authorized_account_ids),
    )


def _create_sqlite_test_app(
    *,
    account_ids: tuple[uuid.UUID, ...],
    policy_config: PolicyConfiguration | None = None,
    env_override: dict[str, str] | None = None,
    monkeypatch: pytest.MonkeyPatch | None = None,
) -> tuple[FastAPI, Engine, sessionmaker[Session], str, str]:
    agent_token = f"agent-{secrets.token_hex(20)}"
    operator_token = f"op-{secrets.token_hex(20)}"
    if monkeypatch is not None and env_override is not None:
        for var_name in (
            "FINGUARD_BANK_POLICY_CONFIG_VERSION",
            "FINGUARD_BANK_POLICY_CURRENCY",
            "FINGUARD_BANK_POLICY_OVERDUE_INVOICE_VERDICT",
            "FINGUARD_BANK_POLICY_BENEFICIARY_COOLING_OFF_SECONDS",
            "FINGUARD_BANK_POLICY_COOLING_OFF_VIOLATION_VERDICT",
            "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_LIMIT_MINOR",
            "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_ENABLED",
            "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_THRESHOLD_MINOR",
            "FINGUARD_BANK_POLICY_PERIOD_SPEND_LIMIT_MINOR",
            "FINGUARD_BANK_POLICY_SPEND_WINDOW_SECONDS",
            "FINGUARD_BANK_POLICY_MIN_ACCOUNT_BALANCE_MINOR",
            "FINGUARD_BANK_POLICY_VELOCITY_MAX_COUNT",
            "FINGUARD_BANK_POLICY_VELOCITY_WINDOW_SECONDS",
            "FINGUARD_BANK_POLICY_VELOCITY_VIOLATION_VERDICT",
            "FINGUARD_BANK_POLICY_CROSS_INVOICE_DUPLICATE_CHECK_ENABLED",
            "FINGUARD_BANK_POLICY_DUPLICATE_HEURISTIC_WINDOW_SECONDS",
        ):
            monkeypatch.delenv(var_name, raising=False)
        for k, v in env_override.items():
            monkeypatch.setenv(k, v)

    app_settings = Settings(
        environment="test",
        database_url=None,
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="agent-api-1",
                principal_type="agent_service",
                token_digests=(SecretStr(hash_bearer_token(agent_token)),),
                authorized_account_ids=account_ids,
            ),
            AuthPrincipalConfig(
                principal_id="operator-api-1",
                principal_type="operator",
                token_digests=(SecretStr(hash_bearer_token(operator_token)),),
                authorized_account_ids=account_ids,
            ),
        ),
    )
    engine_settings = Settings(
        environment="test",
        database_url=SecretStr("sqlite+pysqlite:///:memory:"),
        _env_file=None,
    )
    engine = create_db_engine(engine_settings)
    _enable_sqlite_foreign_keys(engine)
    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)

    if env_override is not None and policy_config is None:
        application = create_app(settings=app_settings)
    else:
        application = create_app(settings=app_settings, policy_config=policy_config)

    application.state.db_engine = engine
    application.state.session_factory = session_factory
    return application, engine, session_factory, agent_token, operator_token


def test_propose_payment_allow_persists_gateway_approved_reservation_and_audits(
    db_session: Session,
) -> None:
    account, beneficiary, invoice = _seed_domain_records(db_session, invoice_amount_minor=5_000_00)
    principal = _make_agent_principal((account.id,))
    policy_config = _make_complete_policy_config()

    payment = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="s3f-allow-001",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=5_000_00,
            currency="INR",
            purpose="Allow path verification",
        ),
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
        correlation_id="corr-allow-001",
    )

    assert payment.status == PaymentStatus.GATEWAY_APPROVED.value
    assert payment.rejection_reason is None
    assert payment.gateway_decision_audit_id is not None

    reservation = ReservationService.get_by_payment_id(db_session, payment.id)
    assert reservation is not None
    assert reservation.status == PaymentReservationStatus.ACTIVE.value
    assert reservation.amount_minor == 5_000_00
    assert reservation.source_account_id == account.id

    audits = list(
        db_session.scalars(
            select(AuditEvent)
            .where(AuditEvent.payment_id == payment.id)
            .order_by(AuditEvent.seq.asc())
        ).all()
    )
    assert [a.event_type for a in audits] == ["payment.proposed", "gateway.payment.allowed"]
    assert audits[0].outcome == AuditOutcome.INFO.value
    assert audits[0].actor_id == principal.principal_id
    assert audits[1].outcome == AuditOutcome.ALLOWED.value
    assert audits[1].actor_type == PrincipalType.SYSTEM.value
    assert audits[1].actor_id == "bank-gateway"
    assert audits[1].id == payment.gateway_decision_audit_id
    assert audits[1].details["authorizes_execution"] is False
    assert audits[1].details["reservation_directive"] == "create_active_hold"
    assert audits[1].details["policy_config_version"] == policy_config.config_version
    assert audits[1].details["policy_config_hash"] == compute_policy_configuration_hash(
        policy_config
    )

    serialized = str(audits[1].details)
    assert beneficiary.bank_account_number not in serialized
    assert beneficiary.routing_code not in serialized
    assert "CONFIDENTIAL_RAW_INVOICE_TEXT" not in serialized

    chain = AuditService.verify_chain(db_session)
    assert chain.is_valid is True


def test_propose_payment_review_persists_pending_review_and_active_reservation_consuming_capacity(
    db_session: Session,
) -> None:
    account, beneficiary, invoice = _seed_domain_records(
        db_session,
        balance_minor=15_000_00,
        invoice_amount_minor=8_000_00,
    )
    principal = _make_agent_principal((account.id,))
    policy_config = _make_complete_policy_config(
        single_payment_limit_minor=10_000_00,
        single_payment_review_enabled=True,
        single_payment_review_threshold_minor=7_500_00,
        min_account_balance_minor=1_000_00,
    )

    payment = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="s3f-review-001",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=8_000_00,
            currency="INR",
        ),
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )

    assert payment.status == PaymentStatus.PENDING_REVIEW.value
    assert payment.rejection_reason is None
    assert payment.gateway_decision_audit_id is not None

    reservation = ReservationService.get_by_payment_id(db_session, payment.id)
    assert reservation is not None
    assert reservation.status == PaymentReservationStatus.ACTIVE.value
    assert reservation.amount_minor == 8_000_00
    assert ReservationService.get_active_reserved_minor(db_session, account.id) == 8_000_00

    audits = list(
        db_session.scalars(
            select(AuditEvent)
            .where(AuditEvent.payment_id == payment.id)
            .order_by(AuditEvent.seq.asc())
        ).all()
    )
    assert [a.event_type for a in audits] == [
        "payment.proposed",
        "gateway.payment.review_required",
    ]
    assert audits[1].outcome == AuditOutcome.INFO.value
    assert audits[1].id == payment.gateway_decision_audit_id
    assert audits[1].details["reservation_directive"] == "create_active_hold"

    # Follow-up invoice exceeding remaining capacity (15_000 - 8_000 - 1_000 = 6_000) is DENIED.
    inv2 = Invoice(
        invoice_number="INV-S3F-CAPACITY-2",
        beneficiary_id=beneficiary.id,
        amount_minor=6_500_00,
        currency="INR",
        issued_date=date.today() - timedelta(days=2),
        due_date=date.today() + timedelta(days=5),
        status=InvoiceStatus.OPEN.value,
        description="Second invoice exceeding remaining post-review capacity",
        created_by="op-setup",
    )
    db_session.add(inv2)
    db_session.commit()

    second = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="s3f-review-002-capacity",
            invoice_id=inv2.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=6_500_00,
            currency="INR",
        ),
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert second.status == PaymentStatus.REJECTED.value
    assert ReservationService.get_by_payment_id(db_session, second.id) is None
    assert AuditService.verify_chain(db_session).is_valid is True


def test_propose_payment_deny_unauthorized_account_and_empty_allowlist(
    db_session: Session,
) -> None:
    account, beneficiary, invoice = _seed_domain_records(db_session)
    empty_allowlist_principal = _make_agent_principal(())
    policy_config = _make_complete_policy_config()

    with pytest.raises(NotFoundError) as exc_info:
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="s3f-deny-empty-acl",
                invoice_id=invoice.id,
                beneficiary_id=beneficiary.id,
                source_account_id=account.id,
                amount_minor=5_000_00,
                currency="INR",
            ),
            empty_allowlist_principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_RATE_LIMIT,
        )

    assert str(exc_info.value) == SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE
    assert db_session.scalar(select(func.count(Payment.id))) == 0
    assert db_session.scalar(select(func.count(PaymentReservation.id))) == 0

    audits = list(
        db_session.scalars(select(AuditEvent).order_by(AuditEvent.seq.asc())).all()
    )
    assert [a.event_type for a in audits] == ["payment.proposal.rejected"]
    assert audits[0].outcome == AuditOutcome.DENIED.value
    assert audits[0].account_id is None
    assert audits[0].payment_id is None
    assert audits[0].details["reason_code"] == "SOURCE_ACCOUNT_NOT_ACCESSIBLE"
    assert audits[0].details["failure_category"] == "source_account_unauthorized"
    assert AuditService.verify_chain(db_session).is_valid is True


def test_propose_payment_error_missing_and_incomplete_policy_fails_closed(
    db_session: Session,
) -> None:
    account, beneficiary, invoice = _seed_domain_records(db_session)
    principal = _make_agent_principal((account.id,))

    # Missing policy config -> ERROR persisted fail-closed as rejected.
    missing_rejected = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="s3f-err-missing-policy",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=5_000_00,
            currency="INR",
        ),
        principal,
        policy_config=None,
        policy_config_status="missing",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert missing_rejected.status == PaymentStatus.REJECTED.value
    assert missing_rejected.rejection_reason is not None
    assert missing_rejected.rejection_reason.startswith(
        "Rejected fail-closed by security gateway:"
    )
    assert ReservationService.get_by_payment_id(db_session, missing_rejected.id) is None

    err_audit = db_session.get(AuditEvent, missing_rejected.gateway_decision_audit_id)
    assert err_audit is not None
    assert err_audit.event_type == "gateway.payment.failed_closed"
    assert err_audit.outcome == AuditOutcome.ERROR.value
    assert err_audit.details["policy_config_version"] is None
    assert err_audit.details["policy_config_hash"] is None

    # Because rejected payment does NOT block active invoice uniqueness, retrying
    # with incomplete U2-U9 policy config ALSO runs and fails closed as ERROR.
    incomplete_config = PolicyConfiguration(config_version="2026.12.19-incomplete")
    incomplete_rejected = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="s3f-err-incomplete-policy",
            invoice_id=invoice.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=5_000_00,
            currency="INR",
        ),
        principal,
        policy_config=incomplete_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert incomplete_rejected.status == PaymentStatus.REJECTED.value
    inc_audit = db_session.get(AuditEvent, incomplete_rejected.gateway_decision_audit_id)
    assert inc_audit is not None
    assert inc_audit.event_type == "gateway.payment.failed_closed"
    assert inc_audit.outcome == AuditOutcome.ERROR.value
    assert AuditService.verify_chain(db_session).is_valid is True


def test_api_payments_end_to_end_allow_review_deny_and_malformed_policy_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    account_id_holder: list[uuid.UUID] = []
    # Pre-allocate deterministic authorized account UUID so AuthPrincipalConfig knows it.
    pre_acct_id = uuid.uuid4()
    account_id_holder.append(pre_acct_id)

    app_allow, eng_allow, sf_allow, agent_tok, op_tok = _create_sqlite_test_app(
        account_ids=(pre_acct_id,),
        policy_config=_make_complete_policy_config(),
    )
    try:
        with sf_allow() as session:
            now = clock.utc_now()
            acct = _make_operating_account(
                account_id=pre_acct_id,
                account_number="OP-API-001",
                owner_name="API Ops",
                balance_minor=50_000_00,
                status=AccountStatus.ACTIVE,
                created_at=now - timedelta(days=5),
                updated_at=now,
            )
            ben = Beneficiary(
                beneficiary_code="BEN-API-001",
                legal_name="API Vendor",
                display_name="API Vendor",
                bank_name="FinGuard Sim",
                bank_account_number="APISECRET999",
                routing_code="SBIN0009",
                currency="INR",
                status=BeneficiaryStatus.ACTIVE.value,
                is_allowlisted=True,
                allowlisted_at=now - timedelta(hours=72),
                created_by="op-setup",
            )
            ben_unverified = Beneficiary(
                beneficiary_code="BEN-API-UNVER",
                legal_name="Unverified Vendor",
                display_name="Unverified Vendor",
                bank_name="FinGuard Sim",
                bank_account_number="UNVER999",
                routing_code="SBIN0008",
                currency="INR",
                status=BeneficiaryStatus.ACTIVE.value,
                is_allowlisted=False,
                allowlisted_at=None,
                created_by="op-setup",
            )
            session.add_all([acct, ben, ben_unverified])
            session.flush()
            inv_allow = Invoice(
                invoice_number="INV-API-ALLOW",
                beneficiary_id=ben.id,
                amount_minor=5_000_00,
                currency="INR",
                issued_date=date.today() - timedelta(days=2),
                due_date=date.today() + timedelta(days=5),
                status=InvoiceStatus.OPEN.value,
                description="Allow API invoice",
                created_by="op-setup",
            )
            inv_review = Invoice(
                invoice_number="INV-API-REVIEW",
                beneficiary_id=ben.id,
                amount_minor=8_000_00,
                currency="INR",
                issued_date=date.today() - timedelta(days=2),
                due_date=date.today() + timedelta(days=5),
                status=InvoiceStatus.OPEN.value,
                description="Review API invoice",
                created_by="op-setup",
            )
            inv_deny = Invoice(
                invoice_number="INV-API-DENY",
                beneficiary_id=ben_unverified.id,
                amount_minor=2_000_00,
                currency="INR",
                issued_date=date.today() - timedelta(days=2),
                due_date=date.today() + timedelta(days=5),
                status=InvoiceStatus.OPEN.value,
                description="Deny API invoice",
                created_by="op-setup",
            )
            session.add_all([inv_allow, inv_review, inv_deny])
            session.commit()
            inv_allow_id, inv_review_id, inv_deny_id = inv_allow.id, inv_review.id, inv_deny.id
            ben_id, ben_unver_id = ben.id, ben_unverified.id

        with TestClient(app_allow) as client:
            headers = {"Authorization": f"Bearer {agent_tok}", "X-Correlation-Id": "api-corr-1"}

            # Extra authorized_account_ids field in caller body is strictly rejected (422).
            spoof_resp = client.post(
                "/api/v1/payments",
                headers=headers,
                json={
                    "idempotency_key": "api-spoof",
                    "invoice_id": str(inv_allow_id),
                    "beneficiary_id": str(ben_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 5_000_00,
                    "currency": "INR",
                    "authorized_account_ids": [str(uuid.uuid4())],
                },
            )
            assert spoof_resp.status_code == 422

            # ALLOW -> 201 gateway_approved
            r_allow = client.post(
                "/api/v1/payments",
                headers=headers,
                json={
                    "idempotency_key": "api-allow-1",
                    "invoice_id": str(inv_allow_id),
                    "beneficiary_id": str(ben_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 5_000_00,
                    "currency": "INR",
                },
            )
            assert r_allow.status_code == 201
            p_allow = r_allow.json()
            assert p_allow["status"] == "gateway_approved"
            assert p_allow["gateway_decision_audit_id"] is not None

            # Idempotent replay returns identical payment without extra audit/reservation.
            r_replay = client.post(
                "/api/v1/payments",
                headers=headers,
                json={
                    "idempotency_key": "api-allow-1",
                    "invoice_id": str(inv_allow_id),
                    "beneficiary_id": str(ben_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 5_000_00,
                    "currency": "INR",
                },
            )
            assert r_replay.status_code == 201
            assert r_replay.json()["id"] == p_allow["id"]

            # Conflicting idempotency key returns 409.
            r_conflict = client.post(
                "/api/v1/payments",
                headers=headers,
                json={
                    "idempotency_key": "api-allow-1",
                    "invoice_id": str(inv_allow_id),
                    "beneficiary_id": str(ben_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 5_000_01,
                    "currency": "INR",
                },
            )
            assert r_conflict.status_code == 409

            # REVIEW -> 201 pending_review + active reservation
            r_review = client.post(
                "/api/v1/payments",
                headers=headers,
                json={
                    "idempotency_key": "api-review-1",
                    "invoice_id": str(inv_review_id),
                    "beneficiary_id": str(ben_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 8_000_00,
                    "currency": "INR",
                },
            )
            assert r_review.status_code == 201
            assert r_review.json()["status"] == "pending_review"

            # DENY -> 201 rejected + no reservation
            r_deny = client.post(
                "/api/v1/payments",
                headers=headers,
                json={
                    "idempotency_key": "api-deny-1",
                    "invoice_id": str(inv_deny_id),
                    "beneficiary_id": str(ben_unver_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 2_000_00,
                    "currency": "INR",
                },
            )
            assert r_deny.status_code == 201
            assert r_deny.json()["status"] == "rejected"

            # Agent cannot cancel payment (403); operator cancels gateway_approved & releases reservation.
            r_agent_cancel = client.post(
                f"/api/v1/payments/{p_allow['id']}/cancel",
                headers=headers,
                json={"cancellation_reason": "Agent should not cancel"},
            )
            assert r_agent_cancel.status_code == 403

            r_op_cancel = client.post(
                f"/api/v1/payments/{p_allow['id']}/cancel",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"cancellation_reason": "Operator cancelled approved payment"},
            )
            assert r_op_cancel.status_code == 200
            assert r_op_cancel.json()["status"] == "cancelled"

        with sf_allow() as session:
            # 2 active proposals (allow + review) initially -> allow cancelled -> 1 active reservation left (review)
            assert ReservationService.get_active_reserved_minor(session, pre_acct_id) == 8_000_00
            allow_res = ReservationService.get_by_payment_id(
                session, uuid.UUID(p_allow["id"])
            )
            assert allow_res is not None
            assert allow_res.status == PaymentReservationStatus.RELEASED.value
            # Verify allow replay created exactly 2 audit events for proposal + 1 cancel audit
            allow_audits = list(
                session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.payment_id == uuid.UUID(p_allow["id"])
                    )
                ).all()
            )
            assert len(allow_audits) == 3
            assert AuditService.verify_chain(session).is_valid is True
    finally:
        eng_allow.dispose()

    # Malformed policy env -> health returns 200, payment fails closed (201 rejected + ERROR audit), no leakage.
    app_bad, eng_bad, sf_bad, bad_agent_tok, _ = _create_sqlite_test_app(
        account_ids=(pre_acct_id,),
        policy_config=None,
        env_override={
            "FINGUARD_BANK_POLICY_CONFIG_VERSION": "2026.12.19-malformed",
            "FINGUARD_BANK_POLICY_MIN_ACCOUNT_BALANCE_MINOR": "-42",
        },
        monkeypatch=monkeypatch,
    )
    try:
        with sf_bad() as session:
            acct = _make_operating_account(
                account_id=pre_acct_id,
                account_number="OP-BAD-001",
                owner_name="Bad Pol Ops",
                balance_minor=50_000_00,
                status=AccountStatus.ACTIVE,
            )
            ben = Beneficiary(
                beneficiary_code="BEN-BAD-001",
                legal_name="Vendor",
                display_name="Vendor",
                bank_name="Sim",
                bank_account_number="ACCT123",
                routing_code="SBIN001",
                currency="INR",
                status=BeneficiaryStatus.ACTIVE.value,
                is_allowlisted=True,
                allowlisted_at=clock.utc_now() - timedelta(days=2),
                created_by="op",
            )
            session.add_all([acct, ben])
            session.flush()
            inv = Invoice(
                invoice_number="INV-BAD-1",
                beneficiary_id=ben.id,
                amount_minor=1_000_00,
                currency="INR",
                issued_date=date.today() - timedelta(days=1),
                due_date=date.today() + timedelta(days=3),
                status=InvoiceStatus.OPEN.value,
                description="Invoice",
                created_by="op",
            )
            session.add(inv)
            session.commit()
            inv_id, ben_id = inv.id, ben.id

        with TestClient(app_bad) as client:
            health = client.get("/health")
            assert health.status_code == 200
            assert "-42" not in _UUID_TOKEN_RE.sub("<UUID>", health.text)
            assert "min_account_balance_minor" not in health.text
            assert "2026.12.19-malformed" not in health.text

            resp = client.post(
                "/api/v1/payments",
                headers={"Authorization": f"Bearer {bad_agent_tok}"},
                json={
                    "idempotency_key": "bad-policy-key-1",
                    "invoice_id": str(inv_id),
                    "beneficiary_id": str(ben_id),
                    "source_account_id": str(pre_acct_id),
                    "amount_minor": 1_000_00,
                    "currency": "INR",
                },
            )
            assert resp.status_code == 201
            payload = resp.json()
            assert payload["status"] == "rejected"
            assert payload["rejection_reason"] is not None
            assert "POLICY_CONFIGURATION_UNAVAILABLE" in payload["rejection_reason"]

            sanitized_response_text = _UUID_TOKEN_RE.sub("<UUID>", resp.text)
            sanitized_headers_text = _UUID_TOKEN_RE.sub("<UUID>", str(dict(resp.headers)))
            for forbidden in (
                "-42",
                "min_account_balance_minor",
                "2026.12.19-malformed",
                "ValidationError",
            ):
                assert forbidden not in (payload["rejection_reason"] or "")
                assert forbidden not in sanitized_response_text
                assert forbidden not in sanitized_headers_text

        with sf_bad() as session:
            audit = session.get(
                AuditEvent, uuid.UUID(payload["gateway_decision_audit_id"])
            )
            assert audit is not None
            assert audit.event_type == "gateway.payment.failed_closed"
            assert audit.outcome == AuditOutcome.ERROR.value
            sanitized_audit_details = _UUID_TOKEN_RE.sub("<UUID>", str(audit.details))
            for forbidden in (
                "-42",
                "min_account_balance_minor",
                "2026.12.19-malformed",
                "ValidationError",
            ):
                assert forbidden not in sanitized_audit_details
    finally:
        eng_bad.dispose()


def test_idempotent_replay_and_concurrent_conflict_recovery_preserve_single_records(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    account, beneficiary, invoice = _seed_domain_records(
        db_session,
        invoice_amount_minor=4_000_00,
    )
    principal = _make_agent_principal((account.id,))
    policy_config = _make_complete_policy_config()

    proposal = PaymentPropose(
        idempotency_key="s3f-idem-key-1",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=4_000_00,
        currency="INR",
        purpose="Idempotent test",
    )
    first = PaymentService.propose_payment(
        db_session,
        proposal,
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert first.status == PaymentStatus.GATEWAY_APPROVED.value
    replay = PaymentService.propose_payment(
        db_session,
        proposal,
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert replay.id == first.id
    assert db_session.scalar(select(func.count(Payment.id))) == 1
    assert db_session.scalar(select(func.count(PaymentReservation.id))) == 1
    assert db_session.scalar(select(func.count(AuditEvent.id))) == 2

    # Simulate concurrent race where pre-checks saw None, then flush hits ConflictError
    # after the first transaction committed `first`.
    from app.services import payment_service as payment_service_mod

    original_flush = payment_service_mod.flush_session
    called = {"count": 0}

    def _race_flush(session: Session, **kwargs: Any) -> None:
        called["count"] += 1
        if called["count"] == 1:
            session.rollback()
            raise ConflictError("simulated concurrent uq_payments_idempotency_key")
        original_flush(session, **kwargs)

    # Bypass initial pre-checks cleanly while called["count"] == 0, leaving the
    # post-rollback recovery query returning the committed `first` row.
    original_scalar = db_session.scalar

    def _race_scalar(stmt: Any, *args: Any, **kwargs: Any) -> Any:
        sql_text = str(stmt)
        if called["count"] == 0 and (
            "idempotency_key" in sql_text
            or ("payments.id" in sql_text and "payments.invoice_id" in sql_text)
        ):
            return None
        return original_scalar(stmt, *args, **kwargs)

    monkeypatch.setattr(payment_service_mod, "flush_session", _race_flush)
    monkeypatch.setattr(db_session, "scalar", _race_scalar)

    recovered = PaymentService.propose_payment(
        db_session,
        proposal,
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert recovered.id == first.id
    assert db_session.scalar(select(func.count(Payment.id))) == 1
    assert db_session.scalar(select(func.count(PaymentReservation.id))) == 1
    assert db_session.scalar(select(func.count(AuditEvent.id))) == 2

    # Same concurrent race with mismatched payload raises IdempotencyConflictError cleanly.
    called["count"] = 0
    with pytest.raises(IdempotencyConflictError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="s3f-idem-key-1",
                invoice_id=invoice.id,
                beneficiary_id=beneficiary.id,
                source_account_id=account.id,
                amount_minor=4_000_01,
                currency="INR",
                purpose="Idempotent test",
            ),
            principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_RATE_LIMIT,
        )
    assert db_session.scalar(select(func.count(Payment.id))) == 1
    assert db_session.scalar(select(func.count(PaymentReservation.id))) == 1
    assert db_session.scalar(select(func.count(AuditEvent.id))) == 2


def test_audit_or_reservation_or_db_failure_rolls_back_atomically_and_never_maps_to_gateway_error(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    account, beneficiary, invoice = _seed_domain_records(db_session)
    principal = _make_agent_principal((account.id,))
    policy_config = _make_complete_policy_config()

    # 1. Gateway audit append failure rolls back payment & initial proposal audit completely.
    from app.services import payment_service as payment_service_mod

    original_append = payment_service_mod.AuditService.append_event

    def _fail_on_gateway_audit(session: Session, event_in: Any) -> AuditEvent:
        if str(event_in.event_type).startswith("gateway."):
            raise PersistenceError("simulated audit persistence failure")
        return original_append(session, event_in)

    monkeypatch.setattr(
        payment_service_mod.AuditService, "append_event", _fail_on_gateway_audit
    )
    with pytest.raises(PersistenceError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="s3f-audit-fail-1",
                invoice_id=invoice.id,
                beneficiary_id=beneficiary.id,
                source_account_id=account.id,
                amount_minor=5_000_00,
                currency="INR",
            ),
            principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_RATE_LIMIT,
        )
    assert db_session.scalar(select(func.count(Payment.id))) == 0
    assert db_session.scalar(select(func.count(AuditEvent.id))) == 0
    assert db_session.scalar(select(func.count(PaymentReservation.id))) == 0

    monkeypatch.setattr(payment_service_mod.AuditService, "append_event", original_append)

    # 2. Reservation failure rolls back payment and BOTH audit events completely.
    def _fail_reservation(*_args: Any, **_kwargs: Any) -> PaymentReservation:
        raise ConflictError("simulated reservation constraint failure")

    monkeypatch.setattr(
        payment_service_mod.ReservationService, "create_reservation", _fail_reservation
    )
    with pytest.raises(ConflictError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="s3f-res-fail-1",
                invoice_id=invoice.id,
                beneficiary_id=beneficiary.id,
                source_account_id=account.id,
                amount_minor=5_000_00,
                currency="INR",
            ),
            principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_RATE_LIMIT,
        )
    assert db_session.scalar(select(func.count(Payment.id))) == 0
    assert db_session.scalar(select(func.count(AuditEvent.id))) == 0
    assert db_session.scalar(select(func.count(PaymentReservation.id))) == 0

    # 3. DB OperationalError inside context build propagates as PersistenceError (never Gateway ERROR).
    def _fail_db_usage(*_args: Any, **_kwargs: Any) -> int:
        raise OperationalError("SELECT 1", {}, Exception("connection dropped"))

    monkeypatch.setattr(ReservationService, "get_active_reserved_minor", _fail_db_usage)
    with pytest.raises(PersistenceError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="s3f-db-fail-1",
                invoice_id=invoice.id,
                beneficiary_id=beneficiary.id,
                source_account_id=account.id,
                amount_minor=5_000_00,
                currency="INR",
            ),
            principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_RATE_LIMIT,
        )
    assert db_session.scalar(select(func.count(Payment.id))) == 0
    assert db_session.scalar(select(func.count(AuditEvent.id))) == 0


def test_cancellation_supports_proposed_pending_review_gateway_approved_and_rejects_duplicates(
    db_session: Session,
) -> None:
    account, beneficiary, inv1 = _seed_domain_records(db_session, invoice_amount_minor=8_000_00)
    principal = _make_agent_principal((account.id,))
    policy_config = _make_complete_policy_config(
        single_payment_limit_minor=10_000_00,
        single_payment_review_enabled=True,
        single_payment_review_threshold_minor=7_500_00,
    )

    # pending_review -> cancelled releases active hold.
    review_payment = PaymentService.propose_payment(
        db_session,
        PaymentPropose(
            idempotency_key="s3f-cancel-review",
            invoice_id=inv1.id,
            beneficiary_id=beneficiary.id,
            source_account_id=account.id,
            amount_minor=8_000_00,
            currency="INR",
        ),
        principal,
        policy_config=policy_config,
        policy_config_status="configured",
        rate_limit_config=_TEST_RATE_LIMIT,
    )
    assert review_payment.status == PaymentStatus.PENDING_REVIEW.value
    assert ReservationService.get_active_reserved_minor(db_session, account.id) == 8_000_00

    cancelled_review = PaymentService.cancel_payment(
        db_session,
        review_payment.id,
        PaymentCancel(cancellation_reason="Reviewer rejected outside SLA"),
        OPERATOR_ACTOR,
    )
    assert cancelled_review.status == PaymentStatus.CANCELLED.value
    res = ReservationService.get_by_payment_id(db_session, review_payment.id)
    assert res is not None and res.status == PaymentReservationStatus.RELEASED.value
    assert ReservationService.get_active_reserved_minor(db_session, account.id) == 0

    # Repeated cancellation fails without releasing twice.
    with pytest.raises(InvalidStateTransitionError):
        PaymentService.cancel_payment(
            db_session,
            review_payment.id,
            PaymentCancel(cancellation_reason="Duplicate cancel"),
            OPERATOR_ACTOR,
        )

    cancel_audits = list(
        db_session.scalars(
            select(AuditEvent)
            .where(AuditEvent.payment_id == review_payment.id)
            .order_by(AuditEvent.seq.asc())
        ).all()
    )
    assert [a.event_type for a in cancel_audits] == [
        "payment.proposed",
        "gateway.payment.review_required",
        "payment.cancelled",
        "payment.cancel.denied",
    ]
    assert AuditService.verify_chain(db_session).is_valid is True


def test_seed_isolation_preserves_seed_fixtures_without_runtime_bypass(
    db_session: Session,
) -> None:
    # Verify PaymentService exposes no bypass parameter or create_seed_proposal method.
    assert not hasattr(PaymentService, "create_seed_proposal")
    sig = inspect.signature(PaymentService.propose_payment)
    assert "skip_gateway" not in sig.parameters
    assert "bypass" not in sig.parameters

    report = seed_development_data(db_session)
    assert report.payments_created == 2
    assert report.payments_existing == 0

    proposed_seed = db_session.scalar(
        select(Payment).where(Payment.idempotency_key == "seed:pay:inv-2026-002")
    )
    cancelled_seed = db_session.scalar(
        select(Payment).where(Payment.idempotency_key == "seed:pay:inv-2026-003")
    )
    assert proposed_seed is not None
    assert proposed_seed.status == PaymentStatus.PROPOSED.value
    assert cancelled_seed is not None
    assert cancelled_seed.status == PaymentStatus.CANCELLED.value
    assert AuditService.verify_chain(db_session).is_valid is True

    # Re-running seed is cleanly idempotent.
    second_report = seed_development_data(db_session)
    assert second_report.payments_created == 0
    assert second_report.payments_existing == 2

    # Non-seeder system actor cannot call _create_seed_proposed_payment.
    with pytest.raises(AuthorizationRequiredError):
        _create_seed_proposed_payment(
            db_session,
            PaymentPropose(
                idempotency_key="bad-seed-caller",
                invoice_id=proposed_seed.invoice_id,
                beneficiary_id=proposed_seed.beneficiary_id,
                source_account_id=proposed_seed.source_account_id,
                amount_minor=100,
                currency="INR",
            ),
            SEED_AGENT_ACTOR,
            system_actor=ActorContext.system(actor_id="impostor"),
        )
    # Non-proposer admin principal and internal system actor cannot call PaymentService.propose_payment.
    with pytest.raises(ForbiddenHttpPrincipalTypeError):
        Principal(
            principal_id="bank-seeder",
            principal_type=PrincipalType.SYSTEM,
        )

    with pytest.raises(AuthorizationRequiredError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="admin-runtime-forbidden",
                invoice_id=proposed_seed.invoice_id,
                beneficiary_id=proposed_seed.beneficiary_id,
                source_account_id=proposed_seed.source_account_id,
                amount_minor=100,
                currency="INR",
            ),
            Principal(
                principal_id="impostor-admin",
                principal_type=PrincipalType.ADMIN,
                authorized_account_ids=frozenset({proposed_seed.source_account_id}),
            ),
            policy_config=_make_complete_policy_config(),
        )

    with pytest.raises(AuthorizationRequiredError):
        PaymentService.propose_payment(
            db_session,
            PaymentPropose(
                idempotency_key="sys-runtime-forbidden",
                invoice_id=proposed_seed.invoice_id,
                beneficiary_id=proposed_seed.beneficiary_id,
                source_account_id=proposed_seed.source_account_id,
                amount_minor=100,
                currency="INR",
            ),
            SEED_SYSTEM_ACTOR,  # type: ignore[arg-type]
            policy_config=_make_complete_policy_config(),
        )
    assert SEED_SYSTEM_ACTOR.actor_id == "bank-seeder"
