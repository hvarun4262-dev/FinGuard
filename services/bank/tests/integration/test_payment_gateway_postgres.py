"""Live PostgreSQL integration and concurrency tests for Stage 3F Gateway integration."""

from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
import os
import secrets
import threading
import time
from typing import Any
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import clock
from app.auth import Principal, PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import create_session_factory
from app.exceptions import (
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    PersistenceError,
    RateLimitExceededError,
)
from app.main import create_app
from app.models import (
    Account,
    AuditEvent,
    Beneficiary,
    Invoice,
    Payment,
    PaymentReservation,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
    TransactionType,
)
from app.policy import PolicyConfiguration, PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.beneficiary import BeneficiaryCreate
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentCancel, PaymentPropose
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.audit_service import AuditService
from app.services.beneficiary_service import BeneficiaryService
from app.services.gateway_context_service import SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE
from app.services.ledger_service import LedgerService
from app.services.payment_service import PaymentService
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig
from app.services.reservation_service import ReservationService

_TEST_PG_RATE_LIMIT = ProposalRateLimitConfig(max_attempts=100, window_seconds=60)
from tests.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

_PG_REASONS = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test to execute Stage 3F integration and concurrency tests."
)


def _skip_unless_pg_configured() -> bool:
    return (
        os.getenv(TEST_POSTGRES_URL_ENV) is None
        or os.getenv(TEST_MIGRATOR_URL_ENV) is None
        or os.getenv(TEST_RUNTIME_URL_ENV) is None
    )


def _make_pg_policy_config(
    *,
    beneficiary_cooling_off_seconds: int = 0,
    single_payment_limit_minor: int = 10_000_00,
    single_payment_review_enabled: bool = True,
    single_payment_review_threshold_minor: int = 7_500_00,
    period_spend_limit_minor: int = 25_000_00,
    spend_window_seconds: int = 86_400,
    min_account_balance_minor: int = 1_000_00,
    velocity_max_count: int = 10,
    velocity_window_seconds: int = 3_600,
    velocity_violation_verdict: PolicyVerdict = PolicyVerdict.DENY,
) -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="2026.12.19-pg-stage3f",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=beneficiary_cooling_off_seconds,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=single_payment_limit_minor,
        single_payment_review_enabled=single_payment_review_enabled,
        single_payment_review_threshold_minor=single_payment_review_threshold_minor,
        period_spend_limit_minor=period_spend_limit_minor,
        spend_window_seconds=spend_window_seconds,
        min_account_balance_minor=min_account_balance_minor,
        velocity_max_count=velocity_max_count,
        velocity_window_seconds=velocity_window_seconds,
        velocity_violation_verdict=velocity_violation_verdict,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _make_agent_principal(
    authorized_account_ids: tuple[uuid.UUID, ...],
    principal_id: str = "pg-agent-1",
) -> Principal:
    return Principal(
        principal_id=principal_id,
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset(authorized_account_ids),
    )


_PG_SETUP_ADMIN_ACTOR = ActorContext(
    actor_type=PrincipalType.ADMIN,
    actor_id="op-pg-setup",
)


def _create_pg_domain_fixtures(
    session: Session,
    *,
    balance_minor: int = 50_000_00,
    invoice_amounts: tuple[int, ...] = (5_000_00,),
    allowlisted: bool = True,
) -> tuple[Account, Beneficiary, list[Invoice]]:
    now = clock.utc_now()
    today = now.date()
    suffix = uuid.uuid4().hex[:8].upper()

    clearing_account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"CL-PG-{suffix}",
            owner_name="PG Synthetic Clearing",
            account_type=AccountType.CLEARING,
            currency="INR",
        ),
        _PG_SETUP_ADMIN_ACTOR,
    )
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-PG-{suffix}",
            owner_name="PG Synthetic Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        _PG_SETUP_ADMIN_ACTOR,
    )
    if balance_minor > 0:
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key=f"pg-seed-fund-{suffix}",
                source_account_id=clearing_account.id,
                destination_account_id=account.id,
                transaction_type=TransactionType.SIMULATED_CREDIT,
                amount_minor=balance_minor,
                currency="INR",
                description=f"Stage 3F PG fixture funding for {account.account_number}",
            ),
            _PG_SETUP_ADMIN_ACTOR,
        )

    beneficiary = BeneficiaryService.create_beneficiary(
        session,
        BeneficiaryCreate(
            beneficiary_code=f"BEN-PG-{suffix}",
            legal_name="PG Synthetic Vendor Pvt Ltd",
            display_name="PG Vendor",
            bank_name="FinGuard Sim PG Bank",
            bank_account_number=f"PGACCT{suffix}",
            routing_code=f"SBIN0PG{suffix[:2]}",
            currency="INR",
            is_allowlisted=allowlisted,
        ),
        _PG_SETUP_ADMIN_ACTOR,
    )

    invoices: list[Invoice] = []
    for idx, amount in enumerate(invoice_amounts):
        inv = Invoice(
            invoice_number=f"INV-PG-{suffix}-{idx}",
            beneficiary_id=beneficiary.id,
            amount_minor=amount,
            currency="INR",
            issued_date=today - timedelta(days=3),
            due_date=today + timedelta(days=10),
            status=InvoiceStatus.OPEN.value,
            description=f"PG synthetic invoice #{idx}",
            created_by="op-pg-setup",
            created_at=now - timedelta(days=2),
            updated_at=now - timedelta(days=1),
        )
        session.add(inv)
        invoices.append(inv)

    session.commit()
    return account, beneficiary, invoices


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_api_allow_review_deny_error_triggers_and_audit_chain(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify full HTTP Gateway enforcement under live PostgreSQL triggers & runtime role."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        account, ben_ok, invoices = _create_pg_domain_fixtures(
            session,
            balance_minor=50_000_00,
            invoice_amounts=(5_000_00, 8_000_00, 1_500_00),
            allowlisted=True,
        )
        _, ben_unver, unver_invoices = _create_pg_domain_fixtures(
            session,
            balance_minor=20_000_00,
            invoice_amounts=(2_000_00,),
            allowlisted=False,
        )
        acct_id = account.id
        ben_ok_id = ben_ok.id
        ben_unver_id = ben_unver.id
        inv_allow_id, inv_review_id, inv_cool_id = (
            invoices[0].id,
            invoices[1].id,
            invoices[2].id,
        )
        inv_deny_id = unver_invoices[0].id

    agent_token = f"pg-agent-{secrets.token_hex(20)}"
    settings = Settings(
        environment="test",
        database_url=SecretStr(clean_head_postgres.runtime_url),
        proposal_attempt_limit=100,
        proposal_attempt_window_seconds=60,
        _env_file=None,
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="pg-api-agent",
                principal_type="agent_service",
                token_digests=(SecretStr(hash_bearer_token(agent_token)),),
                authorized_account_ids=(acct_id,),
            ),
        ),
    )

    app_ok = create_app(settings=settings, policy_config=_make_pg_policy_config())
    with TestClient(app_ok) as client:
        headers = {"Authorization": f"Bearer {agent_token}"}

        r_allow = client.post(
            "/api/v1/payments",
            headers=headers,
            json={
                "idempotency_key": "pg-api-allow-1",
                "invoice_id": str(inv_allow_id),
                "beneficiary_id": str(ben_ok_id),
                "source_account_id": str(acct_id),
                "amount_minor": 5_000_00,
                "currency": "INR",
            },
        )
        assert r_allow.status_code == 201
        assert r_allow.json()["status"] == "gateway_approved"

        r_review = client.post(
            "/api/v1/payments",
            headers=headers,
            json={
                "idempotency_key": "pg-api-review-1",
                "invoice_id": str(inv_review_id),
                "beneficiary_id": str(ben_ok_id),
                "source_account_id": str(acct_id),
                "amount_minor": 8_000_00,
                "currency": "INR",
            },
        )
        assert r_review.status_code == 201
        assert r_review.json()["status"] == "pending_review"

        r_deny = client.post(
            "/api/v1/payments",
            headers=headers,
            json={
                "idempotency_key": "pg-api-deny-1",
                "invoice_id": str(inv_deny_id),
                "beneficiary_id": str(ben_unver_id),
                "source_account_id": str(acct_id),
                "amount_minor": 2_000_00,
                "currency": "INR",
            },
        )
        assert r_deny.status_code == 201
        assert r_deny.json()["status"] == "rejected"

    app_err = create_app(settings=settings, policy_config=None)
    with TestClient(app_err) as client:
        r_err = client.post(
            "/api/v1/payments",
            headers={"Authorization": f"Bearer {agent_token}"},
            json={
                "idempotency_key": "pg-api-error-1",
                "invoice_id": str(inv_deny_id),
                "beneficiary_id": str(ben_unver_id),
                "source_account_id": str(acct_id),
                "amount_minor": 2_000_00,
                "currency": "INR",
            },
        )
        assert r_err.status_code == 201
        err_json = r_err.json()
        assert err_json["status"] == "rejected"

    # Newly allowlisted beneficiary inside a 3600s cooling-off window is denied by POL-003.
    app_cool = create_app(
        settings=settings,
        policy_config=_make_pg_policy_config(beneficiary_cooling_off_seconds=3_600),
    )
    with TestClient(app_cool) as client:
        r_cool = client.post(
            "/api/v1/payments",
            headers={"Authorization": f"Bearer {agent_token}"},
            json={
                "idempotency_key": "pg-api-cool-deny-1",
                "invoice_id": str(inv_cool_id),
                "beneficiary_id": str(ben_ok_id),
                "source_account_id": str(acct_id),
                "amount_minor": 1_500_00,
                "currency": "INR",
            },
        )
        assert r_cool.status_code == 201
        cool_json = r_cool.json()
        assert cool_json["status"] == "rejected"
        assert "POLICY_VIOLATION_DENIED" in (cool_json["rejection_reason"] or "")

    with sf() as session:
        assert (
            ReservationService.get_by_payment_id(
                session, uuid.UUID(r_allow.json()["id"])
            ).status
            == PaymentReservationStatus.ACTIVE.value
        )
        assert (
            ReservationService.get_by_payment_id(
                session, uuid.UUID(r_review.json()["id"])
            ).status
            == PaymentReservationStatus.ACTIVE.value
        )
        assert (
            ReservationService.get_by_payment_id(
                session, uuid.UUID(r_deny.json()["id"])
            )
            is None
        )
        assert (
            ReservationService.get_by_payment_id(
                session, uuid.UUID(err_json["id"])
            )
            is None
        )
        err_audit = session.get(
            AuditEvent, uuid.UUID(err_json["gateway_decision_audit_id"])
        )
        assert err_audit is not None
        assert err_audit.event_type == "gateway.payment.failed_closed"
        assert err_audit.outcome == AuditOutcome.ERROR.value
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_concurrent_proposals_prevent_capacity_and_spend_overcommitment(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Two concurrent proposals sharing one operating account cannot overcommit capacity/POL-004."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        account, beneficiary, invoices = _create_pg_domain_fixtures(
            session,
            balance_minor=10_000_00,
            invoice_amounts=(5_000_00, 5_000_00),
        )
        acct_id, ben_id = account.id, beneficiary.id
        inv1_id, inv2_id = invoices[0].id, invoices[1].id

    principal = _make_agent_principal((acct_id,))
    policy_config = _make_pg_policy_config(
        single_payment_limit_minor=6_000_00,
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=9_000_00,
        min_account_balance_minor=1_000_00,
        velocity_max_count=10,
    )
    barrier = threading.Barrier(2)

    def _run_proposal(idx: int, invoice_id: uuid.UUID) -> Payment:
        with sf() as thread_session:
            barrier.wait(timeout=10.0)
            return PaymentService.propose_payment(
                thread_session,
                PaymentPropose(
                    idempotency_key=f"pg-cap-race-{idx}",
                    invoice_id=invoice_id,
                    beneficiary_id=ben_id,
                    source_account_id=acct_id,
                    amount_minor=5_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_proposal, 1, inv1_id)
        f2 = pool.submit(_run_proposal, 2, inv2_id)
        p1, p2 = f1.result(), f2.result()

    statuses = sorted([p1.status, p2.status])
    assert statuses == [
        PaymentStatus.GATEWAY_APPROVED.value,
        PaymentStatus.REJECTED.value,
    ]

    with sf() as session:
        assert ReservationService.get_active_reserved_minor(session, acct_id) == 5_000_00
        active_count = session.scalar(
            select(func.count(PaymentReservation.id)).where(
                PaymentReservation.source_account_id == acct_id,
                PaymentReservation.status == PaymentReservationStatus.ACTIVE.value,
            )
        )
        assert active_count == 1
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_concurrent_proposals_enforce_velocity_limit(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Two concurrent proposals serialize on Account lock so POL-006 velocity_max_count=1 holds."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        account, beneficiary, invoices = _create_pg_domain_fixtures(
            session,
            balance_minor=100_000_00,
            invoice_amounts=(2_000_00, 2_000_00),
        )
        acct_id, ben_id = account.id, beneficiary.id
        inv1_id, inv2_id = invoices[0].id, invoices[1].id

    principal = _make_agent_principal((acct_id,))
    policy_config = _make_pg_policy_config(
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=50_000_00,
        velocity_max_count=1,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
    )
    barrier = threading.Barrier(2)

    def _run_proposal(idx: int, invoice_id: uuid.UUID) -> Payment:
        with sf() as thread_session:
            barrier.wait(timeout=10.0)
            return PaymentService.propose_payment(
                thread_session,
                PaymentPropose(
                    idempotency_key=f"pg-vel-race-{idx}",
                    invoice_id=invoice_id,
                    beneficiary_id=ben_id,
                    source_account_id=acct_id,
                    amount_minor=2_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_proposal, 1, inv1_id)
        f2 = pool.submit(_run_proposal, 2, inv2_id)
        p1, p2 = f1.result(), f2.result()

    assert sorted([p1.status, p2.status]) == [
        PaymentStatus.GATEWAY_APPROVED.value,
        PaymentStatus.REJECTED.value,
    ]
    with sf() as session:
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_concurrent_idempotency_same_and_conflicting_and_active_invoice_race(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify concurrent duplicate idempotency_key recovery and uq_payments_active_invoice."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        acct1, ben1, invs1 = _create_pg_domain_fixtures(
            session, balance_minor=50_000_00, invoice_amounts=(3_000_00, 3_500_00)
        )
        acct2, ben2, invs2 = _create_pg_domain_fixtures(
            session, balance_minor=50_000_00, invoice_amounts=(4_000_00,)
        )
        acct1_id, ben1_id = acct1.id, ben1.id
        inv1a_id, inv1b_id = invs1[0].id, invs1[1].id
        acct2_id, ben2_id, inv2_id = acct2.id, ben2.id, invs2[0].id

    principal = _make_agent_principal((acct1_id, acct2_id))
    policy_config = _make_pg_policy_config(
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
    )

    # 1. Concurrent identical idempotency_key on same entities -> single payment/reservation/2 audits.
    barrier_same = threading.Barrier(2)

    def _same_key_proposal() -> Payment:
        with sf() as thread_session:
            barrier_same.wait(timeout=10.0)
            return PaymentService.propose_payment(
                thread_session,
                PaymentPropose(
                    idempotency_key="pg-idem-same-1",
                    invoice_id=inv1a_id,
                    beneficiary_id=ben1_id,
                    source_account_id=acct1_id,
                    amount_minor=3_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1 = pool.submit(_same_key_proposal)
        r2 = pool.submit(_same_key_proposal)
        pay_a, pay_b = r1.result(), r2.result()

    assert pay_a.id == pay_b.id
    with sf() as session:
        assert (
            session.scalar(
                select(func.count(Payment.id)).where(
                    Payment.idempotency_key == "pg-idem-same-1"
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count(PaymentReservation.id)).where(
                    PaymentReservation.payment_id == pay_a.id
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.payment_id == pay_a.id
                )
            )
            == 2
        )

    # 2. Concurrent different payloads sharing one idempotency_key across DIFFERENT accounts
    # (forces uq_payments_idempotency_key race at INSERT flush + rollback/requery recovery).
    barrier_diff = threading.Barrier(2)

    def _conflicting_key_proposal(
        account_id: uuid.UUID,
        beneficiary_id: uuid.UUID,
        invoice_id: uuid.UUID,
        amount_minor: int,
    ) -> tuple[str, Payment | Exception]:
        with sf() as thread_session:
            barrier_diff.wait(timeout=10.0)
            try:
                pay = PaymentService.propose_payment(
                    thread_session,
                    PaymentPropose(
                        idempotency_key="pg-idem-conflict-race",
                        invoice_id=invoice_id,
                        beneficiary_id=beneficiary_id,
                        source_account_id=account_id,
                        amount_minor=amount_minor,
                        currency="INR",
                    ),
                    principal,
                    policy_config=policy_config,
                    policy_config_status="configured",
                    rate_limit_config=_TEST_PG_RATE_LIMIT,
                )
                return "ok", pay
            except IdempotencyConflictError as exc:
                return "conflict", exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_c1 = pool.submit(_conflicting_key_proposal, acct1_id, ben1_id, inv1b_id, 3_500_00)
        f_c2 = pool.submit(_conflicting_key_proposal, acct2_id, ben2_id, inv2_id, 4_000_00)
        outcomes = [f_c1.result()[0], f_c2.result()[0]]

    assert sorted(outcomes) == ["conflict", "ok"]

    # 3. Concurrent different idempotency keys targeting the same open invoice (uq_payments_active_invoice).
    with sf() as session:
        shared_inv = Invoice(
            invoice_number=f"INV-PG-SHARED-{uuid.uuid4().hex[:6]}",
            beneficiary_id=ben1_id,
            amount_minor=1_500_00,
            currency="INR",
            issued_date=date.today() - timedelta(days=1),
            due_date=date.today() + timedelta(days=7),
            status=InvoiceStatus.OPEN.value,
            description="Shared invoice race",
            created_by="op-pg",
        )
        session.add(shared_inv)
        session.commit()
        shared_inv_id = shared_inv.id

    barrier_inv = threading.Barrier(2)

    def _same_invoice_race(idx: int) -> str:
        with sf() as thread_session:
            barrier_inv.wait(timeout=10.0)
            try:
                PaymentService.propose_payment(
                    thread_session,
                    PaymentPropose(
                        idempotency_key=f"pg-inv-race-{idx}",
                        invoice_id=shared_inv_id,
                        beneficiary_id=ben1_id,
                        source_account_id=acct1_id,
                        amount_minor=1_500_00,
                        currency="INR",
                    ),
                    principal,
                    policy_config=policy_config,
                    policy_config_status="configured",
                    rate_limit_config=_TEST_PG_RATE_LIMIT,
                )
                return "ok"
            except ConflictError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_inv1 = pool.submit(_same_invoice_race, 1)
        f_inv2 = pool.submit(_same_invoice_race, 2)
        inv_outcomes = sorted([f_inv1.result(), f_inv2.result()])
    assert inv_outcomes == ["conflict", "ok"]
    with sf() as session:
        assert (
            session.scalar(
                select(func.count(Payment.id)).where(
                    Payment.invoice_id == shared_inv_id,
                    Payment.status == PaymentStatus.GATEWAY_APPROVED.value,
                )
            )
            == 1
        )
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_account_freeze_and_beneficiary_deallowlist_races_use_fresh_locked_state(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify row locking prevents stale ALLOW when Account freezes or Beneficiary de-allowlists."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        acct_freeze, ben_freeze, invs_freeze = _create_pg_domain_fixtures(
            session, balance_minor=50_000_00, invoice_amounts=(2_000_00,)
        )
        acct_ben, ben_revoke, invs_ben = _create_pg_domain_fixtures(
            session, balance_minor=50_000_00, invoice_amounts=(2_000_00,)
        )
        af_id, bf_id, inf_id = acct_freeze.id, ben_freeze.id, invs_freeze[0].id
        ab_id, br_id, inb_id = acct_ben.id, ben_revoke.id, invs_ben[0].id

    principal = _make_agent_principal((af_id, ab_id))
    policy_config = _make_pg_policy_config(
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
    )

    # 1. Hold Account FOR UPDATE, freeze account, sleep briefly while proposal waits on lock, commit.
    locked_acct_event = threading.Event()

    def _freeze_account() -> None:
        with sf() as tx_session:
            locked = tx_session.scalar(
                select(Account).where(Account.id == af_id).with_for_update()
            )
            assert locked is not None
            locked_acct_event.set()
            time.sleep(0.15)
            locked.status = AccountStatus.FROZEN.value
            tx_session.commit()

    def _propose_during_freeze() -> Payment:
        assert locked_acct_event.wait(timeout=5.0)
        with sf() as p_session:
            return PaymentService.propose_payment(
                p_session,
                PaymentPropose(
                    idempotency_key="pg-freeze-race-1",
                    invoice_id=inf_id,
                    beneficiary_id=bf_id,
                    source_account_id=af_id,
                    amount_minor=2_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_freeze = pool.submit(_freeze_account)
        f_prop = pool.submit(_propose_during_freeze)
        f_freeze.result()
        frozen_payment = f_prop.result()

    assert frozen_payment.status == PaymentStatus.REJECTED.value
    assert "ACCOUNT_NOT_ACTIVE" in (frozen_payment.rejection_reason or "")

    # 2. Hold Beneficiary FOR UPDATE, revoke allowlisting, commit while proposal waits on lock.
    locked_ben_event = threading.Event()

    def _revoke_beneficiary() -> None:
        with sf() as tx_session:
            locked = tx_session.scalar(
                select(Beneficiary).where(Beneficiary.id == br_id).with_for_update()
            )
            assert locked is not None
            locked_ben_event.set()
            time.sleep(0.15)
            locked.is_allowlisted = False
            locked.allowlisted_at = None
            tx_session.commit()

    def _propose_during_revoke() -> Payment:
        assert locked_ben_event.wait(timeout=5.0)
        with sf() as p_session:
            return PaymentService.propose_payment(
                p_session,
                PaymentPropose(
                    idempotency_key="pg-ben-revoke-race-1",
                    invoice_id=inb_id,
                    beneficiary_id=br_id,
                    source_account_id=ab_id,
                    amount_minor=2_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_rev = pool.submit(_revoke_beneficiary)
        f_prop2 = pool.submit(_propose_during_revoke)
        f_rev.result()
        revoked_payment = f_prop2.result()

    assert revoked_payment.status == PaymentStatus.REJECTED.value
    assert "BENEFICIARY_NOT_ALLOWLISTED" in (revoked_payment.rejection_reason or "")
    with sf() as session:
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_rollback_concurrent_cancellation_and_pol004_consistency(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify PG rollback on audit/reservation errors, cancel concurrency, and POL-004."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        account, beneficiary, invoices = _create_pg_domain_fixtures(
            session,
            balance_minor=50_000_00,
            invoice_amounts=(4_000_00, 3_000_00),
        )
        acct_id, ben_id = account.id, beneficiary.id
        inv1_id, inv2_id = invoices[0].id, invoices[1].id
        baseline_audit_count = session.scalar(select(func.count(AuditEvent.id)))
        assert baseline_audit_count is not None and baseline_audit_count >= 1
        assert AuditService.verify_chain(session).is_valid is True

    principal = _make_agent_principal((acct_id,))
    policy_config = _make_pg_policy_config(
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
    )

    from app.services import payment_service as payment_service_mod

    # 1. Gateway audit failure rolls back payment & initial proposal audit completely.
    orig_append = payment_service_mod.AuditService.append_event

    def _boom_gateway_audit(session: Session, event_in: Any) -> AuditEvent:
        if str(event_in.event_type).startswith("gateway."):
            raise PersistenceError("forced PG gateway audit failure")
        return orig_append(session, event_in)

    monkeypatch.setattr(
        payment_service_mod.AuditService, "append_event", _boom_gateway_audit
    )
    with sf() as session:
        with pytest.raises(PersistenceError):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="pg-rollback-audit-1",
                    invoice_id=inv1_id,
                    beneficiary_id=ben_id,
                    source_account_id=acct_id,
                    amount_minor=4_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )
    monkeypatch.setattr(payment_service_mod.AuditService, "append_event", orig_append)

    with sf() as session:
        assert session.scalar(select(func.count(Payment.id))) == 0
        assert session.scalar(select(func.count(AuditEvent.id))) == baseline_audit_count
        assert AuditService.verify_chain(session).is_valid is True

    # 2. Reservation failure rolls back payment & both audit rows on PostgreSQL.
    orig_create_res = payment_service_mod.ReservationService.create_reservation

    def _boom_res(*_args: Any, **_kwargs: Any) -> Any:
        raise PersistenceError("forced PG reservation failure")

    monkeypatch.setattr(
        payment_service_mod.ReservationService, "create_reservation", _boom_res
    )
    with sf() as session:
        with pytest.raises(PersistenceError):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="pg-rollback-res-1",
                    invoice_id=inv1_id,
                    beneficiary_id=ben_id,
                    source_account_id=acct_id,
                    amount_minor=4_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=policy_config,
                policy_config_status="configured",
                rate_limit_config=_TEST_PG_RATE_LIMIT,
            )
    monkeypatch.setattr(
        payment_service_mod.ReservationService, "create_reservation", orig_create_res
    )

    with sf() as session:
        assert session.scalar(select(func.count(Payment.id))) == 0
        assert session.scalar(select(func.count(PaymentReservation.id))) == 0
        assert session.scalar(select(func.count(AuditEvent.id))) == baseline_audit_count
        assert AuditService.verify_chain(session).is_valid is True

    # 2. Propose payment cleanly, then race two concurrent cancel calls.
    with sf() as session:
        approved_pay = PaymentService.propose_payment(
            session,
            PaymentPropose(
                idempotency_key="pg-cancel-race-1",
                invoice_id=inv1_id,
                beneficiary_id=ben_id,
                source_account_id=acct_id,
                amount_minor=4_000_00,
                currency="INR",
            ),
            principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_PG_RATE_LIMIT,
        )
        approved_id = approved_pay.id

    cancel_barrier = threading.Barrier(2)
    op_actor = ActorContext(actor_type=PrincipalType.OPERATOR, actor_id="pg-op-cancel")

    def _race_cancel(idx: int) -> str:
        with sf() as thread_session:
            cancel_barrier.wait(timeout=10.0)
            try:
                PaymentService.cancel_payment(
                    thread_session,
                    approved_id,
                    PaymentCancel(cancellation_reason=f"Concurrent cancel #{idx}"),
                    op_actor,
                )
                return "cancelled"
            except InvalidStateTransitionError:
                return "denied"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_c1 = pool.submit(_race_cancel, 1)
        f_c2 = pool.submit(_race_cancel, 2)
        cancel_results = sorted([f_c1.result(), f_c2.result()])
    assert cancel_results == ["cancelled", "denied"]

    with sf() as session:
        res = ReservationService.get_by_payment_id(session, approved_id)
        assert res is not None
        assert res.status == PaymentReservationStatus.RELEASED.value
        assert ReservationService.get_active_reserved_minor(session, acct_id) == 0

        # 3. Verify POL-004 includes active hold created before window_start and excludes released hold.
        p2 = PaymentService.propose_payment(
            session,
            PaymentPropose(
                idempotency_key="pg-pol004-prewindow-1",
                invoice_id=inv2_id,
                beneficiary_id=ben_id,
                source_account_id=acct_id,
                amount_minor=3_000_00,
                currency="INR",
            ),
            principal,
            policy_config=policy_config,
            policy_config_status="configured",
            rate_limit_config=_TEST_PG_RATE_LIMIT,
        )
        now = clock.utc_now()
        summary = ReservationService.get_account_usage_summary(
            session,
            acct_id,
            window_start=now + timedelta(seconds=60),
            window_end=now + timedelta(seconds=120),
        )
        assert p2.status == PaymentStatus.GATEWAY_APPROVED.value
        assert summary.active_reserved_minor == 3_000_00
        assert summary.executed_minor == 0
        assert summary.total_usage_minor == 3_000_00
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_skip_unless_pg_configured(), reason=_PG_REASONS)
def test_pg_unauthorized_proposal_does_not_wait_on_account_lock_and_rate_limit_is_concurrent_safe(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify Issue 4 zero-lock unauthorized path and Issue 5 PG advisory-lock rate limiting."""
    assert clean_head_postgres.runtime_url is not None
    sf = create_session_factory(pg_harness.runtime_engine)
    with sf() as session:
        account, beneficiary, invoices = _create_pg_domain_fixtures(
            session,
            balance_minor=50_000_00,
            invoice_amounts=(2_000_00,),
        )
        acct_id, ben_id, inv_id = account.id, beneficiary.id, invoices[0].id

    # 1. Hold Account FOR UPDATE on a separate connection; an unauthorized principal
    #    must be rejected immediately with uniform NotFoundError without waiting on the lock.
    unauthorized_principal = _make_agent_principal((), principal_id="pg-unauth-agent")
    policy_config = _make_pg_policy_config()
    lock_acquired = threading.Event()
    release_lock = threading.Event()

    def _hold_account_lock() -> None:
        with sf() as lock_session:
            locked = lock_session.scalar(
                select(Account).where(Account.id == acct_id).with_for_update()
            )
            assert locked is not None
            lock_acquired.set()
            assert release_lock.wait(timeout=5.0)
            lock_session.rollback()

    with ThreadPoolExecutor(max_workers=1) as lock_pool:
        lock_future = lock_pool.submit(_hold_account_lock)
        assert lock_acquired.wait(timeout=5.0)
        try:
            started = time.monotonic()
            with sf() as unauth_session:
                with pytest.raises(NotFoundError) as exc_info:
                    PaymentService.propose_payment(
                        unauth_session,
                        PaymentPropose(
                            idempotency_key="pg-unauth-no-lock-1",
                            invoice_id=inv_id,
                            beneficiary_id=ben_id,
                            source_account_id=acct_id,
                            amount_minor=2_000_00,
                            currency="INR",
                        ),
                        unauthorized_principal,
                        policy_config=policy_config,
                        policy_config_status="configured",
                        rate_limit_config=_TEST_PG_RATE_LIMIT,
                    )
            elapsed = time.monotonic() - started
            assert str(exc_info.value) == SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE
            assert elapsed < 2.0
        finally:
            release_lock.set()
            lock_future.result()

    # 2. Five concurrent rejected proposals under max_attempts=2, window_seconds=60:
    #    exactly 2 pass the limiter (hitting NotFoundError), 3 get RateLimitExceededError,
    #    and at most 1 payment.proposal.rate_limited audit event is persisted.
    tight_limit = ProposalRateLimitConfig(max_attempts=2, window_seconds=60)
    limited_principal = _make_agent_principal((), principal_id="pg-rate-limited-agent")
    barrier = threading.Barrier(5)

    def _burst_attempt(idx: int) -> str:
        with sf() as burst_session:
            barrier.wait(timeout=10.0)
            try:
                PaymentService.propose_payment(
                    burst_session,
                    PaymentPropose(
                        idempotency_key=f"pg-rl-burst-{idx}",
                        invoice_id=inv_id,
                        beneficiary_id=ben_id,
                        source_account_id=acct_id,
                        amount_minor=2_000_00,
                        currency="INR",
                    ),
                    limited_principal,
                    policy_config=policy_config,
                    policy_config_status="configured",
                    rate_limit_config=tight_limit,
                )
                return "unexpected_ok"
            except NotFoundError:
                return "not_found"
            except RateLimitExceededError:
                return "rate_limited"

    with ThreadPoolExecutor(max_workers=5) as pool:
        outcomes = sorted(
            f.result() for f in [pool.submit(_burst_attempt, i) for i in range(5)]
        )
    assert outcomes == [
        "not_found",
        "not_found",
        "rate_limited",
        "rate_limited",
        "rate_limited",
    ]

    with sf() as session:
        rl_audits = session.scalar(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.event_type == "payment.proposal.rate_limited",
                AuditEvent.actor_id == "pg-rate-limited-agent",
            )
        )
        assert rl_audits == 1
        assert AuditService.verify_chain(session, batch_size=3).is_valid is True
