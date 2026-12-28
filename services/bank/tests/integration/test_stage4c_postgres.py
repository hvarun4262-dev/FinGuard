"""Live PostgreSQL integration tests for Stage 4C approvals and Gate A reviews.

Skipped unless ``FINGUARD_BANK_TEST_POSTGRES_URL``,
``FINGUARD_BANK_TEST_MIGRATOR_URL``, and ``FINGUARD_BANK_TEST_RUNTIME_URL``
are configured targeting ``finguard_bank_test``.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import Principal, PrincipalType
from app.db import create_session_factory
from app.exceptions import ConflictError, InvalidStateTransitionError
from app.models import (
    Approval,
    AuditEvent,
    Beneficiary,
    Invoice,
    Payment,
    PaymentReservation,
    ReviewClearance,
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
    ReviewPhase,
    SigningAlgorithm,
    SigningKeyStatus,
    TransactionType,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.account import AccountCreate
from app.schemas.approval import (
    ApprovalRevokeRequest,
    PaymentApproveRequest,
    PaymentReviewRequest,
)
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentCancel
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from app.services.payment_service import PaymentService
from tests.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

_PG_TEST_SECRET_HEX = "dd" * 32


def _make_keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="pg4c-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_PG_TEST_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="pg4c-k1",
    )


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="pg4c-policy-v1",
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


def _seed_pg_payment(
    session: Session,
    *,
    status: PaymentStatus = PaymentStatus.GATEWAY_APPROVED,
    event_type: str = "gateway.payment.allowed",
    outcome: AuditOutcome = AuditOutcome.ALLOWED,
    proposed_by_id: str = "op-pg-1",
) -> uuid.UUID:
    policy_cfg = _policy_config()
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    # Create accounts at zero balance and fund via double-entry ledger posting to
    # satisfy trg_accounts_reconcile_balance (0006_ledger_reconciliation).
    clearing = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"CL-PG-{uuid.uuid4().hex[:8]}",
            owner_name="PG Clearing",
            account_type=AccountType.CLEARING,
            currency="INR",
        ),
        seed_actor,
    )
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-PG-{uuid.uuid4().hex[:8]}",
            owner_name="PG Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-pg-fund-{uuid.uuid4().hex[:10]}",
            source_account_id=clearing.id,
            destination_account_id=account.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=5_000_000,
            currency="INR",
            description="PG Stage 4C opening balance funding",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-PG-{uuid.uuid4().hex[:8]}",
        legal_name="PG Vendor Pvt Ltd",
        display_name="PG Vendor",
        bank_name="Synthetic PG Bank",
        bank_account_number=f"8811{uuid.uuid4().hex[:8]}",
        routing_code=f"SPGB{uuid.uuid4().hex[:7]}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        # Must reflect current UTC within ±5s to satisfy trg_beneficiaries_insert_allowlisted_at (0010).
        allowlisted_at=now,
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    invoice = Invoice(
        invoice_number=f"INV-PG-{uuid.uuid4().hex[:8]}",
        beneficiary_id=beneficiary.id,
        amount_minor=200_000,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="PG Stage 4C invoice",
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    session.add_all([beneficiary, invoice])
    session.flush()
    payment = Payment(
        payment_reference=f"PAY-PG-{uuid.uuid4().hex[:8]}",
        idempotency_key=f"idem-pg-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=200_000,
        currency="INR",
        # Must insert as 'proposed' to satisfy trg_payments_enforce_initial_state (0009).
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id=proposed_by_id,
        purpose="PG Stage 4C payout",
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
    payment.status = status.value
    payment.gateway_decision_audit_id = gw_audit.id
    payment.updated_at = now
    session.flush()
    session.add(
        PaymentReservation(
            payment_id=payment.id,
            source_account_id=account.id,
            amount_minor=200_000,
            currency="INR",
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=now,
            released_at=None,
        )
    )
    session.commit()
    return payment.id


_PG_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test."
)


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_concurrent_approvals_allow_exactly_one_active_approval(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Two concurrent approve calls on the same payment serialize cleanly under row locks."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()

    with sf() as session:
        payment_id = _seed_pg_payment(session)

    def _attempt(approver_id: str) -> str:
        with sf() as s:
            try:
                ApprovalService.approve_payment(
                    s,
                    payment_id,
                    PaymentApproveRequest(),
                    Principal(principal_id=approver_id, principal_type=PrincipalType.APPROVER),
                    approval_keyring=keyring,
                )
                return "approved"
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = sorted(pool.map(_attempt, ("appr-pg-1", "appr-pg-2")))

    assert outcomes == ["approved", "conflict"]

    with sf() as session:
        approvals = list(
            session.scalars(select(Approval).where(Approval.payment_id == payment_id)).all()
        )
        assert len(approvals) == 1
        assert approvals[0].status == ApprovalStatus.ACTIVE.value
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_gate_a_clearance_approval_revocation_and_audit_chain(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """End-to-end Gate A -> Approval -> Revocation commits cleanly under runtime role."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    ga = Principal(principal_id="appr-pg-ga", principal_type=PrincipalType.APPROVER)
    approver = Principal(principal_id="appr-pg-a", principal_type=PrincipalType.APPROVER)

    with sf() as session:
        payment_id = _seed_pg_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            event_type="gateway.payment.review_required",
            outcome=AuditOutcome.INFO,
        )
        pkg = ApprovalService.get_gate_a_review_package(session, payment_id, ga)
        ga_resp = ApprovalService.submit_gate_a_review(
            session,
            payment_id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="PG Gate A clearance",
                expected_payload_hash=pkg.bound_payload_hash,
            ),
            ga,
        )
        assert ga_resp.payment_status == PaymentStatus.GATEWAY_APPROVED

        appr_resp = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
        )
        assert appr_resp.payment_status == PaymentStatus.APPROVED

        rev_resp = ApprovalService.revoke_approval(
            session,
            appr_resp.approval.id,
            ApprovalRevokeRequest(revocation_reason="PG revocation"),
            approver,
        )
        assert rev_resp.payment_status == PaymentStatus.CANCELLED
        assert rev_resp.reservation_released is True
        assert AuditService.verify_chain(session).is_valid is True

        # Verify DB records match expected terminal states.
        rc = session.get(ReviewClearance, ga_resp.review_clearance.id)
        ap = session.get(Approval, appr_resp.approval.id)
        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        assert rc is not None and rc.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value
        assert rc.status == ReviewClearanceStatus.CLEARED.value
        assert ap is not None and ap.status == ApprovalStatus.REVOKED.value
        assert res is not None and res.status == PaymentReservationStatus.RELEASED.value


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_db_sod_trigger_still_blocks_direct_self_approval_insert(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """PostgreSQL trigger independently rejects P == A even if service layer is bypassed."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    now = clock.utc_now()

    with sf() as session:
        payment_id = _seed_pg_payment(session, proposed_by_id="pg-same-id")
        payment = session.get(Payment, payment_id)
        assert payment is not None and payment.gateway_decision_audit_id is not None

        audit_ev = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.approved",
                outcome=AuditOutcome.ALLOWED,
                actor_type=PrincipalType.APPROVER.value,
                actor_id="pg-same-id",
                payment_id=payment_id,
                details={"probe": "db_sod"},
            ),
        )
        session.add(
            Approval(
                payment_id=payment_id,
                gateway_decision_audit_id=payment.gateway_decision_audit_id,
                canonical_version="finguard.approval.v1",
                canonical_payload_json={"probe": True},
                payload_hash="a" * 64,
                signing_algorithm="HMAC-SHA256",
                key_id="pg4c-k1",
                signature="b" * 64,
                approver_type="approver",
                approver_id="pg-same-id",
                status=ApprovalStatus.ACTIVE.value,
                issued_at=now,
                expires_at=now + timedelta(seconds=900),
                audit_event_id=audit_ev.id,
                updated_at=now,
            )
        )
        from sqlalchemy.exc import DBAPIError

        with pytest.raises(DBAPIError, match="SoD violation"):
            session.flush()
        session.rollback()


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_concurrent_revocations_allow_exactly_one_revocation(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Two concurrent revocation calls serialize cleanly with one success and one conflict."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()

    with sf() as session:
        payment_id = _seed_pg_payment(session)
        appr = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            Principal(principal_id="appr-pg-issuer", principal_type=PrincipalType.APPROVER),
            approval_keyring=keyring,
        )
        approval_id = appr.approval.id

    def _revoke(actor_id: str) -> str:
        with sf() as s:
            try:
                ApprovalService.revoke_approval(
                    s,
                    approval_id,
                    ApprovalRevokeRequest(revocation_reason=f"Revoked by {actor_id}"),
                    Principal(principal_id=actor_id, principal_type=PrincipalType.APPROVER),
                )
                return "revoked"
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = sorted(pool.map(_revoke, ("appr-pg-issuer", "appr-pg-peer")))

    assert outcomes == ["conflict", "revoked"]
    with sf() as session:
        rev_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment_id,
                    AuditEvent.event_type == "payment.approval.revoked",
                )
            ).all()
        )
        assert len(rev_events) == 1
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_admin_emergency_cancel_revokes_approval_and_releases_reservation(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Admin cancellation of an approved payment performs admin_emergency revocation atomically."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    approver = Principal(principal_id="appr-pg-issuer", principal_type=PrincipalType.APPROVER)
    admin = Principal(principal_id="admin-pg-1", principal_type=PrincipalType.ADMIN)

    with sf() as session:
        payment_id = _seed_pg_payment(session)
        appr = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
        )
        cancelled = PaymentService.cancel_payment(
            session,
            payment_id,
            PaymentCancel(cancellation_reason="Emergency PG security freeze"),
            ActorContext.from_principal(admin),
        )
        assert cancelled.status == PaymentStatus.CANCELLED.value

        stored_approval = session.get(Approval, appr.approval.id)
        assert stored_approval is not None
        assert stored_approval.status == ApprovalStatus.REVOKED.value
        assert stored_approval.revoked_at is not None

        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        assert res is not None
        assert res.status == PaymentReservationStatus.RELEASED.value
        assert res.released_at is not None

        em_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment_id,
                    AuditEvent.event_type == "payment.approval.emergency_revoked",
                )
            ).all()
        )
        assert len(em_events) == 1
        assert em_events[0].actor_id == "admin-pg-1"
        assert em_events[0].details["revocation_kind"] == "admin_emergency"
        assert em_events[0].details["revocation_reason"] == "Emergency PG security freeze"
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_operator_cancel_revokes_approval_with_payment_cancelled_kind(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Operator cancellation of an approved payment revokes using payment_cancelled kind."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    approver = Principal(principal_id="appr-pg-issuer", principal_type=PrincipalType.APPROVER)
    operator = Principal(principal_id="op-pg-cancel", principal_type=PrincipalType.OPERATOR)

    with sf() as session:
        payment_id = _seed_pg_payment(session)
        appr = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
        )
        cancelled = PaymentService.cancel_payment(
            session,
            payment_id,
            PaymentCancel(cancellation_reason="Vendor withdrew PG invoice"),
            ActorContext.from_principal(operator),
        )
        assert cancelled.status == PaymentStatus.CANCELLED.value

        stored_approval = session.get(Approval, appr.approval.id)
        assert stored_approval is not None
        assert stored_approval.status == ApprovalStatus.REVOKED.value
        assert stored_approval.revoked_at is not None

        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        assert res is not None
        assert res.status == PaymentReservationStatus.RELEASED.value
        assert res.released_at is not None

        rev_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment_id,
                    AuditEvent.event_type == "payment.approval.revoked",
                )
            ).all()
        )
        assert len(rev_events) == 1
        assert rev_events[0].actor_id == "op-pg-cancel"
        assert rev_events[0].details["revocation_kind"] == "payment_cancelled"
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None,
    reason=_PG_SKIP_REASON,
)
def test_postgres_gate_a_rejection_persists_review_releases_reservation_and_audits(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Gate A rejection atomically rejects payment, releases reservation, and audits details."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    ga = Principal(principal_id="appr-pg-ga", principal_type=PrincipalType.APPROVER)

    with sf() as session:
        payment_id = _seed_pg_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            event_type="gateway.payment.review_required",
            outcome=AuditOutcome.INFO,
        )
        resp = ApprovalService.submit_gate_a_review(
            session,
            payment_id,
            PaymentReviewRequest(
                decision="rejected",
                decision_reason="PG overdue invoice disputed",
            ),
            ga,
        )
        assert resp.payment_status == PaymentStatus.REJECTED
        assert resp.reservation_released is True

        payment = session.get(Payment, payment_id)
        assert payment is not None
        assert payment.status == PaymentStatus.REJECTED.value

        rc = session.get(ReviewClearance, resp.review_clearance.id)
        assert rc is not None
        assert rc.status == ReviewClearanceStatus.REJECTED.value
        assert rc.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value
        assert rc.approval_id is None

        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        assert res is not None
        assert res.status == PaymentReservationStatus.RELEASED.value
        assert res.released_at is not None

        rej_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment_id,
                    AuditEvent.event_type == "gateway.payment.review_rejected",
                )
            ).all()
        )
        assert len(rej_events) == 1
        assert rej_events[0].id == rc.audit_event_id
        assert rej_events[0].details["reservation_released"] is True
        assert rej_events[0].details["reservation_id"] == str(res.id)
        assert AuditService.verify_chain(session).is_valid is True
