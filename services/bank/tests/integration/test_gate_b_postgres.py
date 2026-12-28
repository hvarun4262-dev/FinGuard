"""Live PostgreSQL integration tests for Stage 4D Gate B pre-execution review.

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
from sqlalchemy.exc import DBAPIError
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
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from tests.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

_PG_SECRET_HEX = "ff" * 32
_PG_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test."
)
_SKIP_PG = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)


def _make_keyring() -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="pg4d-k1",
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_PG_SECRET_HEX}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="pg4d-k1",
    )


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="pg4d-policy-v1",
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
    proposed_by_id: str = "op-pg-4d",
) -> uuid.UUID:
    policy_cfg = _policy_config()
    seed_actor = ActorContext.system(actor_id="bank-seeder")
    clearing = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"CL-4D-{uuid.uuid4().hex[:8]}",
            owner_name="PG 4D Clearing",
            account_type=AccountType.CLEARING,
            currency="INR",
        ),
        seed_actor,
    )
    account = AccountService.create_account(
        session,
        AccountCreate(
            account_number=f"OP-4D-{uuid.uuid4().hex[:8]}",
            owner_name="PG 4D Ops",
            account_type=AccountType.OPERATING,
            currency="INR",
        ),
        seed_actor,
    )
    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key=f"seed-4d-fund-{uuid.uuid4().hex[:10]}",
            source_account_id=clearing.id,
            destination_account_id=account.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=5_000_000,
            currency="INR",
            description="PG Stage 4D opening balance funding",
        ),
        seed_actor,
    )
    now = clock.utc_now()
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-4D-{uuid.uuid4().hex[:8]}",
        legal_name="PG 4D Vendor Pvt Ltd",
        display_name="PG 4D Vendor",
        bank_name="Synthetic PG Bank",
        bank_account_number=f"7711{uuid.uuid4().hex[:8]}",
        routing_code=f"SP4D{uuid.uuid4().hex[:7]}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now,
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    invoice = Invoice(
        invoice_number=f"INV-4D-{uuid.uuid4().hex[:8]}",
        beneficiary_id=beneficiary.id,
        amount_minor=200_000,
        currency="INR",
        issued_date=now.date() - timedelta(days=2),
        due_date=now.date() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="PG Stage 4D invoice",
        created_by="admin-pg",
        created_at=now,
        updated_at=now,
    )
    session.add_all([beneficiary, invoice])
    session.flush()
    payment = Payment(
        payment_reference=f"PAY-4D-{uuid.uuid4().hex[:8]}",
        idempotency_key=f"idem-4d-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=200_000,
        currency="INR",
        status=PaymentStatus.PROPOSED.value,
        proposed_by_type=PrincipalType.OPERATOR.value,
        proposed_by_id=proposed_by_id,
        purpose="PG Stage 4D payout",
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


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_gate_a_approval_gate_b_clearance_and_revocation_invalidation(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Gate A -> Approval -> Gate B clearance -> Approval revocation invalidates Gate B."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    ga = Principal(principal_id="appr-4d-ga", principal_type=PrincipalType.APPROVER)
    approver = Principal(principal_id="appr-4d-a", principal_type=PrincipalType.APPROVER)
    reviewer = Principal(principal_id="appr-4d-r", principal_type=PrincipalType.APPROVER)

    with sf() as session:
        payment_id = _seed_pg_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            event_type="gateway.payment.review_required",
            outcome=AuditOutcome.INFO,
        )
        pkg_a = ApprovalService.get_gate_a_review_package(session, payment_id, ga)
        ga_resp = ApprovalService.submit_gate_a_review(
            session,
            payment_id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="PG Gate A clear",
                expected_payload_hash=pkg_a.bound_payload_hash,
            ),
            ga,
        )
        appr = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
        )
        pkg_b = ApprovalService.get_gate_b_review_package(
            session, payment_id, reviewer, approval_keyring=keyring
        )
        assert pkg_b.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW
        assert pkg_b.gate_a_clearance is not None
        assert pkg_b.gate_a_clearance.id == ga_resp.review_clearance.id

        gb_resp = ApprovalService.submit_gate_b_review(
            session,
            payment_id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="PG Gate B clear",
                expected_payload_hash=appr.approval.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=900,
        )
        assert gb_resp.payment_status == PaymentStatus.APPROVED
        assert gb_resp.review_clearance.status == ReviewClearanceStatus.CLEARED
        assert gb_resp.review_clearance.expires_at <= appr.approval.expires_at

        rev = ApprovalService.revoke_approval(
            session,
            appr.approval.id,
            ApprovalRevokeRequest(revocation_reason="Revoke invalidates PG Gate B"),
            approver,
        )
        assert rev.invalidated_review_clearance_ids == (gb_resp.review_clearance.id,)
        rc_b = session.get(ReviewClearance, gb_resp.review_clearance.id)
        rc_a = session.get(ReviewClearance, ga_resp.review_clearance.id)
        assert rc_b is not None and rc_b.status == ReviewClearanceStatus.INVALIDATED.value
        assert rc_a is not None and rc_a.status == ReviewClearanceStatus.CLEARED.value
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_gate_b_rejection_revokes_approval_releases_hold_and_keeps_chain_valid(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Gate B rejection transitions approved -> rejected, revokes approval, releases reservation."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    approver = Principal(principal_id="appr-4d-a", principal_type=PrincipalType.APPROVER)
    reviewer = Principal(principal_id="appr-4d-r", principal_type=PrincipalType.APPROVER)

    with sf() as session:
        payment_id = _seed_pg_payment(session)
        appr = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
        )
        rej = ApprovalService.submit_gate_b_review(
            session,
            payment_id,
            PaymentReviewRequest(
                decision="rejected",
                decision_reason="PG Gate B rejection reason",
            ),
            reviewer,
            approval_keyring=keyring,
        )
        assert rej.payment_status == PaymentStatus.REJECTED
        assert rej.approval_status == ApprovalStatus.REVOKED
        assert rej.approval_revoked is True
        assert rej.reservation_released is True

        payment = session.get(Payment, payment_id)
        stored_approval = session.get(Approval, appr.approval.id)
        rc = session.get(ReviewClearance, rej.review_clearance.id)
        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment_id)
        )
        assert payment is not None and payment.status == PaymentStatus.REJECTED.value
        assert payment.approval_id == appr.approval.id
        assert stored_approval is not None and stored_approval.status == ApprovalStatus.REVOKED.value
        assert rc is not None and rc.status == ReviewClearanceStatus.REJECTED.value
        assert res is not None and res.status == PaymentReservationStatus.RELEASED.value
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_db_triggers_reject_invalid_gate_b_writes_and_sod_violations(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """PostgreSQL triggers reject P==R, A==R, GA==R, wrong hash, and expiry > approval.expires_at."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    ga = Principal(principal_id="appr-4d-ga", principal_type=PrincipalType.APPROVER)
    approver = Principal(principal_id="appr-4d-a", principal_type=PrincipalType.APPROVER)

    with sf() as session:
        payment_id = _seed_pg_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            event_type="gateway.payment.review_required",
            outcome=AuditOutcome.INFO,
            proposed_by_id="pg-4d-prop",
        )
        pkg_a = ApprovalService.get_gate_a_review_package(session, payment_id, ga)
        ApprovalService.submit_gate_a_review(
            session,
            payment_id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="PG GA clear for trigger probe",
                expected_payload_hash=pkg_a.bound_payload_hash,
            ),
            ga,
        )
        appr = ApprovalService.approve_payment(
            session,
            payment_id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
        )
        payment = session.get(Payment, payment_id)
        assert payment is not None and payment.gateway_decision_audit_id is not None
        gateway_audit_id_val = payment.gateway_decision_audit_id
        approval_id_val = appr.approval.id
        payload_hash_val = appr.approval.payload_hash
        approval_expires_val = appr.approval.expires_at
        now = clock.utc_now()
        probe_audit = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.review.cleared",
                outcome=AuditOutcome.ALLOWED,
                actor_type=PrincipalType.APPROVER.value,
                actor_id="pg-probe",
                payment_id=payment_id,
                details={"probe": True},
            ),
        )
        probe_audit_id_val = probe_audit.id
        session.commit()

        bad_cases = [
            ("pg-4d-prop", payload_hash_val, approval_expires_val, "SoD"),
            ("appr-4d-a", payload_hash_val, approval_expires_val, "SoD"),
            ("appr-4d-ga", payload_hash_val, approval_expires_val, "SoD"),
            ("appr-4d-r", "0" * 64, approval_expires_val, "bound_payload_hash"),
            (
                "appr-4d-r",
                payload_hash_val,
                approval_expires_val + timedelta(seconds=60),
                "expires_at",
            ),
        ]
        for reviewer_id, bound_hash, exp_at, err_match in bad_cases:
            session.add(
                ReviewClearance(
                    payment_id=payment_id,
                    review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
                    approval_id=approval_id_val,
                    gateway_decision_audit_id=gateway_audit_id_val,
                    bound_payload_hash=bound_hash,
                    reviewer_type=PrincipalType.APPROVER.value,
                    reviewer_id=reviewer_id,
                    status=ReviewClearanceStatus.CLEARED.value,
                    decision_reason="Trigger probe",
                    reviewed_at=now,
                    expires_at=exp_at,
                    audit_event_id=probe_audit_id_val,
                    updated_at=now,
                )
            )
            with pytest.raises(DBAPIError, match=err_match):
                session.flush()
            session.rollback()

        # Existing Gate A phase constraint: Gate A cannot carry an approval_id.
        session.add(
            ReviewClearance(
                payment_id=payment_id,
                review_phase=ReviewPhase.GATEWAY_EXCEPTION_REVIEW.value,
                approval_id=approval_id_val,
                gateway_decision_audit_id=gateway_audit_id_val,
                bound_payload_hash=payload_hash_val,
                reviewer_type=PrincipalType.APPROVER.value,
                reviewer_id="appr-4d-other",
                status=ReviewClearanceStatus.CLEARED.value,
                decision_reason="Illegal Gate A with approval_id",
                reviewed_at=now,
                expires_at=approval_expires_val,
                audit_event_id=probe_audit_id_val,
                updated_at=now,
            )
        )
        with pytest.raises(DBAPIError):
            session.flush()
        session.rollback()


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_concurrent_gate_b_clear_and_reject_and_revocation(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Concurrent Gate B submissions and concurrent approval revocation serialize cleanly."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    approver = Principal(principal_id="appr-4d-a", principal_type=PrincipalType.APPROVER)

    # 1. Concurrent Gate B clear vs clear -> exactly one cleared, one conflict.
    with sf() as session:
        p1 = _seed_pg_payment(session)
        a1 = ApprovalService.approve_payment(
            session, p1, PaymentApproveRequest(), approver, approval_keyring=keyring
        )

    def _clear(rid: str) -> str:
        with sf() as s:
            try:
                ApprovalService.submit_gate_b_review(
                    s,
                    p1,
                    PaymentReviewRequest(
                        decision="cleared",
                        decision_reason=f"Concurrent clear by {rid}",
                        expected_payload_hash=a1.approval.payload_hash,
                    ),
                    Principal(principal_id=rid, principal_type=PrincipalType.APPROVER),
                    approval_keyring=keyring,
                )
                return "cleared"
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes_cc = sorted(pool.map(_clear, ("appr-4d-r1", "appr-4d-r2")))
    assert outcomes_cc == ["cleared", "conflict"]

    # 2. Concurrent Gate B clear vs approval revocation -> never leaves stale cleared Gate B.
    with sf() as session:
        p2 = _seed_pg_payment(session)
        a2 = ApprovalService.approve_payment(
            session, p2, PaymentApproveRequest(), approver, approval_keyring=keyring
        )

    def _race_op(kind: str) -> str:
        with sf() as s:
            try:
                if kind == "clear":
                    ApprovalService.submit_gate_b_review(
                        s,
                        p2,
                        PaymentReviewRequest(
                            decision="cleared",
                            decision_reason="Race clear",
                            expected_payload_hash=a2.approval.payload_hash,
                        ),
                        Principal(principal_id="appr-4d-r", principal_type=PrincipalType.APPROVER),
                        approval_keyring=keyring,
                    )
                    return "cleared"
                ApprovalService.revoke_approval(
                    s,
                    a2.approval.id,
                    ApprovalRevokeRequest(revocation_reason="Race revoke"),
                    approver,
                )
                return "revoked"
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        race_outcomes = sorted(pool.map(_race_op, ("clear", "revoke")))
    assert "revoked" in race_outcomes

    with sf() as session:
        final_p = session.get(Payment, p2)
        final_a = session.get(Approval, a2.approval.id)
        final_res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == p2)
        )
        final_cleared_gb = list(
            session.scalars(
                select(ReviewClearance).where(
                    ReviewClearance.payment_id == p2,
                    ReviewClearance.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value,
                    ReviewClearance.status == ReviewClearanceStatus.CLEARED.value,
                )
            ).all()
        )
        assert final_p is not None and final_p.status == PaymentStatus.CANCELLED.value
        assert final_a is not None and final_a.status == ApprovalStatus.REVOKED.value
        assert final_res is not None and final_res.status == PaymentReservationStatus.RELEASED.value
        assert final_cleared_gb == []
        assert AuditService.verify_chain(session).is_valid is True

    # 3. Concurrent Gate B clear vs Gate B reject -> never creates conflicting outcomes.
    with sf() as session:
        p3 = _seed_pg_payment(session)
        a3 = ApprovalService.approve_payment(
            session, p3, PaymentApproveRequest(), approver, approval_keyring=keyring
        )

    def _clear_vs_reject(decision: str) -> str:
        with sf() as s:
            try:
                req = (
                    PaymentReviewRequest(
                        decision="cleared",
                        decision_reason="Race clear",
                        expected_payload_hash=a3.approval.payload_hash,
                    )
                    if decision == "cleared"
                    else PaymentReviewRequest(
                        decision="rejected",
                        decision_reason="Race reject",
                    )
                )
                ApprovalService.submit_gate_b_review(
                    s,
                    p3,
                    req,
                    Principal(
                        principal_id="appr-4d-r1" if decision == "cleared" else "appr-4d-r2",
                        principal_type=PrincipalType.APPROVER,
                    ),
                    approval_keyring=keyring,
                )
                return decision
            except (ConflictError, InvalidStateTransitionError):
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        cvr_outcomes = sorted(pool.map(_clear_vs_reject, ("cleared", "rejected")))
    assert cvr_outcomes in (["cleared", "conflict"], ["conflict", "rejected"])

    with sf() as session:
        gb_rows = list(
            session.scalars(
                select(ReviewClearance).where(
                    ReviewClearance.payment_id == p3,
                    ReviewClearance.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW.value,
                )
            ).all()
        )
        assert len(gb_rows) == 1
        assert AuditService.verify_chain(session).is_valid is True


@pytest.mark.postgres
@pytest.mark.skipif(_SKIP_PG, reason=_PG_SKIP_REASON)
def test_postgres_gate_b_reissue_after_expired_clearance(
    clean_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Expired Gate B clearance transitions to 'expired' so a fresh clearance can be issued."""
    _ = clean_head_postgres
    sf = create_session_factory(pg_harness.runtime_engine)
    keyring = _make_keyring()
    approver = Principal(principal_id="appr-4d-a", principal_type=PrincipalType.APPROVER)
    reviewer = Principal(principal_id="appr-4d-r", principal_type=PrincipalType.APPROVER)

    with sf() as session:
        p = _seed_pg_payment(session)
        appr = ApprovalService.approve_payment(
            session,
            p,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
            approval_ttl_seconds=900,
        )
        first = ApprovalService.submit_gate_b_review(
            session,
            p,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Short Gate B clearance",
                expected_payload_hash=appr.approval.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=60,
        )
        after_first = first.review_clearance.expires_at + timedelta(seconds=1)
        monkeypatch.setattr(clock, "utc_now", lambda: after_first)

        second = ApprovalService.submit_gate_b_review(
            session,
            p,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Reissued Gate B clearance",
                expected_payload_hash=appr.approval.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=120,
        )
        assert second.expired_review_clearance_ids == (first.review_clearance.id,)
        old_rc = session.get(ReviewClearance, first.review_clearance.id)
        new_rc = session.get(ReviewClearance, second.review_clearance.id)
        assert old_rc is not None and old_rc.status == ReviewClearanceStatus.EXPIRED.value
        assert new_rc is not None and new_rc.status == ReviewClearanceStatus.CLEARED.value
        assert AuditService.verify_chain(session).is_valid is True
