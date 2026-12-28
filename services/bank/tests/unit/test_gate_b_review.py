"""Unit tests for Stage 4D Gate B mandatory pre-execution review workflow."""

from collections.abc import Generator
from datetime import date, timedelta, timezone
import itertools
from types import SimpleNamespace
from typing import Any
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import ApprovalKeyring, ApprovalSigningKeyConfig
from app.auth import Principal, PrincipalType
from app.config import Settings
from app.db import Base, create_db_engine, create_session_factory
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    SeparationOfDutiesError,
    ValidationDomainError,
)
from app.models import (
    Account,
    Approval,
    AuditEvent,
    Beneficiary,
    Invoice,
    Payment,
    PaymentReservation,
    ReviewClearance,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    ApprovalStatus,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    NormalBalance,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
    SigningAlgorithm,
    SigningKeyStatus,
)
from app.policy.configuration import PolicyConfiguration
from app.policy.models import PolicyVerdict
from app.schemas.approval import (
    ApprovalRevokeRequest,
    PaymentApproveRequest,
    PaymentReviewRequest,
)
from app.schemas.audit import AuditEventCreate
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService
from app.services.reservation_service import ReservationService

# Test-only synthetic signing secret (never used in production).
_KEY_HEX_1 = "11" * 32
_SEED_SEQ = itertools.count(1)


def _make_keyring(*, key_id: str = "gb-k1") -> ApprovalKeyring:
    return ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id=key_id,
                algorithm=SigningAlgorithm.HMAC_SHA256.value,
                secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id=key_id,
    )


def _make_policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="gb-policy-v1",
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


def _principal(principal_id: str, ptype: PrincipalType) -> Principal:
    return Principal(principal_id=principal_id, principal_type=ptype)


@pytest.fixture
def db_factory() -> Generator[sessionmaker[Session], None, None]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    try:
        yield factory
    finally:
        engine.dispose()


def _seed_payment(
    session: Session,
    *,
    status: PaymentStatus = PaymentStatus.GATEWAY_APPROVED,
    gateway_event_type: str = "gateway.payment.allowed",
    gateway_outcome: AuditOutcome = AuditOutcome.ALLOWED,
    proposed_by_type: str = PrincipalType.OPERATOR.value,
    proposed_by_id: str = "op-proposer",
    amount_minor: int = 250_000,
    balance_minor: int = 1_000_000,
    with_reservation: bool = True,
    due_date: date | None = None,
) -> tuple[Account, Beneficiary, Invoice, Payment, AuditEvent]:
    now = clock.utc_now()
    policy_cfg = _make_policy_config()
    seq = next(_SEED_SEQ)
    account = Account(
        account_number=f"OP-GB-{seq:06d}",
        owner_name="Gate B Ops",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        balance_minor=balance_minor,
        status=AccountStatus.ACTIVE.value,
        created_at=now,
        updated_at=now,
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-GB-{seq:06d}",
        legal_name="Gate B Vendor Pvt Ltd",
        display_name="Gate B Vendor",
        bank_name="Synthetic Bank",
        bank_account_number=f"6655{seq:08d}",
        routing_code=f"SYGB{seq:07d}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(days=3),
        created_by="admin-seed",
        created_at=now - timedelta(days=3),
        updated_at=now - timedelta(days=3),
    )
    invoice = Invoice(
        invoice_number=f"INV-GB-{seq:06d}",
        beneficiary_id=beneficiary.id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=now.date() - timedelta(days=5),
        due_date=due_date or (now.date() + timedelta(days=10)),
        status=InvoiceStatus.OPEN.value,
        description="Gate B test invoice",
        created_by="admin-seed",
        created_at=now - timedelta(days=1),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([account, beneficiary, invoice])
    session.flush()

    payment = Payment(
        payment_reference=f"PAY-GB-{seq:06d}",
        idempotency_key=f"idem-gb-{seq:06d}-{uuid.uuid4().hex[:6]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=amount_minor,
        currency="INR",
        status=status.value,
        proposed_by_type=proposed_by_type,
        proposed_by_id=proposed_by_id,
        purpose="Gate B test payout",
        created_at=now,
        updated_at=now,
    )
    session.add(payment)
    session.flush()

    gw_audit = AuditService.append_event(
        session,
        AuditEventCreate(
            event_type=gateway_event_type,
            outcome=gateway_outcome,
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

    if with_reservation:
        session.add(
            PaymentReservation(
                payment_id=payment.id,
                source_account_id=account.id,
                amount_minor=amount_minor,
                currency="INR",
                status=PaymentReservationStatus.ACTIVE.value,
                created_at=now,
                released_at=None,
            )
        )

    session.commit()
    return account, beneficiary, invoice, payment, gw_audit


def _approve_standard(
    session: Session,
    keyring: ApprovalKeyring,
    *,
    proposer_id: str = "op-proposer",
    approver_id: str = "appr-bob",
    approval_ttl_seconds: int = 900,
) -> tuple[Account, Beneficiary, Invoice, Payment, AuditEvent, Approval]:
    account, beneficiary, invoice, payment, gw_audit = _seed_payment(
        session,
        proposed_by_id=proposer_id,
    )
    appr_resp = ApprovalService.approve_payment(
        session,
        payment.id,
        PaymentApproveRequest(),
        _principal(approver_id, PrincipalType.APPROVER),
        approval_keyring=keyring,
        approval_ttl_seconds=approval_ttl_seconds,
    )
    approval = session.get(Approval, appr_resp.approval.id)
    assert approval is not None
    return account, beneficiary, invoice, payment, gw_audit, approval


def _approve_after_gate_a(
    session: Session,
    keyring: ApprovalKeyring,
    *,
    proposer_id: str = "op-proposer",
    ga_id: str = "appr-ga",
    approver_id: str = "appr-bob",
    approval_ttl_seconds: int = 900,
    review_ttl_seconds: int = 900,
) -> tuple[Payment, Approval, ReviewClearance]:
    _, _, _, payment, _ = _seed_payment(
        session,
        status=PaymentStatus.PENDING_REVIEW,
        gateway_event_type="gateway.payment.review_required",
        gateway_outcome=AuditOutcome.INFO,
        proposed_by_id=proposer_id,
        due_date=clock.utc_now().date() - timedelta(days=2),
    )
    ga = _principal(ga_id, PrincipalType.APPROVER)
    pkg_a = ApprovalService.get_gate_a_review_package(session, payment.id, ga)
    ga_resp = ApprovalService.submit_gate_a_review(
        session,
        payment.id,
        PaymentReviewRequest(
            decision="cleared",
            decision_reason="Gate A cleared for unit test",
            expected_payload_hash=pkg_a.bound_payload_hash,
        ),
        ga,
        review_ttl_seconds=review_ttl_seconds,
    )
    appr_resp = ApprovalService.approve_payment(
        session,
        payment.id,
        PaymentApproveRequest(),
        _principal(approver_id, PrincipalType.APPROVER),
        approval_keyring=keyring,
        approval_ttl_seconds=approval_ttl_seconds,
    )
    approval = session.get(Approval, appr_resp.approval.id)
    ga_rc = session.get(ReviewClearance, ga_resp.review_clearance.id)
    assert approval is not None and ga_rc is not None
    return payment, approval, ga_rc


def test_gate_b_valid_clearance_and_status_without_gate_a(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        _, beneficiary, _, payment, gw_audit, approval = _approve_standard(session, keyring)

        pkg = ApprovalService.get_gate_b_review_package(
            session,
            payment.id,
            reviewer,
            approval_keyring=keyring,
        )
        assert pkg.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW
        assert pkg.bound_payload_hash == approval.payload_hash
        assert pkg.approval is not None
        assert pkg.approval.id == approval.id
        assert pkg.approval.signature_verification_status == "valid"
        assert pkg.gate_a_clearance is None
        assert pkg.active_review_clearance is None
        assert pkg.sod_eligibility.is_eligible is True
        assert beneficiary.bank_account_number not in pkg.beneficiary.masked_bank_account_number

        resp = ApprovalService.submit_gate_b_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Verified invoice, signature, and gateway context",
                expected_payload_hash=pkg.bound_payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=900,
        )
        assert resp.payment_status == PaymentStatus.APPROVED
        assert resp.approval_id == approval.id
        assert resp.approval_status == ApprovalStatus.ACTIVE
        assert resp.approval_revoked is False
        assert resp.reservation_released is False
        assert resp.review_clearance.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW
        assert resp.review_clearance.status == ReviewClearanceStatus.CLEARED
        assert resp.review_clearance.approval_id == approval.id
        assert resp.review_clearance.bound_payload_hash == approval.payload_hash
        assert resp.review_clearance.gateway_decision_audit_id == gw_audit.id
        assert resp.review_clearance.reviewer_id == "appr-dave"
        assert resp.review_clearance.is_expired is False

        audit_ev = session.get(AuditEvent, resp.review_clearance.audit_event_id)
        assert audit_ev is not None
        assert audit_ev.event_type == "payment.review.cleared"
        assert audit_ev.outcome == AuditOutcome.ALLOWED.value
        assert audit_ev.payment_id == payment.id
        assert audit_ev.actor_id == "appr-dave"
        assert _KEY_HEX_1 not in str(audit_ev.details)
        assert approval.signature not in str(audit_ev.details)

        status_read = ApprovalService.get_gate_b_review_status(session, payment.id)
        assert status_read is not None and status_read.id == resp.review_clearance.id
        assert status_read.status == ReviewClearanceStatus.CLEARED
        assert AuditService.verify_chain(session).is_valid is True


def test_gate_b_valid_clearance_after_gate_a_preserves_phase_separation(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        payment, approval, ga_rc = _approve_after_gate_a(session, keyring)

        pkg = ApprovalService.get_review_package(
            session, payment.id, reviewer, approval_keyring=keyring
        )
        assert pkg.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW
        assert pkg.gate_a_clearance is not None and pkg.gate_a_clearance.id == ga_rc.id
        assert pkg.sod_eligibility.is_eligible is True

        resp = ApprovalService.submit_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Independent Gate B after Gate A",
                expected_payload_hash=approval.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
        )
        assert resp.payment_status == PaymentStatus.APPROVED
        assert resp.review_clearance.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW
        assert resp.review_clearance.id != ga_rc.id
        assert AuditService.verify_chain(session).is_valid is True


def test_gate_b_rejection_transitions_to_rejected_revokes_approval_and_releases_hold(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _, approval = _approve_standard(session, keyring)

        resp = ApprovalService.submit_gate_b_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="rejected",
                decision_reason="Controller flagged payee discrepancy",
            ),
            reviewer,
            approval_keyring=keyring,
        )
        assert resp.payment_status == PaymentStatus.REJECTED
        assert resp.approval_status == ApprovalStatus.REVOKED
        assert resp.approval_revoked is True
        assert resp.reservation_released is True
        assert resp.review_clearance.status == ReviewClearanceStatus.REJECTED
        assert resp.review_clearance.review_phase == ReviewPhase.PRE_EXECUTION_REVIEW

        refreshed_payment = session.get(Payment, payment.id)
        refreshed_approval = session.get(Approval, approval.id)
        reservation = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment.id)
        )
        assert refreshed_payment is not None
        assert refreshed_payment.status == PaymentStatus.REJECTED.value
        assert refreshed_payment.approval_id == approval.id
        assert refreshed_payment.rejection_reason == "Controller flagged payee discrepancy"
        assert refreshed_approval is not None
        assert refreshed_approval.status == ApprovalStatus.REVOKED.value
        assert refreshed_approval.revoked_at is not None
        assert refreshed_approval.revocation_reason == "Controller flagged payee discrepancy"
        assert reservation is not None
        assert reservation.status == PaymentReservationStatus.RELEASED.value
        assert reservation.released_at is not None

        rej_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == payment.id,
                AuditEvent.event_type == "payment.review.rejected",
            )
        )
        rev_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == payment.id,
                AuditEvent.event_type == "payment.approval.revoked",
            )
        )
        assert rej_ev is not None
        assert rej_ev.outcome == AuditOutcome.DENIED.value
        assert rej_ev.details["reservation_released"] is True
        assert rej_ev.details["reservation_id"] == str(reservation.id)
        assert rej_ev.details["to_status"] == PaymentStatus.REJECTED.value
        assert rev_ev is not None
        assert rev_ev.details["revocation_kind"] == "gate_b_rejected"
        assert AuditService.verify_chain(session).is_valid is True

        # Repeated rejection fails closed.
        with pytest.raises(InvalidStateTransitionError):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="rejected",
                    decision_reason="Second rejection attempt",
                ),
                _principal("appr-other", PrincipalType.APPROVER),
                approval_keyring=keyring,
            )


def test_gate_b_rejects_missing_payment_and_invalid_states(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        with pytest.raises(NotFoundError):
            ApprovalService.get_gate_b_review_package(
                session, uuid.uuid4(), reviewer, approval_keyring=keyring
            )

        for bad_status in (
            PaymentStatus.PROPOSED,
            PaymentStatus.PENDING_REVIEW,
            PaymentStatus.GATEWAY_APPROVED,
            PaymentStatus.REJECTED,
            PaymentStatus.CANCELLED,
        ):
            _, _, _, payment, _ = _seed_payment(
                session,
                status=bad_status,
                gateway_event_type=(
                    "gateway.payment.review_required"
                    if bad_status == PaymentStatus.PENDING_REVIEW
                    else "gateway.payment.allowed"
                ),
                gateway_outcome=(
                    AuditOutcome.INFO
                    if bad_status == PaymentStatus.PENDING_REVIEW
                    else AuditOutcome.ALLOWED
                ),
                with_reservation=(bad_status in (PaymentStatus.PENDING_REVIEW, PaymentStatus.GATEWAY_APPROVED)),
            )
            with pytest.raises(InvalidStateTransitionError):
                ApprovalService.submit_gate_b_review(
                    session,
                    payment.id,
                    PaymentReviewRequest(
                        decision="cleared",
                        decision_reason="Invalid state",
                        expected_payload_hash="a" * 64,
                    ),
                    reviewer,
                    approval_keyring=keyring,
                )


def test_gate_b_rejects_missing_approval_wrong_payment_signature_and_payload_tampering(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    # 1. Missing approval_id on approved payment.
    with db_factory() as session:
        _, _, _, p_missing, _ = _seed_payment(session, status=PaymentStatus.APPROVED)
        with pytest.raises(ConflictError, match="approval_id"):
            ApprovalService.submit_gate_b_review(
                session,
                p_missing.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Missing approval",
                    expected_payload_hash="a" * 64,
                ),
                reviewer,
                approval_keyring=keyring,
            )

    # 2. Approval belonging to another payment (defense-in-depth beyond unique payments.approval_id).
    with db_factory() as session:
        _, _, _, _, _, appr_a = _approve_standard(session, keyring)
        _, _, _, p_b, _, _ = _approve_standard(session, keyring)
        monkeypatch.setattr(
            ApprovalService,
            "_lock_approval_row",
            staticmethod(lambda _sess, _aid: appr_a),
        )
        try:
            with pytest.raises(ApprovalSignatureError, match="does not belong"):
                ApprovalService.submit_gate_b_review(
                    session,
                    p_b.id,
                    PaymentReviewRequest(
                        decision="cleared",
                        decision_reason="Wrong payment binding",
                        expected_payload_hash=appr_a.payload_hash,
                    ),
                    reviewer,
                    approval_keyring=keyring,
                )
        finally:
            monkeypatch.undo()

    # 3. Invalid approval signature.
    with db_factory() as session:
        _, _, _, p_sig, _, appr_sig = _approve_standard(session, keyring)
        flipped = "0" if appr_sig.signature[-1] != "0" else "1"
        appr_sig.signature = appr_sig.signature[:-1] + flipped
        session.commit()
        with pytest.raises(ApprovalSignatureError):
            ApprovalService.submit_gate_b_review(
                session,
                p_sig.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Tampered signature",
                    expected_payload_hash=appr_sig.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )
        fail_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == p_sig.id,
                AuditEvent.event_type == "payment.approval.verification_failed",
            )
        )
        assert fail_ev is not None

    # 4. Modified payment payload (amount_minor tampered directly).
    with db_factory() as session:
        _, _, _, p_tamper, _, appr_tamper = _approve_standard(session, keyring)
        p_tamper.amount_minor = p_tamper.amount_minor + 100
        session.commit()
        with pytest.raises(ApprovalSignatureError):
            ApprovalService.submit_gate_b_review(
                session,
                p_tamper.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Tampered amount",
                    expected_payload_hash=appr_tamper.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )

    # 5. Missing keyring fails closed on clear; review package reports key_unavailable.
    with db_factory() as session:
        _, _, _, p_nokey, _, appr_nokey = _approve_standard(session, keyring)
        pkg = ApprovalService.get_gate_b_review_package(
            session, p_nokey.id, reviewer, approval_keyring=None
        )
        assert pkg.approval is not None
        assert pkg.approval.signature_verification_status == "key_unavailable"
        with pytest.raises(ApprovalKeyUnavailableError):
            ApprovalService.submit_gate_b_review(
                session,
                p_nokey.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Missing keyring",
                    expected_payload_hash=appr_nokey.payload_hash,
                ),
                reviewer,
                approval_keyring=None,
            )


def test_gate_b_rejects_expired_and_revoked_approvals_without_mutating_expired_to_revoked(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    # 1. Approval expires before Gate B review (both clear and reject fail closed).
    with db_factory() as session:
        _, _, _, payment, _, approval = _approve_standard(
            session, keyring, approval_ttl_seconds=60
        )
        future = approval.expires_at.replace(tzinfo=timezone.utc) + timedelta(seconds=1)
        monkeypatch.setattr(clock, "utc_now", lambda: future)
        with pytest.raises(ApprovalExpiredError):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Expired approval clear attempt",
                    expected_payload_hash=approval.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )
        with pytest.raises(ApprovalExpiredError):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="rejected",
                    decision_reason="Expired approval reject attempt",
                ),
                reviewer,
                approval_keyring=keyring,
            )
        # Lazy expiry must NOT rewrite expired approval into revoked.
        refreshed = session.get(Approval, approval.id)
        assert refreshed is not None and refreshed.status == ApprovalStatus.ACTIVE.value
        assert refreshed.revoked_at is None
    monkeypatch.undo()

    # 2. Revoked approval before Gate B review fails closed.
    with db_factory() as session:
        _, _, _, p_rev, _, appr_rev = _approve_standard(session, keyring)
        appr_rev.status = ApprovalStatus.REVOKED.value
        appr_rev.revoked_at = clock.utc_now()
        appr_rev.revocation_reason = "Revoked before review"
        session.commit()
        with pytest.raises(ConflictError, match="revoked"):
            ApprovalService.submit_gate_b_review(
                session,
                p_rev.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Revoked approval attempt",
                    expected_payload_hash=appr_rev.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )


def test_gate_b_enforces_gate_a_presence_expiry_and_bindings(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    # 1. Expired Gate A clearance blocks Gate B clearance.
    with db_factory() as session:
        payment, approval, ga_rc = _approve_after_gate_a(
            session, keyring, approval_ttl_seconds=900, review_ttl_seconds=60
        )
        past_ga = ga_rc.expires_at.replace(tzinfo=timezone.utc) + timedelta(seconds=1)
        monkeypatch.setattr(clock, "utc_now", lambda: past_ga)
        with pytest.raises(ApprovalExpiredError, match="Gate A"):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Gate A already expired",
                    expected_payload_hash=approval.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )
    monkeypatch.undo()

    # 2. Missing Gate A clearance on review_required payment blocks Gate B clearance.
    with db_factory() as session:
        p_miss, appr_miss, ga_miss = _approve_after_gate_a(session, keyring)
        ga_miss.status = ReviewClearanceStatus.EXPIRED.value
        session.commit()
        with pytest.raises(ApprovalSignatureError, match="missing its cleared Gate A"):
            ApprovalService.submit_gate_b_review(
                session,
                p_miss.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Missing Gate A clearance",
                    expected_payload_hash=appr_miss.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )

    # 3. Corrupted Gate A payment binding blocks Gate B clearance.
    with db_factory() as session:
        p_bind, appr_bind, ga_bind = _approve_after_gate_a(session, keyring)
        corrupted_ga = SimpleNamespace(
            id=ga_bind.id,
            payment_id=uuid.uuid4(),
            review_phase=ga_bind.review_phase,
            status=ga_bind.status,
            approval_id=None,
            gateway_decision_audit_id=ga_bind.gateway_decision_audit_id,
            bound_payload_hash=ga_bind.bound_payload_hash,
            reviewer_id=ga_bind.reviewer_id,
            expires_at=ga_bind.expires_at,
        )
        monkeypatch.setattr(
            ApprovalService,
            "_find_cleared_gate_a_from_rows",
            staticmethod(lambda _rows: corrupted_ga),
        )
        with pytest.raises(ApprovalSignatureError, match="Gate A review"):
            ApprovalService.submit_gate_b_review(
                session,
                p_bind.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Wrong Gate A payment binding",
                    expected_payload_hash=appr_bind.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )
    monkeypatch.undo()

    # 4. Corrupted Gate A gateway_decision_audit_id binding blocks Gate B clearance.
    with db_factory() as session:
        p_aud, appr_aud, ga_aud = _approve_after_gate_a(session, keyring)
        corrupted_ga_aud = SimpleNamespace(
            id=ga_aud.id,
            payment_id=ga_aud.payment_id,
            review_phase=ga_aud.review_phase,
            status=ga_aud.status,
            approval_id=None,
            gateway_decision_audit_id=uuid.uuid4(),
            bound_payload_hash=ga_aud.bound_payload_hash,
            reviewer_id=ga_aud.reviewer_id,
            expires_at=ga_aud.expires_at,
        )
        monkeypatch.setattr(
            ApprovalService,
            "_find_cleared_gate_a_from_rows",
            staticmethod(lambda _rows: corrupted_ga_aud),
        )
        with pytest.raises(ApprovalSignatureError, match="Gate A review"):
            ApprovalService.submit_gate_b_review(
                session,
                p_aud.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Wrong Gate A audit binding",
                    expected_payload_hash=appr_aud.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )


def test_gate_b_sod_and_role_enforcement(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()

    with db_factory() as session:
        payment, approval, _ = _approve_after_gate_a(
            session,
            keyring,
            proposer_id="shared-p",
            ga_id="appr-ga",
            approver_id="appr-bob",
        )

        # P == R
        with pytest.raises(SeparationOfDutiesError) as exc_p:
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="P == R attempt",
                    expected_payload_hash=approval.payload_hash,
                ),
                _principal("shared-p", PrincipalType.APPROVER),
                approval_keyring=keyring,
            )
        assert exc_p.value.rule_code == "SOD_PROPOSER_SELF_GATE_B_REVIEW"

        # A == R
        with pytest.raises(SeparationOfDutiesError) as exc_a:
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="A == R attempt",
                    expected_payload_hash=approval.payload_hash,
                ),
                _principal("appr-bob", PrincipalType.APPROVER),
                approval_keyring=keyring,
            )
        assert exc_a.value.rule_code == "SOD_APPROVER_SELF_REVIEW"

        # GA == R
        with pytest.raises(SeparationOfDutiesError) as exc_ga:
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="GA == R attempt",
                    expected_payload_hash=approval.payload_hash,
                ),
                _principal("appr-ga", PrincipalType.APPROVER),
                approval_keyring=keyring,
            )
        assert exc_ga.value.rule_code == "SOD_GATE_A_CANNOT_GATE_B_REVIEW"

        # Agent forbidden
        with pytest.raises(SeparationOfDutiesError):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Agent attempt",
                    expected_payload_hash=approval.payload_hash,
                ),
                _principal("agent-1", PrincipalType.AGENT_SERVICE),
                approval_keyring=keyring,
            )

        # Non-approver principals forbidden
        for ptype in (
            PrincipalType.OPERATOR,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        ):
            with pytest.raises(AuthorizationRequiredError):
                ApprovalService.submit_gate_b_review(
                    session,
                    payment.id,
                    PaymentReviewRequest(
                        decision="cleared",
                        decision_reason="Unauthorized role",
                        expected_payload_hash=approval.payload_hash,
                    ),
                    _principal(f"user-{ptype.value}", ptype),
                    approval_keyring=keyring,
                )

        sod_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment.id,
                    AuditEvent.event_type == "payment.sod.denied",
                )
            ).all()
        )
        assert len(sod_events) == 3


def test_gate_b_clearance_expiry_bounded_by_approval_and_supports_reissue(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    # 1. Approval expires sooner than review_ttl_seconds -> clearance bounded by approval.expires_at.
    with db_factory() as session:
        _, _, _, payment, _, approval = _approve_standard(
            session, keyring, approval_ttl_seconds=120
        )
        resp = ApprovalService.submit_gate_b_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Bounded by approval expiry",
                expected_payload_hash=approval.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=900,
        )
        assert resp.review_clearance.expires_at == approval.expires_at.replace(
            tzinfo=resp.review_clearance.expires_at.tzinfo
        )

    # 2. Repeated clearance while unexpired fails closed; after expiry, reissue works and marks old row expired.
    with db_factory() as session:
        _, _, _, p2, _, a2 = _approve_standard(
            session, keyring, approval_ttl_seconds=900
        )
        first = ApprovalService.submit_gate_b_review(
            session,
            p2.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Initial Gate B clearance",
                expected_payload_hash=a2.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=60,
        )
        with pytest.raises(ConflictError, match="already has an active"):
            ApprovalService.submit_gate_b_review(
                session,
                p2.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Duplicate clearance",
                    expected_payload_hash=a2.payload_hash,
                ),
                reviewer,
                approval_keyring=keyring,
            )

        # Advance time past first Gate B clearance expiry, still inside approval TTL.
        after_first_expiry = first.review_clearance.expires_at + timedelta(seconds=1)
        monkeypatch.setattr(clock, "utc_now", lambda: after_first_expiry)

        second = ApprovalService.submit_gate_b_review(
            session,
            p2.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Reissued Gate B clearance",
                expected_payload_hash=a2.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
            review_ttl_seconds=120,
        )
        assert second.expired_review_clearance_ids == (first.review_clearance.id,)
        old_rc = session.get(ReviewClearance, first.review_clearance.id)
        assert old_rc is not None and old_rc.status == ReviewClearanceStatus.EXPIRED.value
        assert second.review_clearance.status == ReviewClearanceStatus.CLEARED
        assert AuditService.verify_chain(session).is_valid is True


def test_gate_b_approval_revocation_invalidates_cleared_gate_b(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    approver = _principal("appr-bob", PrincipalType.APPROVER)
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _, approval = _approve_standard(session, keyring)
        gb = ApprovalService.submit_gate_b_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Cleared before revocation",
                expected_payload_hash=approval.payload_hash,
            ),
            reviewer,
            approval_keyring=keyring,
        )
        rev = ApprovalService.revoke_approval(
            session,
            approval.id,
            ApprovalRevokeRequest(revocation_reason="Revoked after Gate B"),
            approver,
        )
        assert rev.invalidated_review_clearance_ids == (gb.review_clearance.id,)
        refreshed_gb = session.get(ReviewClearance, gb.review_clearance.id)
        assert refreshed_gb is not None
        assert refreshed_gb.status == ReviewClearanceStatus.INVALIDATED.value
        assert refreshed_gb.invalidated_at is not None
        assert refreshed_gb.invalidation_reason == "Revoked after Gate B"
        assert AuditService.verify_chain(session).is_valid is True


def test_gate_b_rejection_rolls_back_atomically_if_reservation_release_fails(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _, approval = _approve_standard(session, keyring)

        def _boom(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("Simulated reservation release failure")

        monkeypatch.setattr(ReservationService, "release_reservation", _boom)
        with pytest.raises(RuntimeError, match="reservation release failure"):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="rejected",
                    decision_reason="Should roll back cleanly",
                ),
                reviewer,
                approval_keyring=keyring,
            )

        refreshed_payment = session.get(Payment, payment.id)
        refreshed_approval = session.get(Approval, approval.id)
        assert refreshed_payment is not None and refreshed_payment.status == PaymentStatus.APPROVED.value
        assert refreshed_approval is not None and refreshed_approval.status == ApprovalStatus.ACTIVE.value
        assert (
            session.scalar(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment.id,
                    AuditEvent.event_type == "payment.review.rejected",
                )
            )
            is None
        )


def test_gate_b_clear_requires_expected_payload_hash_even_if_bypassing_pydantic(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    reviewer = _principal("appr-dave", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _, approval = _approve_standard(session, keyring)
        bypassed = PaymentReviewRequest.model_construct(
            decision="cleared",
            decision_reason="Bypassed pydantic validator",
            expected_payload_hash=None,
        )
        with pytest.raises(ValidationDomainError, match="expected_payload_hash"):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                bypassed,
                reviewer,
                approval_keyring=keyring,
            )

        with pytest.raises(ConflictError, match="expected_payload_hash"):
            ApprovalService.submit_gate_b_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Mismatched hash",
                    expected_payload_hash="0" * 64,
                ),
                reviewer,
                approval_keyring=keyring,
            )
        assert approval.status == ApprovalStatus.ACTIVE.value
