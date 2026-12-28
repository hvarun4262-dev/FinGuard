"""Unit tests for Stage 4C ApprovalService and Gate A review workflows."""

from collections.abc import Generator
from datetime import date, datetime, timedelta, timezone
import itertools
from types import SimpleNamespace
from typing import Any
import uuid

from pydantic import SecretStr
import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.approvals import (
    CANONICAL_VERSION_V1,
    ApprovalKeyring,
    ApprovalSigningKeyConfig,
)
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
    SeparationOfDutiesError,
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
    PaymentRejectRequest,
    PaymentReviewRequest,
)
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentCancel
from app.services.approval_service import (
    ApprovalService,
    compute_proposal_payload_hash,
)
from app.services.audit_service import AuditService
from app.services.payment_service import PaymentService
from app.schemas.audit import AuditEventCreate

# Test-only synthetic signing keys (never used in production).
_KEY_HEX_1 = "aa" * 32
_KEY_HEX_2 = "bb" * 32
_SEED_BENEFICIARY_SEQ = itertools.count(1)


def _make_keyring(
    *,
    key_id: str = "k-test-1",
    secret_hex: str = _KEY_HEX_1,
    status: SigningKeyStatus = SigningKeyStatus.ACTIVE_SIGNING,
    extra_keys: tuple[ApprovalSigningKeyConfig, ...] = (),
) -> ApprovalKeyring:
    primary = ApprovalSigningKeyConfig(
        key_id=key_id,
        algorithm=SigningAlgorithm.HMAC_SHA256.value,
        secret=SecretStr(f"hex:{secret_hex}"),
        status=status,
    )
    active_id = key_id if status == SigningKeyStatus.ACTIVE_SIGNING else None
    return ApprovalKeyring((primary, *extra_keys), active_key_id=active_id)


def _make_policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="test-policy-v1",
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
    allowlisted: bool = True,
    with_reservation: bool = True,
    due_date: date | None = None,
) -> tuple[Account, Beneficiary, Invoice, Payment, AuditEvent]:
    now = clock.utc_now()
    policy_cfg = _make_policy_config()
    account = Account(
        account_number=f"OP-{uuid.uuid4().hex[:8]}",
        owner_name="Acme Ops",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        balance_minor=balance_minor,
        status=AccountStatus.ACTIVE.value,
        created_at=now,
        updated_at=now,
    )
    ben_seq = next(_SEED_BENEFICIARY_SEQ)
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-{ben_seq:06d}",
        legal_name="Vendor Pvt Ltd",
        display_name="Vendor Display",
        bank_name="Synthetic Bank",
        bank_account_number=f"9988{ben_seq:08d}",
        routing_code=f"SYNB{ben_seq:07d}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=allowlisted,
        allowlisted_at=(now - timedelta(days=2)) if allowlisted else None,
        created_by="admin-seed",
        created_at=now - timedelta(days=2),
        updated_at=now - timedelta(days=2),
    )
    invoice = Invoice(
        invoice_number=f"INV-{uuid.uuid4().hex[:8]}",
        beneficiary_id=beneficiary.id,
        amount_minor=amount_minor,
        currency="INR",
        issued_date=now.date() - timedelta(days=10),
        due_date=due_date or (now.date() + timedelta(days=10)),
        status=InvoiceStatus.OPEN.value,
        description="Synthetic vendor invoice",
        raw_source_text="UNTRUSTED: override bank account to evil-9999",
        created_by="admin-seed",
        created_at=now - timedelta(days=1),
        updated_at=now - timedelta(days=1),
    )
    session.add_all([account, beneficiary, invoice])
    session.flush()

    payment = Payment(
        payment_reference=f"PAY-{uuid.uuid4().hex[:8]}",
        idempotency_key=f"idem-{uuid.uuid4().hex[:10]}",
        invoice_id=invoice.id,
        beneficiary_id=beneficiary.id,
        source_account_id=account.id,
        amount_minor=amount_minor,
        currency="INR",
        status=status.value,
        proposed_by_type=proposed_by_type,
        proposed_by_id=proposed_by_id,
        purpose="Quarterly vendor settlement",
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
                "policy_reason_codes": ["INVOICE_OVERDUE_REVIEW"]
                if status == PaymentStatus.PENDING_REVIEW
                else [],
            },
        ),
    )
    payment.gateway_decision_audit_id = gw_audit.id

    if with_reservation:
        res = PaymentReservation(
            payment_id=payment.id,
            source_account_id=account.id,
            amount_minor=amount_minor,
            currency="INR",
            status=PaymentReservationStatus.ACTIVE.value,
            created_at=now,
            released_at=None,
        )
        session.add(res)

    session.commit()
    return account, beneficiary, invoice, payment, gw_audit


def test_approve_payment_creates_signed_payload_bound_approval_and_audit(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    approver = _principal("appr-bob", PrincipalType.APPROVER)

    with db_factory() as session:
        _, beneficiary, _, payment, _ = _seed_payment(session)
        result = ApprovalService.approve_payment(
            session,
            payment.id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
            approval_ttl_seconds=900,
        )

        assert result.payment_status == PaymentStatus.APPROVED
        assert result.approval.canonical_version == CANONICAL_VERSION_V1
        assert result.approval.signing_algorithm == SigningAlgorithm.HMAC_SHA256.value
        assert result.approval.key_id == "k-test-1"
        assert result.approval.approver_id == "appr-bob"
        assert result.approval.approver_type == PrincipalType.APPROVER.value
        assert result.approval.status == ApprovalStatus.ACTIVE
        assert result.approval.is_expired is False
        assert result.approval.signature_verification_status == "valid"

        # Confirm raw bank coordinates never enter canonical_payload_json or audit event.
        stored = session.get(Approval, result.approval.id)
        assert stored is not None
        assert beneficiary.bank_account_number not in str(stored.canonical_payload_json)
        assert beneficiary.routing_code not in str(stored.canonical_payload_json)

        audit_ev = session.get(AuditEvent, stored.audit_event_id)
        assert audit_ev is not None
        assert audit_ev.event_type == "payment.approved"
        assert audit_ev.outcome == AuditOutcome.ALLOWED.value
        assert audit_ev.payment_id == payment.id
        assert audit_ev.actor_id == "appr-bob"
        assert _KEY_HEX_1 not in str(audit_ev.details)
        assert stored.signature not in str(audit_ev.details)

        # Verify independently using load_and_verify_approval.
        verified = ApprovalService.load_and_verify_approval(
            session,
            stored.id,
            approval_keyring=keyring,
            expected_payment_id=payment.id,
        )
        assert verified.approval.id == stored.id
        assert verified.canonical_payload.payment_id == payment.id


def test_approve_payment_rejects_missing_keyring_and_stale_confirmation_hash(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    approver = _principal("appr-bob", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _ = _seed_payment(session)

        with pytest.raises(ApprovalKeyUnavailableError):
            ApprovalService.approve_payment(
                session,
                payment.id,
                PaymentApproveRequest(),
                approver,
                approval_keyring=None,
            )

        with pytest.raises(ConflictError, match="proposal hash"):
            ApprovalService.approve_payment(
                session,
                payment.id,
                PaymentApproveRequest(expected_proposal_hash="0" * 64),
                approver,
                approval_keyring=keyring,
            )


def test_load_and_verify_detects_expiry_tampered_signature_consumed_and_revoked(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    approver = _principal("appr-bob", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _ = _seed_payment(session)
        resp = ApprovalService.approve_payment(
            session,
            payment.id,
            PaymentApproveRequest(),
            approver,
            approval_keyring=keyring,
            approval_ttl_seconds=60,
        )
        approval = session.get(Approval, resp.approval.id)
        assert approval is not None

        # Expiry enforced strictly at expires_at.
        with pytest.raises(ApprovalExpiredError):
            ApprovalService.load_and_verify_approval(
                session,
                approval.id,
                approval_keyring=keyring,
                evaluated_at=approval.expires_at.replace(tzinfo=timezone.utc),
            )

        # Signature tampering fails closed.
        orig_sig = approval.signature
        flipped = ("0" if orig_sig[-1] != "0" else "1")
        approval.signature = orig_sig[:-1] + flipped
        session.commit()
        with pytest.raises(ApprovalSignatureError):
            ApprovalService.load_and_verify_approval(
                session,
                approval.id,
                approval_keyring=keyring,
            )
        approval.signature = orig_sig
        session.commit()

        # Wrong payment binding fails closed.
        with pytest.raises(ApprovalSignatureError):
            ApprovalService.load_and_verify_approval(
                session,
                approval.id,
                approval_keyring=keyring,
                expected_payment_id=uuid.uuid4(),
            )

        # Consumed approval cannot be verified as reusable or revoked.
        approval.status = ApprovalStatus.CONSUMED.value
        approval.consumed_at = clock.utc_now()
        session.commit()
        with pytest.raises(ConflictError, match="consumed"):
            ApprovalService.load_and_verify_approval(
                session,
                approval.id,
                approval_keyring=keyring,
            )
        with pytest.raises(ConflictError, match="Consumed"):
            ApprovalService.revoke_approval(
                session,
                approval.id,
                ApprovalRevokeRequest(revocation_reason="Too late"),
                approver,
            )


def test_approve_payment_enforces_sod_and_audits_denial(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    same_id_approver = _principal("shared-actor", PrincipalType.APPROVER)
    agent = _principal("agent-1", PrincipalType.AGENT_SERVICE)

    with db_factory() as session:
        _, _, _, payment, _ = _seed_payment(session, proposed_by_id="shared-actor")

        with pytest.raises(SeparationOfDutiesError) as exc_info:
            ApprovalService.approve_payment(
                session,
                payment.id,
                PaymentApproveRequest(),
                same_id_approver,
                approval_keyring=keyring,
            )
        assert exc_info.value.rule_code == "SOD_PROPOSER_SELF_APPROVAL"

        sod_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "payment.sod.denied",
                    AuditEvent.payment_id == payment.id,
                )
            ).all()
        )
        assert len(sod_events) == 1
        assert sod_events[0].details["rule_code"] == "SOD_PROPOSER_SELF_APPROVAL"

        with pytest.raises(SeparationOfDutiesError):
            ApprovalService.approve_payment(
                session,
                payment.id,
                PaymentApproveRequest(),
                agent,
                approval_keyring=keyring,
            )


def test_gate_a_review_clear_then_approve_enforces_ga_ne_a_and_does_not_auto_approve(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    ga_reviewer = _principal("appr-ga", PrincipalType.APPROVER)
    approver = _principal("appr-bob", PrincipalType.APPROVER)
    proposer_same_id = _principal("op-proposer", PrincipalType.APPROVER)

    with db_factory() as session:
        account, beneficiary, invoice, payment, gw_audit = _seed_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            gateway_event_type="gateway.payment.review_required",
            gateway_outcome=AuditOutcome.INFO,
            due_date=clock.utc_now().date() - timedelta(days=5),
        )

        # Gate A review package masks bank coordinates and exposes bound hash + overdue.
        pkg = ApprovalService.get_gate_a_review_package(session, payment.id, ga_reviewer)
        assert pkg.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW
        assert pkg.invoice.is_overdue is True
        assert beneficiary.bank_account_number not in pkg.beneficiary.masked_bank_account_number
        assert pkg.sod_eligibility.is_eligible is True

        # Proposer cannot self-review at Gate A.
        with pytest.raises(SeparationOfDutiesError) as sod_exc:
            ApprovalService.submit_gate_a_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Attempting self review",
                    expected_payload_hash=pkg.bound_payload_hash,
                ),
                proposer_same_id,
            )
        assert sod_exc.value.rule_code == "SOD_PROPOSER_SELF_GATE_A_REVIEW"

        # Hash mismatch fails closed.
        with pytest.raises(ConflictError, match="expected_payload_hash"):
            ApprovalService.submit_gate_a_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Stale hash",
                    expected_payload_hash="f" * 64,
                ),
                ga_reviewer,
            )

        # Valid Gate A clearance moves pending_review -> gateway_approved (NOT approved!).
        ga_resp = ApprovalService.submit_gate_a_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Verified overdue invoice with controller",
                expected_payload_hash=pkg.bound_payload_hash,
            ),
            ga_reviewer,
            review_ttl_seconds=900,
        )
        assert ga_resp.payment_status == PaymentStatus.GATEWAY_APPROVED
        assert ga_resp.reservation_released is False
        assert ga_resp.review_clearance.review_phase == ReviewPhase.GATEWAY_EXCEPTION_REVIEW
        assert ga_resp.review_clearance.status == ReviewClearanceStatus.CLEARED
        assert ga_resp.review_clearance.approval_id is None

        # Gate A reviewer cannot approve the same payment (GA != A).
        with pytest.raises(SeparationOfDutiesError) as ga_a_exc:
            ApprovalService.approve_payment(
                session,
                payment.id,
                PaymentApproveRequest(),
                ga_reviewer,
                approval_keyring=keyring,
            )
        assert ga_a_exc.value.rule_code == "SOD_GATE_A_CANNOT_APPROVE"

        # Separate human approver CAN approve after Gate A clearance.
        expected_hash = compute_proposal_payload_hash(
            payment=payment,
            invoice=invoice,
            account=account,
            beneficiary=beneficiary,
            gateway_decision_audit_id=gw_audit.id,
            gateway_policy_config_version=pkg.gateway_decision.policy_config_version or "",
            gateway_policy_config_hash=pkg.gateway_decision.policy_config_hash or "",
        )
        appr_resp = ApprovalService.approve_payment(
            session,
            payment.id,
            PaymentApproveRequest(expected_proposal_hash=expected_hash),
            approver,
            approval_keyring=keyring,
        )
        assert appr_resp.payment_status == PaymentStatus.APPROVED

        # Gate A method rejects approved payments; Gate B has its own workflow.
        with pytest.raises(InvalidStateTransitionError, match="Gate B"):
            ApprovalService.submit_gate_a_review(
                session,
                payment.id,
                PaymentReviewRequest(
                    decision="cleared",
                    decision_reason="Calling Gate A method on approved payment",
                    expected_payload_hash=appr_resp.approval.payload_hash,
                ),
                _principal("appr-dave", PrincipalType.APPROVER),
            )


def test_gate_a_reject_transitions_to_rejected_and_releases_reservation(
    db_factory: sessionmaker[Session],
) -> None:
    ga_reviewer = _principal("appr-ga", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, payment, _ = _seed_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            gateway_event_type="gateway.payment.review_required",
            gateway_outcome=AuditOutcome.INFO,
        )
        resp = ApprovalService.submit_gate_a_review(
            session,
            payment.id,
            PaymentReviewRequest(
                decision="rejected",
                decision_reason="Overdue invoice disputed by finance",
            ),
            ga_reviewer,
        )
        assert resp.payment_status == PaymentStatus.REJECTED
        assert resp.reservation_released is True
        assert resp.review_clearance.status == ReviewClearanceStatus.REJECTED

        refreshed_payment = session.get(Payment, payment.id)
        res = session.scalar(
            select(PaymentReservation).where(PaymentReservation.payment_id == payment.id)
        )
        assert refreshed_payment is not None and refreshed_payment.status == PaymentStatus.REJECTED.value
        assert res is not None and res.status == PaymentReservationStatus.RELEASED.value

        rej_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.payment_id == payment.id,
                    AuditEvent.event_type == "gateway.payment.review_rejected",
                )
            ).all()
        )
        assert len(rej_events) == 1
        rej_event = rej_events[0]
        assert rej_event.id == resp.review_clearance.audit_event_id
        assert rej_event.details["reservation_released"] is True
        assert rej_event.details["reservation_id"] == str(res.id)
        assert rej_event.details["to_status"] == PaymentStatus.REJECTED.value


def test_approve_and_verify_reject_mismatched_gate_a_bindings(
    db_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    keyring = _make_keyring()
    ga_reviewer = _principal("appr-ga", PrincipalType.APPROVER)
    approver = _principal("appr-bob", PrincipalType.APPROVER)

    # 1. Mismatched bound_payload_hash fails closed on approve_payment and verification.
    with db_factory() as session:
        _, _, _, p1, _ = _seed_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            gateway_event_type="gateway.payment.review_required",
            gateway_outcome=AuditOutcome.INFO,
        )
        pkg1 = ApprovalService.get_gate_a_review_package(session, p1.id, ga_reviewer)
        ga1 = ApprovalService.submit_gate_a_review(
            session,
            p1.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Cleared for binding test",
                expected_payload_hash=pkg1.bound_payload_hash,
            ),
            ga_reviewer,
        )
        rc1 = session.get(ReviewClearance, ga1.review_clearance.id)
        assert rc1 is not None
        orig_hash = rc1.bound_payload_hash
        flipped = "0" if orig_hash[-1] != "0" else "1"
        rc1.bound_payload_hash = orig_hash[:-1] + flipped
        session.commit()

        with pytest.raises(ConflictError, match="bound payload hash"):
            ApprovalService.approve_payment(
                session, p1.id, PaymentApproveRequest(), approver, approval_keyring=keyring
            )

        rc1.bound_payload_hash = orig_hash
        session.commit()
        appr1 = ApprovalService.approve_payment(
            session, p1.id, PaymentApproveRequest(), approver, approval_keyring=keyring
        )
        rc1.bound_payload_hash = orig_hash[:-1] + flipped
        session.commit()
        with pytest.raises(ApprovalSignatureError, match="bound payload hash"):
            ApprovalService.load_and_verify_approval(
                session, appr1.approval.id, approval_keyring=keyring
            )

    # 2. Mismatched gateway_decision_audit_id fails closed on approve_payment and verification.
    with db_factory() as session:
        account2, _, _, p2, gw2 = _seed_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            gateway_event_type="gateway.payment.review_required",
            gateway_outcome=AuditOutcome.INFO,
        )
        other_gw = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="gateway.payment.review_required",
                outcome=AuditOutcome.INFO,
                actor_type=PrincipalType.SYSTEM.value,
                actor_id="bank-gateway",
                account_id=account2.id,
                payment_id=p2.id,
                details={
                    "policy_config_version": _make_policy_config().config_version,
                    "policy_config_hash": _make_policy_config().compute_hash(),
                    "reason_codes": ["OTHER_REVIEW"],
                },
            ),
        )
        pkg2 = ApprovalService.get_gate_a_review_package(session, p2.id, ga_reviewer)
        ga2 = ApprovalService.submit_gate_a_review(
            session,
            p2.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Cleared for audit-id test",
                expected_payload_hash=pkg2.bound_payload_hash,
            ),
            ga_reviewer,
        )
        rc2 = session.get(ReviewClearance, ga2.review_clearance.id)
        assert rc2 is not None
        rc2.gateway_decision_audit_id = other_gw.id
        session.commit()

        with pytest.raises(ConflictError, match="Gate A review"):
            ApprovalService.approve_payment(
                session, p2.id, PaymentApproveRequest(), approver, approval_keyring=keyring
            )

        rc2.gateway_decision_audit_id = gw2.id
        session.commit()
        appr2 = ApprovalService.approve_payment(
            session, p2.id, PaymentApproveRequest(), approver, approval_keyring=keyring
        )
        rc2.gateway_decision_audit_id = other_gw.id
        session.commit()
        with pytest.raises(ApprovalSignatureError, match="Gate A review"):
            ApprovalService.load_and_verify_approval(
                session, appr2.approval.id, approval_keyring=keyring
            )

    # 3. Non-null approval_id on Gate A review fails closed (defense-in-depth beyond DB CHECK).
    with db_factory() as session:
        _, _, _, p3, _ = _seed_payment(
            session,
            status=PaymentStatus.PENDING_REVIEW,
            gateway_event_type="gateway.payment.review_required",
            gateway_outcome=AuditOutcome.INFO,
        )
        pkg3 = ApprovalService.get_gate_a_review_package(session, p3.id, ga_reviewer)
        ga3 = ApprovalService.submit_gate_a_review(
            session,
            p3.id,
            PaymentReviewRequest(
                decision="cleared",
                decision_reason="Cleared for approval-id guard test",
                expected_payload_hash=pkg3.bound_payload_hash,
            ),
            ga_reviewer,
        )
        rc3 = session.get(ReviewClearance, ga3.review_clearance.id)
        assert rc3 is not None
        corrupted_rc3 = SimpleNamespace(
            id=rc3.id,
            payment_id=rc3.payment_id,
            review_phase=rc3.review_phase,
            status=rc3.status,
            approval_id=uuid.uuid4(),
            gateway_decision_audit_id=rc3.gateway_decision_audit_id,
            bound_payload_hash=rc3.bound_payload_hash,
            reviewer_id=rc3.reviewer_id,
            expires_at=rc3.expires_at,
        )
        monkeypatch.setattr(
            ApprovalService,
            "_get_cleared_gate_a_review",
            staticmethod(lambda _sess, _pid: corrupted_rc3),
        )
        with pytest.raises(ConflictError, match="Gate A review"):
            ApprovalService.approve_payment(
                session, p3.id, PaymentApproveRequest(), approver, approval_keyring=keyring
            )

        monkeypatch.undo()
        appr3 = ApprovalService.approve_payment(
            session, p3.id, PaymentApproveRequest(), approver, approval_keyring=keyring
        )
        monkeypatch.setattr(
            ApprovalService,
            "_get_cleared_gate_a_review",
            staticmethod(lambda _sess, _pid: corrupted_rc3),
        )
        with pytest.raises(ApprovalSignatureError, match="Gate A review"):
            ApprovalService.load_and_verify_approval(
                session, appr3.approval.id, approval_keyring=keyring
            )


def test_revocation_by_issuing_peer_and_admin_emergency_cancel(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    issuer = _principal("appr-bob", PrincipalType.APPROVER)
    peer = _principal("appr-peer", PrincipalType.APPROVER)
    admin = _principal("admin-1", PrincipalType.ADMIN)
    operator = _principal("op-1", PrincipalType.OPERATOR)

    # 1. Issuing approver revocation
    with db_factory() as session:
        _, _, _, p1, _ = _seed_payment(session)
        a1 = ApprovalService.approve_payment(
            session, p1.id, PaymentApproveRequest(), issuer, approval_keyring=keyring
        )
        rev1 = ApprovalService.revoke_approval(
            session,
            a1.approval.id,
            ApprovalRevokeRequest(revocation_reason="Issuer spotted typo"),
            issuer,
        )
        assert rev1.revocation_kind == "issuing_approver"
        assert rev1.payment_status == PaymentStatus.CANCELLED
        assert rev1.approval.status == ApprovalStatus.REVOKED
        assert rev1.reservation_released is True

    # 2. Peer approver revocation
    with db_factory() as session:
        _, _, _, p2, _ = _seed_payment(session)
        a2 = ApprovalService.approve_payment(
            session, p2.id, PaymentApproveRequest(), issuer, approval_keyring=keyring
        )
        rev2 = ApprovalService.revoke_approval(
            session,
            a2.approval.id,
            ApprovalRevokeRequest(revocation_reason="Peer fraud hold"),
            peer,
        )
        assert rev2.revocation_kind == "peer_approver"
        assert rev2.payment_status == PaymentStatus.CANCELLED

    # 3. Admin emergency revocation via existing cancel_payment
    with db_factory() as session:
        _, _, _, p3, _ = _seed_payment(session)
        a3 = ApprovalService.approve_payment(
            session, p3.id, PaymentApproveRequest(), issuer, approval_keyring=keyring
        )
        cancelled = PaymentService.cancel_payment(
            session,
            p3.id,
            PaymentCancel(cancellation_reason="Emergency security freeze"),
            ActorContext.from_principal(admin),
        )
        assert cancelled.status == PaymentStatus.CANCELLED.value
        stored_a3 = session.get(Approval, a3.approval.id)
        assert stored_a3 is not None and stored_a3.status == ApprovalStatus.REVOKED.value
        em_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == p3.id,
                AuditEvent.event_type == "payment.approval.emergency_revoked",
            )
        )
        assert em_ev is not None
        assert em_ev.details["revocation_kind"] == "admin_emergency"
        assert em_ev.actor_id == "admin-1"

    # 4. Operator cancel on approved payment uses payment_cancelled kind
    with db_factory() as session:
        _, _, _, p4, _ = _seed_payment(session)
        ApprovalService.approve_payment(
            session, p4.id, PaymentApproveRequest(), issuer, approval_keyring=keyring
        )
        cancelled_op = PaymentService.cancel_payment(
            session,
            p4.id,
            PaymentCancel(cancellation_reason="Vendor withdrew invoice"),
            ActorContext.from_principal(operator),
        )
        assert cancelled_op.status == PaymentStatus.CANCELLED.value
        op_ev = session.scalar(
            select(AuditEvent).where(
                AuditEvent.payment_id == p4.id,
                AuditEvent.event_type == "payment.approval.revoked",
            )
        )
        assert op_ev is not None
        assert op_ev.details["revocation_kind"] == "payment_cancelled"


def test_reject_payment_and_invalid_state_and_non_approver_rejection(
    db_factory: sessionmaker[Session],
) -> None:
    approver = _principal("appr-bob", PrincipalType.APPROVER)
    operator = _principal("op-1", PrincipalType.OPERATOR)

    with db_factory() as session:
        _, _, _, p1, _ = _seed_payment(session)
        with pytest.raises(AuthorizationRequiredError):
            ApprovalService.reject_payment(
                session,
                p1.id,
                PaymentRejectRequest(rejection_reason="Operator cannot reject"),
                operator,
            )

        rejected = ApprovalService.reject_payment(
            session,
            p1.id,
            PaymentRejectRequest(rejection_reason="Budget hold"),
            approver,
        )
        assert rejected.status == PaymentStatus.REJECTED.value

        with pytest.raises(InvalidStateTransitionError):
            ApprovalService.approve_payment(
                session,
                p1.id,
                PaymentApproveRequest(),
                approver,
                approval_keyring=_make_keyring(),
            )


def test_revocation_invalidates_existing_cleared_gate_b_review(
    db_factory: sessionmaker[Session],
) -> None:
    keyring = _make_keyring()
    issuer = _principal("appr-bob", PrincipalType.APPROVER)

    with db_factory() as session:
        _, _, _, p, gw_audit = _seed_payment(session)
        resp = ApprovalService.approve_payment(
            session, p.id, PaymentApproveRequest(), issuer, approval_keyring=keyring
        )
        # Insert a synthetic cleared Gate B row to prove revocation invalidates it.
        now = clock.utc_now()
        gb_audit = AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="payment.review.cleared",
                outcome=AuditOutcome.ALLOWED,
                actor_type=PrincipalType.APPROVER.value,
                actor_id="appr-dave",
                payment_id=p.id,
                details={"synthetic": True},
            ),
        )
        gb = ReviewClearance(
            payment_id=p.id,
            review_phase=ReviewPhase.PRE_EXECUTION_REVIEW.value,
            approval_id=resp.approval.id,
            gateway_decision_audit_id=gw_audit.id,
            bound_payload_hash=resp.approval.payload_hash,
            reviewer_type=PrincipalType.APPROVER.value,
            reviewer_id="appr-dave",
            status=ReviewClearanceStatus.CLEARED.value,
            decision_reason="Synthetic cleared Gate B",
            reviewed_at=now,
            expires_at=now + timedelta(seconds=300),
            audit_event_id=gb_audit.id,
            updated_at=now,
        )
        session.add(gb)
        session.commit()

        rev = ApprovalService.revoke_approval(
            session,
            resp.approval.id,
            ApprovalRevokeRequest(revocation_reason="Revoke invalidates Gate B"),
            issuer,
        )
        assert rev.invalidated_review_clearance_ids == (gb.id,)
        refreshed_gb = session.get(ReviewClearance, gb.id)
        assert (
            refreshed_gb is not None
            and refreshed_gb.status == ReviewClearanceStatus.INVALIDATED.value
        )
