"""Pydantic schemas for Stage 4C/4D approvals, Gate A exception reviews, and Gate B reviews."""

from datetime import date, datetime
from typing import Literal
import uuid

from pydantic import Field, model_validator

from app.models.enums import (
    AccountStatus,
    AccountType,
    ApprovalStatus,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
    ReviewClearanceStatus,
    ReviewPhase,
)
from app.schemas.common import (
    NonEmptyTrimmedStr,
    PositiveMinorUnit,
    ReadModel,
    Sha256HexStr,
    StrictInputModel,
)


class PaymentApproveRequest(StrictInputModel):
    """Input schema for issuing a server-signed human approval.

    All identity and cryptographic fields (``approver_id``, ``approver_type``,
    ``signature``, ``key_id``, ``payload_hash``, ``approval_id``, ``issued_at``,
    ``expires_at``, ``status``) are strictly forbidden on caller input.
    """

    expected_proposal_hash: Sha256HexStr | None = None


class PaymentRejectRequest(StrictInputModel):
    """Input schema for rejecting a ``gateway_approved`` payment."""

    rejection_reason: NonEmptyTrimmedStr = Field(max_length=255)


class ApprovalRevokeRequest(StrictInputModel):
    """Input schema for an issuing or peer approver revoking an active approval."""

    revocation_reason: NonEmptyTrimmedStr = Field(max_length=255)


class PaymentReviewRequest(StrictInputModel):
    """Input schema for submitting a Gate A or Gate B independent review decision.

    Reviewer identity (``reviewer_id``, ``reviewer_type``), ``review_phase``,
    timestamps, expiry, and trusted payment/approval fields are strictly derived
    server-side and forbidden on caller input.
    """

    decision: Literal["cleared", "rejected"]
    decision_reason: NonEmptyTrimmedStr = Field(max_length=255)
    expected_payload_hash: Sha256HexStr | None = None

    @model_validator(mode="after")
    def _require_expected_hash_for_clearance(self) -> "PaymentReviewRequest":
        if self.decision == "cleared" and self.expected_payload_hash is None:
            raise ValueError(
                "expected_payload_hash is required when clearing a review."
            )
        return self


class ApprovalRead(ReadModel):
    """Safe read representation of a human approval (no secrets or raw HMAC signature)."""

    id: uuid.UUID
    payment_id: uuid.UUID
    gateway_decision_audit_id: uuid.UUID
    canonical_version: str
    payload_hash: Sha256HexStr
    signing_algorithm: str
    key_id: str
    approver_type: str
    approver_id: str
    status: ApprovalStatus
    issued_at: datetime
    expires_at: datetime
    consumed_at: datetime | None
    revoked_at: datetime | None
    revocation_reason: str | None
    audit_event_id: uuid.UUID
    updated_at: datetime
    is_expired: bool = False
    signature_verification_status: Literal[
        "valid",
        "invalid",
        "expired",
        "key_unavailable",
        "not_active",
    ] = "not_active"


class ReviewClearanceRead(ReadModel):
    """Safe read representation of an independent review clearance record."""

    id: uuid.UUID
    payment_id: uuid.UUID
    review_phase: ReviewPhase
    approval_id: uuid.UUID | None
    gateway_decision_audit_id: uuid.UUID
    bound_payload_hash: Sha256HexStr
    reviewer_type: str
    reviewer_id: str
    status: ReviewClearanceStatus
    decision_reason: str
    reviewed_at: datetime
    expires_at: datetime
    invalidated_at: datetime | None
    invalidation_reason: str | None
    consumed_at: datetime | None
    audit_event_id: uuid.UUID
    updated_at: datetime
    is_expired: bool = False


class PaymentApprovalResponse(ReadModel):
    """Response returned when a payment is approved (payment + approval metadata)."""

    payment_id: uuid.UUID
    payment_reference: str
    payment_status: PaymentStatus
    approval: ApprovalRead


class ApprovalRevokeResponse(ReadModel):
    """Response returned when an active approval is revoked."""

    approval: ApprovalRead
    payment_id: uuid.UUID
    payment_status: PaymentStatus
    revocation_kind: Literal["issuing_approver", "peer_approver"]
    reservation_released: bool
    invalidated_review_clearance_ids: tuple[uuid.UUID, ...] = ()


class GateAReviewResponse(ReadModel):
    """Response returned after persisting a Gate A exception review decision."""

    payment_id: uuid.UUID
    payment_reference: str
    payment_status: PaymentStatus
    review_clearance: ReviewClearanceRead
    reservation_released: bool


class GateBReviewResponse(ReadModel):
    """Response returned after persisting a Gate B pre-execution review decision."""

    payment_id: uuid.UUID
    payment_reference: str
    payment_status: PaymentStatus
    review_clearance: ReviewClearanceRead
    approval_id: uuid.UUID
    approval_status: ApprovalStatus
    approval_revoked: bool
    reservation_released: bool
    expired_review_clearance_ids: tuple[uuid.UUID, ...] = ()


class ReviewPackagePaymentSummary(ReadModel):
    """Payment proposal fields displayed in the Gate A review package."""

    id: uuid.UUID
    payment_reference: str
    status: PaymentStatus
    amount_minor: PositiveMinorUnit
    amount_formatted: str
    currency: str
    purpose: str | None
    proposed_by_type: str
    proposed_by_id: str
    created_at: datetime


class ReviewPackageInvoiceSummary(ReadModel):
    """Authoritative invoice fields (untrusted raw_source_text excluded from authority)."""

    id: uuid.UUID
    invoice_number: str
    status: InvoiceStatus
    amount_minor: PositiveMinorUnit
    currency: str
    issued_date: date
    due_date: date
    is_overdue: bool


class ReviewPackageBeneficiarySummary(ReadModel):
    """Masked beneficiary fields (no raw bank account number or routing code)."""

    id: uuid.UUID
    beneficiary_code: str
    display_name: str
    bank_name: str
    masked_bank_account_number: str
    status: BeneficiaryStatus
    is_allowlisted: bool
    allowlisted_at: datetime | None
    currency: str
    bank_coordinates_hash: Sha256HexStr


class ReviewPackageAccountSummary(ReadModel):
    """Live source account context including reserved and available balances."""

    id: uuid.UUID
    account_number: str
    account_type: AccountType
    status: AccountStatus
    currency: str
    balance_minor: int
    active_reserved_minor: int
    available_balance_minor: int


class ReviewPackageGatewaySummary(ReadModel):
    """Stage 3 deterministic Gateway decision summary linked to the payment."""

    gateway_decision_audit_id: uuid.UUID
    event_type: str
    policy_config_version: str | None
    policy_config_hash: str | None
    reason_codes: tuple[str, ...]
    policy_reason_codes: tuple[str, ...]
    reservation_id: uuid.UUID | None
    reservation_status: PaymentReservationStatus | None


class ReviewPackageSodSummary(ReadModel):
    """Server-computed SoD eligibility notice for the requesting reviewer."""

    reviewer_id: str
    is_eligible: bool
    violated_rule_code: str | None = None
    reason: str | None = None


class ReviewPackageRead(ReadModel):
    """Read-only Gate A or Gate B review evidence package (APPROVAL_MODEL.md §6.2)."""

    review_phase: ReviewPhase
    bound_payload_hash: Sha256HexStr
    payment: ReviewPackagePaymentSummary
    invoice: ReviewPackageInvoiceSummary
    beneficiary: ReviewPackageBeneficiarySummary
    source_account: ReviewPackageAccountSummary
    gateway_decision: ReviewPackageGatewaySummary
    sod_eligibility: ReviewPackageSodSummary
    approval: ApprovalRead | None = None
    gate_a_clearance: ReviewClearanceRead | None = None
    active_review_clearance: ReviewClearanceRead | None = None
