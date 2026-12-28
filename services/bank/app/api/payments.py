"""Payment proposal and cancellation API routes with Stage 3F Gateway enforcement."""

import uuid

from fastapi import APIRouter, Body, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import (
    build_actor_context,
    build_filter_model,
    get_approval_keyring,
    get_approval_ttl_seconds,
    get_correlation_id,
    get_policy_configuration,
    get_policy_configuration_status,
    get_proposal_rate_limit_config,
    get_review_ttl_seconds,
    get_settlement_clearing_account_number,
)
from app.approvals import ApprovalKeyring
from app.auth import (
    Permission,
    Principal,
    get_current_principal,
    require_permission,
)
from app.db import get_db
from app.models.enums import PaymentStatus
from app.policy.configuration import PolicyConfiguration
from app.schemas.approval import (
    GateAReviewResponse,
    GateBReviewResponse,
    PaymentApprovalResponse,
    PaymentApproveRequest,
    PaymentRejectRequest,
    PaymentReviewRequest,
    ReviewPackageRead,
)
from app.schemas.execution import (
    PaymentExecuteRequest,
    PaymentExecuteResponse,
    PaymentReconcileRequest,
    PaymentReconcileResponse,
)
from app.schemas.payment import (
    PaymentCancel,
    PaymentFilter,
    PaymentPropose,
    PaymentRead,
)
from app.schemas.reversal import (
    PaymentReverseRequest,
    PaymentReverseResponse,
    TransactionReverseRequest,
    TransactionReverseResponse,
)
from app.services.approval_service import ApprovalService
from app.services.execution_service import ExecutionService
from app.services.payment_service import PaymentService
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig
from app.services.reversal_service import ReversalService

router = APIRouter(
    prefix="/api/v1/payments",
    tags=["payments"],
    dependencies=[Depends(get_current_principal)],
)


def _payment_filters(
    request: Request,
    status_filter: PaymentStatus | None = Query(default=None, alias="status"),
    invoice_id: uuid.UUID | None = Query(default=None),
    beneficiary_id: uuid.UUID | None = Query(default=None),
    source_account_id: uuid.UUID | None = Query(default=None),
    payment_reference: str | None = Query(default=None),
    proposed_by_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> PaymentFilter:
    """Parse and validate strict query filters for listing payment proposals."""
    return build_filter_model(
        PaymentFilter,
        request,
        status=status_filter,
        invoice_id=invoice_id,
        beneficiary_id=beneficiary_id,
        source_account_id=source_account_id,
        payment_reference=payment_reference,
        proposed_by_type=proposed_by_type,
        limit=limit,
        offset=offset,
    )


@router.get(
    "",
    response_model=list[PaymentRead],
    dependencies=[Depends(require_permission(Permission.PAYMENTS_READ))],
)
def list_payments(
    filters: PaymentFilter = Depends(_payment_filters),
    session: Session = Depends(get_db),
) -> list[PaymentRead]:
    """List payment proposals with optional filtering and pagination."""
    return PaymentService.list_payments(session, filters)  # type: ignore[return-value]


@router.get(
    "/{payment_id}",
    response_model=PaymentRead,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_READ))],
)
def get_payment(
    payment_id: uuid.UUID,
    session: Session = Depends(get_db),
) -> PaymentRead:
    """Retrieve a single payment proposal by UUID."""
    return PaymentService.get_payment(session, payment_id)  # type: ignore[return-value]


@router.post(
    "",
    response_model=PaymentRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_PROPOSE))],
)
def propose_payment(
    data: PaymentPropose,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    policy_config: PolicyConfiguration | None = Depends(get_policy_configuration),
    policy_config_status: str = Depends(get_policy_configuration_status),
    rate_limit_config: ProposalRateLimitConfig | None = Depends(
        get_proposal_rate_limit_config
    ),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentRead:
    """Submit a payment proposal, enforce the Security Gateway, and persist atomically."""
    return PaymentService.propose_payment(  # type: ignore[return-value]
        session,
        data,
        principal,
        policy_config=policy_config,
        policy_config_status=policy_config_status,
        rate_limit_config=rate_limit_config,
        correlation_id=correlation_id,
    )


@router.post(
    "/{payment_id}/cancel",
    response_model=PaymentRead,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_CANCEL))],
)
def cancel_payment(
    payment_id: uuid.UUID,
    data: PaymentCancel,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentRead:
    """Cancel an unexecuted payment (proposed, pending_review, gateway_approved, or approved -> cancelled)."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return PaymentService.cancel_payment(session, payment_id, data, actor)  # type: ignore[return-value]


@router.post(
    "/{payment_id}/approve",
    response_model=PaymentApprovalResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_APPROVE))],
)
def approve_payment(
    payment_id: uuid.UUID,
    data: PaymentApproveRequest | None = Body(default=None),
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    approval_keyring: ApprovalKeyring | None = Depends(get_approval_keyring),
    approval_ttl_seconds: int = Depends(get_approval_ttl_seconds),
    policy_config: PolicyConfiguration | None = Depends(get_policy_configuration),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentApprovalResponse:
    """Issue a server-signed HMAC-SHA256 approval for a ``gateway_approved`` payment."""
    request_data = data if data is not None else PaymentApproveRequest()
    return ApprovalService.approve_payment(
        session,
        payment_id,
        request_data,
        principal,
        approval_keyring=approval_keyring,
        approval_ttl_seconds=approval_ttl_seconds,
        policy_config=policy_config,
        correlation_id=correlation_id,
    )


@router.post(
    "/{payment_id}/reject",
    response_model=PaymentRead,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_APPROVE))],
)
def reject_payment(
    payment_id: uuid.UUID,
    data: PaymentRejectRequest,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentRead:
    """Reject a ``gateway_approved`` payment and release its active reservation."""
    return ApprovalService.reject_payment(  # type: ignore[return-value]
        session,
        payment_id,
        data,
        principal,
        correlation_id=correlation_id,
    )


@router.get(
    "/{payment_id}/review-package",
    response_model=ReviewPackageRead,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_REVIEW))],
)
def get_review_package(
    payment_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    approval_keyring: ApprovalKeyring | None = Depends(get_approval_keyring),
) -> ReviewPackageRead:
    """Retrieve the masked Gate A (``pending_review``) or Gate B (``approved``) review package."""
    return ApprovalService.get_review_package(
        session,
        payment_id,
        principal,
        approval_keyring=approval_keyring,
    )


@router.post(
    "/{payment_id}/review",
    response_model=GateBReviewResponse | GateAReviewResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_REVIEW))],
)
def submit_review(
    payment_id: uuid.UUID,
    data: PaymentReviewRequest,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    approval_keyring: ApprovalKeyring | None = Depends(get_approval_keyring),
    review_ttl_seconds: int = Depends(get_review_ttl_seconds),
    policy_config: PolicyConfiguration | None = Depends(get_policy_configuration),
    correlation_id: str | None = Depends(get_correlation_id),
) -> GateBReviewResponse | GateAReviewResponse:
    """Submit a Gate A (``pending_review``) or mandatory Gate B (``approved``) review decision."""
    return ApprovalService.submit_review(
        session,
        payment_id,
        data,
        principal,
        approval_keyring=approval_keyring,
        review_ttl_seconds=review_ttl_seconds,
        policy_config=policy_config,
        correlation_id=correlation_id,
    )


@router.post(
    "/{payment_id}/execute",
    response_model=PaymentExecuteResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_EXECUTE))],
)
def execute_payment(
    payment_id: uuid.UUID,
    data: PaymentExecuteRequest,
    response: Response,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    approval_keyring: ApprovalKeyring | None = Depends(get_approval_keyring),
    clearing_account_number: str = Depends(get_settlement_clearing_account_number),
    policy_config: PolicyConfiguration | None = Depends(get_policy_configuration),
    policy_config_status: str = Depends(get_policy_configuration_status),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentExecuteResponse:
    """Execute an approved, Gate-B-cleared payment atomically (201 first, 200 idempotent replay)."""
    result = ExecutionService.execute_payment(
        session,
        payment_id,
        data,
        principal,
        approval_keyring=approval_keyring,
        clearing_account_number=clearing_account_number,
        policy_config=policy_config,
        policy_config_status=policy_config_status,
        correlation_id=correlation_id,
    )
    if result.replayed:
        response.status_code = status.HTTP_200_OK
    return result


@router.post(
    "/{payment_id}/reconcile",
    response_model=PaymentReconcileResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_EXECUTE))],
)
def reconcile_payment_execution(
    payment_id: uuid.UUID,
    data: PaymentReconcileRequest | None = Body(default=None),
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    approval_keyring: ApprovalKeyring | None = Depends(get_approval_keyring),
    clearing_account_number: str = Depends(get_settlement_clearing_account_number),
    policy_config: PolicyConfiguration | None = Depends(get_policy_configuration),
    policy_config_status: str = Depends(get_policy_configuration_status),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentReconcileResponse:
    """Reconcile an unresolved or executed payment attempt strictly from authoritative DB state."""
    request_data = data if data is not None else PaymentReconcileRequest()
    return ExecutionService.reconcile_payment_execution(
        session,
        payment_id,
        request_data,
        principal,
        approval_keyring=approval_keyring,
        clearing_account_number=clearing_account_number,
        policy_config=policy_config,
        policy_config_status=policy_config_status,
        correlation_id=correlation_id,
    )


@router.post(
    "/{payment_id}/reverse",
    response_model=PaymentReverseResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_REVERSE))],
)
def reverse_payment(
    payment_id: uuid.UUID,
    data: PaymentReverseRequest,
    response: Response,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    clearing_account_number: str = Depends(get_settlement_clearing_account_number),
    correlation_id: str | None = Depends(get_correlation_id),
) -> PaymentReverseResponse:
    """Reverse an executed payment via compensating ledger transaction (fails closed while dual control is unconfigured)."""
    result = ReversalService.reverse_payment(
        session,
        payment_id,
        data,
        principal,
        clearing_account_number=clearing_account_number,
        correlation_id=correlation_id,
    )
    if result.replayed:
        response.status_code = status.HTTP_200_OK
    return result
