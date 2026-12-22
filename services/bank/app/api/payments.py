"""Payment proposal and cancellation API routes with Stage 3F Gateway enforcement."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies import (
    build_actor_context,
    build_filter_model,
    get_correlation_id,
    get_policy_configuration,
    get_policy_configuration_status,
    get_proposal_rate_limit_config,
)
from app.auth import (
    Permission,
    Principal,
    get_current_principal,
    require_permission,
)
from app.db import get_db
from app.models.enums import PaymentStatus
from app.policy.configuration import PolicyConfiguration
from app.schemas.payment import (
    PaymentCancel,
    PaymentFilter,
    PaymentPropose,
    PaymentRead,
)
from app.services.payment_service import PaymentService
from app.services.proposal_rate_limit_service import ProposalRateLimitConfig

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
    """Cancel an unexecuted payment (proposed, pending_review, or gateway_approved -> cancelled)."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return PaymentService.cancel_payment(session, payment_id, data, actor)  # type: ignore[return-value]
