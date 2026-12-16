"""Beneficiary API routes for the FinGuard Bank Service."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies import (
    build_actor_context,
    build_filter_model,
    get_correlation_id,
)
from app.auth import (
    Permission,
    Principal,
    get_current_principal,
    require_permission,
)
from app.db import get_db
from app.models.enums import BeneficiaryStatus
from app.schemas.beneficiary import (
    BeneficiaryCreate,
    BeneficiaryFilter,
    BeneficiaryRead,
    BeneficiarySummaryRead,
    BeneficiaryUpdate,
)
from app.services.beneficiary_service import BeneficiaryService

router = APIRouter(
    prefix="/api/v1/beneficiaries",
    tags=["beneficiaries"],
    dependencies=[Depends(get_current_principal)],
)


def _beneficiary_filters(
    request: Request,
    status_filter: BeneficiaryStatus | None = Query(default=None, alias="status"),
    is_allowlisted: bool | None = Query(default=None),
    beneficiary_code: str | None = Query(default=None),
    currency: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> BeneficiaryFilter:
    """Parse and validate strict query filters for listing beneficiaries."""
    return build_filter_model(
        BeneficiaryFilter,
        request,
        status=status_filter,
        is_allowlisted=is_allowlisted,
        beneficiary_code=beneficiary_code,
        currency=currency,
        limit=limit,
        offset=offset,
    )


@router.get(
    "",
    response_model=list[BeneficiarySummaryRead],
    dependencies=[Depends(require_permission(Permission.BENEFICIARIES_READ))],
)
def list_beneficiaries(
    filters: BeneficiaryFilter = Depends(_beneficiary_filters),
    session: Session = Depends(get_db),
) -> list[BeneficiarySummaryRead]:
    """List minimized synthetic external beneficiaries with filtering and pagination."""
    return BeneficiaryService.list_beneficiaries(session, filters)  # type: ignore[return-value]


@router.get(
    "/{beneficiary_id}",
    response_model=BeneficiarySummaryRead,
    dependencies=[Depends(require_permission(Permission.BENEFICIARIES_READ))],
)
def get_beneficiary(
    beneficiary_id: uuid.UUID,
    session: Session = Depends(get_db),
) -> BeneficiarySummaryRead:
    """Retrieve a single minimized synthetic beneficiary by UUID."""
    return BeneficiaryService.get_beneficiary(session, beneficiary_id)  # type: ignore[return-value]


@router.post(
    "",
    response_model=BeneficiaryRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.BENEFICIARIES_WRITE))],
)
def create_beneficiary(
    data: BeneficiaryCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> BeneficiaryRead:
    """Create a new authoritative synthetic beneficiary."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return BeneficiaryService.create_beneficiary(session, data, actor)  # type: ignore[return-value]


@router.patch(
    "/{beneficiary_id}/status",
    response_model=BeneficiaryRead,
    dependencies=[Depends(require_permission(Permission.BENEFICIARIES_WRITE))],
)
def update_beneficiary_status(
    beneficiary_id: uuid.UUID,
    data: BeneficiaryUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> BeneficiaryRead:
    """Update beneficiary operational status and/or allowlist state."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return BeneficiaryService.update_beneficiary(session, beneficiary_id, data, actor)  # type: ignore[return-value]
