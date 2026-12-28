"""Approval status retrieval and authorized revocation API routes (Stage 4C)."""

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.dependencies import get_approval_keyring, get_correlation_id
from app.approvals import ApprovalKeyring
from app.auth import (
    Permission,
    Principal,
    get_current_principal,
    require_permission,
)
from app.db import get_db
from app.schemas.approval import (
    ApprovalRead,
    ApprovalRevokeRequest,
    ApprovalRevokeResponse,
)
from app.services.approval_service import ApprovalService

router = APIRouter(
    prefix="/api/v1/approvals",
    tags=["approvals"],
    dependencies=[Depends(get_current_principal)],
)


@router.get(
    "/{approval_id}",
    response_model=ApprovalRead,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_READ))],
)
def get_approval(
    approval_id: uuid.UUID,
    session: Session = Depends(get_db),
    approval_keyring: ApprovalKeyring | None = Depends(get_approval_keyring),
) -> ApprovalRead:
    """Retrieve approval status and non-sensitive signature verification metadata."""
    return ApprovalService.get_approval_status(
        session,
        approval_id,
        approval_keyring=approval_keyring,
    )


@router.post(
    "/{approval_id}/revoke",
    response_model=ApprovalRevokeResponse,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_APPROVE))],
)
def revoke_approval(
    approval_id: uuid.UUID,
    data: ApprovalRevokeRequest,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> ApprovalRevokeResponse:
    """Revoke an active approval (issuing or peer ``approver`` only)."""
    return ApprovalService.revoke_approval(
        session,
        approval_id,
        data,
        principal,
        correlation_id=correlation_id,
    )
