"""Read-only audit event API routes for the FinGuard Bank Service."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies import build_filter_model
from app.auth import Permission, get_current_principal, require_permission
from app.db import get_db
from app.models.enums import AuditOutcome
from app.schemas.audit import (
    AuditChainVerificationResult,
    AuditEventFilter,
    AuditEventRead,
)
from app.services.audit_service import AuditService

router = APIRouter(
    prefix="/api/v1/audit-events",
    tags=["audit"],
    dependencies=[Depends(get_current_principal)],
)


def _audit_event_filters(
    request: Request,
    payment_id: uuid.UUID | None = Query(default=None),
    transaction_id: uuid.UUID | None = Query(default=None),
    account_id: uuid.UUID | None = Query(default=None),
    event_type: str | None = Query(default=None),
    outcome: AuditOutcome | None = Query(default=None),
    actor_type: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    correlation_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AuditEventFilter:
    """Parse and validate strict query filters for querying audit events."""
    return build_filter_model(
        AuditEventFilter,
        request,
        payment_id=payment_id,
        transaction_id=transaction_id,
        account_id=account_id,
        event_type=event_type,
        outcome=outcome,
        actor_type=actor_type,
        actor_id=actor_id,
        correlation_id=correlation_id,
        limit=limit,
        offset=offset,
    )


@router.get(
    "",
    response_model=list[AuditEventRead],
    dependencies=[Depends(require_permission(Permission.AUDIT_READ))],
)
def list_audit_events(
    filters: AuditEventFilter = Depends(_audit_event_filters),
    session: Session = Depends(get_db),
) -> list[AuditEventRead]:
    """List append-only hash-chained audit events ordered monotonically by seq."""
    return AuditService.list_events(session, filters)  # type: ignore[return-value]


@router.get(
    "/verify",
    response_model=AuditChainVerificationResult,
    dependencies=[Depends(require_permission(Permission.AUDIT_READ))],
)
def verify_audit_chain(
    session: Session = Depends(get_db),
) -> AuditChainVerificationResult:
    """Verify full append-only audit hash-chain continuity and SHA-256 digests."""
    return AuditService.verify_chain(session)
