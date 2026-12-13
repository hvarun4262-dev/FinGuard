"""Invoice API routes for the FinGuard Bank Service."""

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
from app.models.enums import InvoiceStatus
from app.schemas.invoice import (
    InvoiceCreate,
    InvoiceFilter,
    InvoiceRead,
    InvoiceStatusUpdate,
)
from app.services.invoice_service import InvoiceService

router = APIRouter(
    prefix="/api/v1/invoices",
    tags=["invoices"],
    dependencies=[Depends(get_current_principal)],
)


def _invoice_filters(
    request: Request,
    status_filter: InvoiceStatus | None = Query(default=None, alias="status"),
    beneficiary_id: uuid.UUID | None = Query(default=None),
    invoice_number: str | None = Query(default=None),
    overdue_only: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> InvoiceFilter:
    """Parse and validate strict query filters for listing invoices."""
    return build_filter_model(
        InvoiceFilter,
        request,
        status=status_filter,
        beneficiary_id=beneficiary_id,
        invoice_number=invoice_number,
        overdue_only=overdue_only,
        limit=limit,
        offset=offset,
    )


@router.get(
    "",
    response_model=list[InvoiceRead],
    dependencies=[Depends(require_permission(Permission.INVOICES_READ))],
)
def list_invoices(
    filters: InvoiceFilter = Depends(_invoice_filters),
    session: Session = Depends(get_db),
) -> list[InvoiceRead]:
    """List synthetic vendor invoices with optional filtering and pagination."""
    return InvoiceService.list_invoices(session, filters)  # type: ignore[return-value]


@router.get(
    "/{invoice_id}",
    response_model=InvoiceRead,
    dependencies=[Depends(require_permission(Permission.INVOICES_READ))],
)
def get_invoice(
    invoice_id: uuid.UUID,
    session: Session = Depends(get_db),
) -> InvoiceRead:
    """Retrieve a single synthetic invoice by UUID."""
    return InvoiceService.get_invoice(session, invoice_id)  # type: ignore[return-value]


@router.post(
    "",
    response_model=InvoiceRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.INVOICES_WRITE))],
)
def create_invoice(
    data: InvoiceCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> InvoiceRead:
    """Create an authoritative synthetic vendor invoice in open status."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return InvoiceService.create_invoice(session, data, actor)  # type: ignore[return-value]


@router.patch(
    "/{invoice_id}/status",
    response_model=InvoiceRead,
    dependencies=[Depends(require_permission(Permission.INVOICES_WRITE))],
)
def update_invoice_status(
    invoice_id: uuid.UUID,
    data: InvoiceStatusUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> InvoiceRead:
    """Transition a non-settled invoice status (open <-> disputed, open -> cancelled)."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return InvoiceService.update_invoice_status(session, invoice_id, data, actor)  # type: ignore[return-value]
