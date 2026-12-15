"""Read-only ledger entry API routes for the FinGuard Bank Service."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies import build_filter_model
from app.auth import Permission, get_current_principal, require_permission
from app.db import get_db
from app.models.enums import LedgerEntryType
from app.schemas.ledger import LedgerEntryFilter, LedgerEntryRead
from app.services.ledger_service import LedgerService

router = APIRouter(
    prefix="/api/v1/ledger-entries",
    tags=["ledger"],
    dependencies=[Depends(get_current_principal)],
)


def _ledger_entry_filters(
    request: Request,
    transaction_id: uuid.UUID | None = Query(default=None),
    account_id: uuid.UUID | None = Query(default=None),
    entry_type: LedgerEntryType | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> LedgerEntryFilter:
    """Parse and validate strict query filters for querying ledger entries."""
    return build_filter_model(
        LedgerEntryFilter,
        request,
        transaction_id=transaction_id,
        account_id=account_id,
        entry_type=entry_type,
        limit=limit,
        offset=offset,
    )


@router.get(
    "",
    response_model=list[LedgerEntryRead],
    dependencies=[Depends(require_permission(Permission.LEDGER_READ))],
)
def list_ledger_entries(
    filters: LedgerEntryFilter = Depends(_ledger_entry_filters),
    session: Session = Depends(get_db),
) -> list[LedgerEntryRead]:
    """List immutable double-entry ledger postings with optional filtering."""
    return LedgerService.list_ledger_entries(session, filters)  # type: ignore[return-value]
