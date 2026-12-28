"""Read-only transaction API routes for the FinGuard Bank Service."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.dependencies import build_filter_model, get_correlation_id
from app.auth import Permission, Principal, get_current_principal, require_permission
from app.db import get_db
from app.models.enums import TransactionStatus, TransactionType
from app.schemas.reversal import TransactionReverseRequest, TransactionReverseResponse
from app.schemas.transaction import TransactionFilter, TransactionRead
from app.services.reversal_service import ReversalService
from app.services.transaction_service import TransactionService

router = APIRouter(
    prefix="/api/v1/transactions",
    tags=["transactions"],
    dependencies=[Depends(get_current_principal)],
)


def _transaction_filters(
    request: Request,
    transaction_type: TransactionType | None = Query(default=None),
    status_filter: TransactionStatus | None = Query(default=None, alias="status"),
    source_account_id: uuid.UUID | None = Query(default=None),
    destination_account_id: uuid.UUID | None = Query(default=None),
    account_id: uuid.UUID | None = Query(default=None),
    reverses_transaction_id: uuid.UUID | None = Query(default=None),
    reference_code: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> TransactionFilter:
    """Parse and validate strict query filters for listing transactions."""
    return build_filter_model(
        TransactionFilter,
        request,
        transaction_type=transaction_type,
        status=status_filter,
        source_account_id=source_account_id,
        destination_account_id=destination_account_id,
        account_id=account_id,
        reverses_transaction_id=reverses_transaction_id,
        reference_code=reference_code,
        limit=limit,
        offset=offset,
    )


@router.get(
    "",
    response_model=list[TransactionRead],
    dependencies=[Depends(require_permission(Permission.TRANSACTIONS_READ))],
)
def list_transactions(
    filters: TransactionFilter = Depends(_transaction_filters),
    session: Session = Depends(get_db),
) -> list[TransactionRead]:
    """List simulated financial transactions with optional filtering and pagination."""
    return TransactionService.list_transactions(session, filters)  # type: ignore[return-value]


@router.get(
    "/{transaction_id}",
    response_model=TransactionRead,
    dependencies=[Depends(require_permission(Permission.TRANSACTIONS_READ))],
)
def get_transaction(
    transaction_id: uuid.UUID,
    session: Session = Depends(get_db),
) -> TransactionRead:
    """Retrieve a single simulated financial transaction by UUID."""
    return TransactionService.get_transaction(session, transaction_id)  # type: ignore[return-value]


@router.post(
    "/{transaction_id}/reverse",
    response_model=TransactionReverseResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission(Permission.PAYMENTS_REVERSE))],
)
def reverse_transaction(
    transaction_id: uuid.UUID,
    data: TransactionReverseRequest,
    response: Response,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
    correlation_id: str | None = Depends(get_correlation_id),
) -> TransactionReverseResponse:
    """Reverse an eligible non-payment transaction (fails closed while dual control is unconfigured)."""
    result = ReversalService.reverse_transaction(
        session,
        transaction_id,
        data,
        principal,
        correlation_id=correlation_id,
    )
    if result.replayed:
        response.status_code = status.HTTP_200_OK
    return result
