"""Account API routes for the FinGuard Bank Service."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies import (
    build_actor_context,
    build_filter_model,
    get_correlation_id,
)
from app.auth import Permission, Principal, require_permission
from app.db import get_db
from app.models.enums import AccountStatus, AccountType
from app.schemas.account import (
    AccountCreate,
    AccountFilter,
    AccountRead,
    AccountStatusUpdate,
)
from app.services.account_service import AccountService

router = APIRouter(prefix="/api/v1/accounts", tags=["accounts"])


def _account_filters(
    request: Request,
    account_type: AccountType | None = Query(default=None),
    status_filter: AccountStatus | None = Query(default=None, alias="status"),
    currency: str | None = Query(default=None),
    account_number: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AccountFilter:
    """Parse and validate strict query filters for listing accounts."""
    return build_filter_model(
        AccountFilter,
        request,
        account_type=account_type,
        status=status_filter,
        currency=currency,
        account_number=account_number,
        limit=limit,
        offset=offset,
    )


@router.get("", response_model=list[AccountRead])
def list_accounts(
    filters: AccountFilter = Depends(_account_filters),
    session: Session = Depends(get_db),
    _principal: Principal = Depends(require_permission(Permission.ACCOUNTS_READ)),
) -> list[AccountRead]:
    """List simulated bank accounts with optional filtering and pagination."""
    return AccountService.list_accounts(session, filters)  # type: ignore[return-value]


@router.get("/{account_id}", response_model=AccountRead)
def get_account(
    account_id: uuid.UUID,
    session: Session = Depends(get_db),
    _principal: Principal = Depends(require_permission(Permission.ACCOUNTS_READ)),
) -> AccountRead:
    """Retrieve a single simulated bank account by UUID."""
    return AccountService.get_account(session, account_id)  # type: ignore[return-value]


@router.post("", response_model=AccountRead, status_code=status.HTTP_201_CREATED)
def create_account(
    data: AccountCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission(Permission.ACCOUNTS_WRITE)),
    correlation_id: str | None = Depends(get_correlation_id),
) -> AccountRead:
    """Create a new simulated bank account initialized at zero balance."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return AccountService.create_account(session, data, actor)  # type: ignore[return-value]


@router.patch("/{account_id}/status", response_model=AccountRead)
def update_account_status(
    account_id: uuid.UUID,
    data: AccountStatusUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission(Permission.ACCOUNTS_WRITE)),
    correlation_id: str | None = Depends(get_correlation_id),
) -> AccountRead:
    """Transition an account's operational status (active <-> frozen -> closed)."""
    actor = build_actor_context(principal, correlation_id=correlation_id)
    return AccountService.update_account_status(session, account_id, data, actor)  # type: ignore[return-value]
