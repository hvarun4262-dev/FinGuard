"""Domain service for simulated bank accounts (`accounts`)."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import clock
from app.auth import PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    NotFoundError,
)
from app.models import Account
from app.models.enums import ACCOUNT_TYPE_NORMAL_BALANCE, AccountStatus, AuditOutcome
from app.schemas.account import AccountCreate, AccountFilter, AccountStatusUpdate
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.services._db_utils import commit_session, flush_session
from app.services.audit_service import AuditService

_ACCOUNT_WRITE_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.ADMIN, PrincipalType.SYSTEM}
)

_LEGAL_ACCOUNT_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        (AccountStatus.ACTIVE.value, AccountStatus.FROZEN.value),
        (AccountStatus.ACTIVE.value, AccountStatus.CLOSED.value),
        (AccountStatus.FROZEN.value, AccountStatus.ACTIVE.value),
        (AccountStatus.FROZEN.value, AccountStatus.CLOSED.value),
    }
)


class AccountService:
    """Business operations and lifecycle invariants for simulated bank accounts."""

    @staticmethod
    def create_account(
        session: Session,
        data: AccountCreate,
        actor: ActorContext,
    ) -> Account:
        """Create a new simulated bank account strictly at zero initial balance."""
        if actor.actor_type not in _ACCOUNT_WRITE_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may create accounts."
            )

        existing = session.scalar(
            select(Account).where(Account.account_number == data.account_number)
        )
        if existing is not None:
            raise ConflictError(
                f"Account with account_number {data.account_number!r} already exists."
            )

        normal_balance = ACCOUNT_TYPE_NORMAL_BALANCE[data.account_type]
        now = clock.utc_now()
        account = Account(
            account_number=data.account_number,
            owner_name=data.owner_name,
            account_type=data.account_type.value,
            normal_balance=normal_balance.value,
            currency=data.currency,
            balance_minor=0,
            status=AccountStatus.ACTIVE.value,
            created_at=now,
            updated_at=now,
        )
        session.add(account)
        flush_session(
            session,
            conflict_message="Account number already exists.",
            validation_message="Account data violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="account.created",
                outcome=AuditOutcome.ALLOWED,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                account_id=account.id,
                details={
                    "account_number": account.account_number,
                    "account_type": account.account_type,
                    "normal_balance": account.normal_balance,
                    "currency": account.currency,
                    "status": account.status,
                },
            ),
        )
        commit_session(
            session,
            conflict_message="Account number already exists.",
            validation_message="Account data violates domain constraints.",
        )
        return account

    @staticmethod
    def get_account(session: Session, account_id: uuid.UUID) -> Account:
        """Return an Account by ID or raise NotFoundError."""
        account = session.get(Account, account_id)
        if account is None:
            raise NotFoundError(f"Account {account_id} was not found.")
        return account

    @staticmethod
    def list_accounts(session: Session, filters: AccountFilter) -> list[Account]:
        """List simulated bank accounts with optional filters and pagination."""
        stmt = select(Account)
        if filters.account_type is not None:
            stmt = stmt.where(Account.account_type == filters.account_type.value)
        if filters.status is not None:
            stmt = stmt.where(Account.status == filters.status.value)
        if filters.currency is not None:
            stmt = stmt.where(Account.currency == filters.currency)
        if filters.account_number is not None:
            stmt = stmt.where(Account.account_number == filters.account_number)

        stmt = (
            stmt.order_by(Account.created_at.asc(), Account.id.asc())
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())

    @staticmethod
    def update_account_status(
        session: Session,
        account_id: uuid.UUID,
        data: AccountStatusUpdate,
        actor: ActorContext,
    ) -> Account:
        """Transition account status along ``active <-> frozen -> closed``."""
        if actor.actor_type not in _ACCOUNT_WRITE_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may update account status."
            )

        account = session.scalar(
            select(Account).where(Account.id == account_id).with_for_update()
        )
        if account is None:
            raise NotFoundError(f"Account {account_id} was not found.")

        old_status = account.status
        new_status = data.status.value
        if (old_status, new_status) not in _LEGAL_ACCOUNT_TRANSITIONS:
            raise InvalidStateTransitionError(
                f"Illegal account status transition from {old_status!r} to {new_status!r}."
            )

        account.status = new_status
        account.updated_at = clock.utc_now()
        flush_session(
            session,
            validation_message="Account status update violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="account.status_updated",
                outcome=AuditOutcome.ALLOWED,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                account_id=account.id,
                details={
                    "account_number": account.account_number,
                    "from_status": old_status,
                    "to_status": new_status,
                },
            ),
        )
        commit_session(
            session,
            validation_message="Account status update violates domain constraints.",
        )
        return account
