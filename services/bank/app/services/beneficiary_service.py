"""Domain service for synthetic external beneficiaries (`beneficiaries`)."""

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
from app.models import Beneficiary
from app.models.enums import AuditOutcome, BeneficiaryStatus
from app.schemas.audit import AuditEventCreate
from app.schemas.beneficiary import (
    BeneficiaryCreate,
    BeneficiaryFilter,
    BeneficiaryUpdate,
)
from app.schemas.common import ActorContext
from app.services._db_utils import commit_session, flush_session
from app.services.audit_service import AuditService

_BENEFICIARY_WRITE_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.ADMIN, PrincipalType.SYSTEM}
)

_LEGAL_BENEFICIARY_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        (BeneficiaryStatus.ACTIVE.value, BeneficiaryStatus.SUSPENDED.value),
        (BeneficiaryStatus.ACTIVE.value, BeneficiaryStatus.ARCHIVED.value),
        (BeneficiaryStatus.SUSPENDED.value, BeneficiaryStatus.ACTIVE.value),
        (BeneficiaryStatus.SUSPENDED.value, BeneficiaryStatus.ARCHIVED.value),
    }
)


class BeneficiaryService:
    """Business operations for synthetic external payees with immutable bank coordinates."""

    @staticmethod
    def create_beneficiary(
        session: Session,
        data: BeneficiaryCreate,
        actor: ActorContext,
    ) -> Beneficiary:
        """Create an authoritative synthetic beneficiary (initially ``active``)."""
        if actor.actor_type not in _BENEFICIARY_WRITE_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may create beneficiaries."
            )

        existing_code = session.scalar(
            select(Beneficiary).where(
                Beneficiary.beneficiary_code == data.beneficiary_code
            )
        )
        if existing_code is not None:
            raise ConflictError(
                f"Beneficiary with beneficiary_code {data.beneficiary_code!r} already exists."
            )

        existing_bank_pair = session.scalar(
            select(Beneficiary).where(
                Beneficiary.bank_account_number == data.bank_account_number,
                Beneficiary.routing_code == data.routing_code,
            )
        )
        if existing_bank_pair is not None:
            raise ConflictError(
                "Beneficiary with the specified bank_account_number and routing_code already exists."
            )

        now = clock.utc_now()
        allowlisted_at = now if data.is_allowlisted else None
        beneficiary = Beneficiary(
            beneficiary_code=data.beneficiary_code,
            legal_name=data.legal_name,
            display_name=data.display_name,
            bank_name=data.bank_name,
            bank_account_number=data.bank_account_number,
            routing_code=data.routing_code,
            currency=data.currency,
            status=BeneficiaryStatus.ACTIVE.value,
            is_allowlisted=data.is_allowlisted,
            allowlisted_at=allowlisted_at,
            created_by=actor.actor_id,
            created_at=now,
            updated_at=now,
        )
        session.add(beneficiary)
        flush_session(
            session,
            conflict_message="Beneficiary code or bank coordinate pair already exists.",
            validation_message="Beneficiary data violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="beneficiary.created",
                outcome=AuditOutcome.ALLOWED,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                details={
                    "beneficiary_id": beneficiary.id,
                    "beneficiary_code": beneficiary.beneficiary_code,
                    "currency": beneficiary.currency,
                    "status": beneficiary.status,
                    "is_allowlisted": beneficiary.is_allowlisted,
                    "allowlisted_at": beneficiary.allowlisted_at,
                },
            ),
        )
        commit_session(
            session,
            conflict_message="Beneficiary code or bank coordinate pair already exists.",
            validation_message="Beneficiary data violates domain constraints.",
        )
        return beneficiary

    @staticmethod
    def get_beneficiary(
        session: Session,
        beneficiary_id: uuid.UUID,
    ) -> Beneficiary:
        """Return a Beneficiary by ID or raise NotFoundError."""
        beneficiary = session.get(Beneficiary, beneficiary_id)
        if beneficiary is None:
            raise NotFoundError(f"Beneficiary {beneficiary_id} was not found.")
        return beneficiary

    @staticmethod
    def list_beneficiaries(
        session: Session,
        filters: BeneficiaryFilter,
    ) -> list[Beneficiary]:
        """List synthetic beneficiaries with optional filters and pagination."""
        stmt = select(Beneficiary)
        if filters.status is not None:
            stmt = stmt.where(Beneficiary.status == filters.status.value)
        if filters.is_allowlisted is not None:
            stmt = stmt.where(Beneficiary.is_allowlisted == filters.is_allowlisted)
        if filters.beneficiary_code is not None:
            stmt = stmt.where(Beneficiary.beneficiary_code == filters.beneficiary_code)
        if filters.currency is not None:
            stmt = stmt.where(Beneficiary.currency == filters.currency)

        stmt = (
            stmt.order_by(Beneficiary.created_at.asc(), Beneficiary.id.asc())
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())

    @staticmethod
    def update_beneficiary(
        session: Session,
        beneficiary_id: uuid.UUID,
        data: BeneficiaryUpdate,
        actor: ActorContext,
    ) -> Beneficiary:
        """Update beneficiary operational status and/or allowlist flag."""
        if actor.actor_type not in _BENEFICIARY_WRITE_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may update beneficiaries."
            )

        beneficiary = session.scalar(
            select(Beneficiary)
            .where(Beneficiary.id == beneficiary_id)
            .with_for_update()
        )
        if beneficiary is None:
            raise NotFoundError(f"Beneficiary {beneficiary_id} was not found.")

        old_status = beneficiary.status
        old_allowlisted = beneficiary.is_allowlisted

        if old_status == BeneficiaryStatus.ARCHIVED.value:
            raise InvalidStateTransitionError(
                "Beneficiary is in terminal 'archived' state and cannot be modified."
            )

        target_status = data.status.value if data.status is not None else old_status
        target_allowlisted = (
            data.is_allowlisted
            if data.is_allowlisted is not None
            else old_allowlisted
        )

        if target_status != old_status:
            if (old_status, target_status) not in _LEGAL_BENEFICIARY_TRANSITIONS:
                raise InvalidStateTransitionError(
                    f"Illegal beneficiary status transition from {old_status!r} to {target_status!r}."
                )
        elif target_allowlisted == old_allowlisted:
            raise InvalidStateTransitionError(
                f"Beneficiary is already in status {old_status!r} with identical allowlist state."
            )

        now = clock.utc_now()
        old_allowlisted_at = beneficiary.allowlisted_at
        beneficiary.status = target_status
        beneficiary.is_allowlisted = target_allowlisted
        if not old_allowlisted and target_allowlisted:
            beneficiary.allowlisted_at = now
        elif old_allowlisted and not target_allowlisted:
            beneficiary.allowlisted_at = None
        # Keep allowlisted_at unchanged when is_allowlisted stays True or stays False.
        beneficiary.updated_at = now
        flush_session(
            session,
            validation_message="Beneficiary update violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="beneficiary.updated",
                outcome=AuditOutcome.ALLOWED,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                details={
                    "beneficiary_id": beneficiary.id,
                    "beneficiary_code": beneficiary.beneficiary_code,
                    "from_status": old_status,
                    "to_status": target_status,
                    "from_is_allowlisted": old_allowlisted,
                    "to_is_allowlisted": target_allowlisted,
                    "from_allowlisted_at": old_allowlisted_at,
                    "to_allowlisted_at": beneficiary.allowlisted_at,
                },
            ),
        )
        commit_session(
            session,
            validation_message="Beneficiary update violates domain constraints.",
        )
        return beneficiary
