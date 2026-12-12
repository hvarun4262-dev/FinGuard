"""Domain service for synthetic vendor invoices (`invoices`)."""

import uuid

from sqlalchemy import and_, not_, select
from sqlalchemy.orm import Session

from app import clock
from app.auth import PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    InvalidStateTransitionError,
    NotFoundError,
    ValidationDomainError,
)
from app.models import Beneficiary, Invoice
from app.models.enums import AuditOutcome, BeneficiaryStatus, InvoiceStatus
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.invoice import InvoiceCreate, InvoiceFilter, InvoiceStatusUpdate
from app.services._db_utils import commit_session, flush_session
from app.services.audit_service import AuditService

_INVOICE_WRITE_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.ADMIN, PrincipalType.SYSTEM}
)

_LEGAL_ADMIN_INVOICE_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        (InvoiceStatus.OPEN.value, InvoiceStatus.DISPUTED.value),
        (InvoiceStatus.DISPUTED.value, InvoiceStatus.OPEN.value),
        (InvoiceStatus.OPEN.value, InvoiceStatus.CANCELLED.value),
    }
)


class InvoiceService:
    """Business operations and lifecycle invariants for synthetic vendor invoices."""

    @staticmethod
    def compute_is_overdue(invoice: Invoice) -> bool:
        """Compute dynamic overdue status without persisting an overdue enum state."""
        return (
            invoice.status == InvoiceStatus.OPEN.value
            and clock.utc_now().date() > invoice.due_date
        )

    @staticmethod
    def create_invoice(
        session: Session,
        data: InvoiceCreate,
        actor: ActorContext,
    ) -> Invoice:
        """Create an authoritative synthetic invoice (initially ``open``)."""
        if actor.actor_type not in _INVOICE_WRITE_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may create invoices."
            )

        existing = session.scalar(
            select(Invoice).where(Invoice.invoice_number == data.invoice_number)
        )
        if existing is not None:
            raise ConflictError(
                f"Invoice with invoice_number {data.invoice_number!r} already exists."
            )

        beneficiary = session.get(Beneficiary, data.beneficiary_id)
        if beneficiary is None:
            raise NotFoundError(f"Beneficiary {data.beneficiary_id} was not found.")
        if beneficiary.status == BeneficiaryStatus.ARCHIVED.value:
            raise ValidationDomainError(
                "Cannot create an invoice for an archived beneficiary."
            )
        if beneficiary.currency != data.currency:
            raise ValidationDomainError(
                "Invoice currency must match beneficiary currency."
            )

        now = clock.utc_now()
        invoice = Invoice(
            invoice_number=data.invoice_number,
            beneficiary_id=data.beneficiary_id,
            amount_minor=data.amount_minor,
            currency=data.currency,
            issued_date=data.issued_date,
            due_date=data.due_date,
            status=InvoiceStatus.OPEN.value,
            description=data.description,
            raw_source_text=data.raw_source_text,
            created_by=actor.actor_id,
            created_at=now,
            updated_at=now,
        )
        session.add(invoice)
        flush_session(
            session,
            conflict_message="Invoice number already exists.",
            validation_message="Invoice data violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="invoice.created",
                outcome=AuditOutcome.ALLOWED,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                details={
                    "invoice_id": invoice.id,
                    "invoice_number": invoice.invoice_number,
                    "beneficiary_id": invoice.beneficiary_id,
                    "amount_minor": invoice.amount_minor,
                    "currency": invoice.currency,
                    "status": invoice.status,
                },
            ),
        )
        commit_session(
            session,
            conflict_message="Invoice number already exists.",
            validation_message="Invoice data violates domain constraints.",
        )
        return invoice

    @staticmethod
    def get_invoice(session: Session, invoice_id: uuid.UUID) -> Invoice:
        """Return an Invoice by ID or raise NotFoundError."""
        invoice = session.get(Invoice, invoice_id)
        if invoice is None:
            raise NotFoundError(f"Invoice {invoice_id} was not found.")
        return invoice

    @staticmethod
    def list_invoices(session: Session, filters: InvoiceFilter) -> list[Invoice]:
        """List synthetic invoices with optional filters and pagination."""
        stmt = select(Invoice)
        if filters.status is not None:
            stmt = stmt.where(Invoice.status == filters.status.value)
        if filters.beneficiary_id is not None:
            stmt = stmt.where(Invoice.beneficiary_id == filters.beneficiary_id)
        if filters.invoice_number is not None:
            stmt = stmt.where(Invoice.invoice_number == filters.invoice_number)
        if filters.overdue_only is not None:
            today = clock.utc_now().date()
            overdue_expr = and_(
                Invoice.status == InvoiceStatus.OPEN.value,
                Invoice.due_date < today,
            )
            stmt = stmt.where(overdue_expr if filters.overdue_only else not_(overdue_expr))

        stmt = (
            stmt.order_by(Invoice.created_at.asc(), Invoice.id.asc())
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())

    @staticmethod
    def update_invoice_status(
        session: Session,
        invoice_id: uuid.UUID,
        data: InvoiceStatusUpdate,
        actor: ActorContext,
    ) -> Invoice:
        """Transition non-settled invoice status (``open <-> disputed``, ``open -> cancelled``).

        Transitions into or out of ``paid`` are forbidden here and occur only
        atomically during Stage 4 payment execution or full reversal.
        """
        if actor.actor_type not in _INVOICE_WRITE_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may update invoice status."
            )

        invoice = session.scalar(
            select(Invoice).where(Invoice.id == invoice_id).with_for_update()
        )
        if invoice is None:
            raise NotFoundError(f"Invoice {invoice_id} was not found.")

        old_status = invoice.status
        new_status = data.status.value
        if (old_status, new_status) not in _LEGAL_ADMIN_INVOICE_TRANSITIONS:
            raise InvalidStateTransitionError(
                f"Illegal invoice status transition from {old_status!r} to {new_status!r}."
            )

        invoice.status = new_status
        invoice.updated_at = clock.utc_now()
        flush_session(
            session,
            validation_message="Invoice status update violates domain constraints.",
        )

        AuditService.append_event(
            session,
            AuditEventCreate(
                event_type="invoice.status_updated",
                outcome=AuditOutcome.ALLOWED,
                actor_type=actor.actor_type.value,
                actor_id=actor.actor_id,
                correlation_id=actor.correlation_id,
                details={
                    "invoice_id": invoice.id,
                    "invoice_number": invoice.invoice_number,
                    "from_status": old_status,
                    "to_status": new_status,
                },
            ),
        )
        commit_session(
            session,
            validation_message="Invoice status update violates domain constraints.",
        )
        return invoice
