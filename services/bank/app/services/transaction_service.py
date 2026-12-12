"""Read-only query service for simulated financial transactions (`transactions`)."""

import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.exceptions import NotFoundError
from app.models import Transaction
from app.schemas.transaction import TransactionFilter


class TransactionService:
    """Domain query service for financial transactions."""

    @staticmethod
    def get_transaction(session: Session, transaction_id: uuid.UUID) -> Transaction:
        """Return a Transaction by ID or raise NotFoundError."""
        transaction = session.get(Transaction, transaction_id)
        if transaction is None:
            raise NotFoundError(f"Transaction {transaction_id} was not found.")
        return transaction

    @staticmethod
    def list_transactions(
        session: Session,
        filters: TransactionFilter,
    ) -> list[Transaction]:
        """List financial transactions with optional filters and pagination."""
        stmt = select(Transaction)
        if filters.transaction_type is not None:
            stmt = stmt.where(
                Transaction.transaction_type == filters.transaction_type.value
            )
        if filters.status is not None:
            stmt = stmt.where(Transaction.status == filters.status.value)
        if filters.source_account_id is not None:
            stmt = stmt.where(
                Transaction.source_account_id == filters.source_account_id
            )
        if filters.destination_account_id is not None:
            stmt = stmt.where(
                Transaction.destination_account_id == filters.destination_account_id
            )
        if filters.account_id is not None:
            stmt = stmt.where(
                or_(
                    Transaction.source_account_id == filters.account_id,
                    Transaction.destination_account_id == filters.account_id,
                )
            )
        if filters.reverses_transaction_id is not None:
            stmt = stmt.where(
                Transaction.reverses_transaction_id == filters.reverses_transaction_id
            )
        if filters.reference_code is not None:
            stmt = stmt.where(Transaction.reference_code == filters.reference_code)

        stmt = (
            stmt.order_by(Transaction.created_at.asc(), Transaction.id.asc())
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())
