"""Add full non-unique lookup index on transactions.reverses_transaction_id.

Revision ID: 0003_tx_reversal_lookup_index
Revises: 0002_stage2_domain_schema
Create Date: 2026-12-11 09:30:00+00:00

Adds the full non-unique B-tree lookup index
``ix_transactions_reverses_transaction_id`` on
``transactions.reverses_transaction_id`` without a partial predicate, while
leaving the existing ``uq_transactions_active_reversal`` partial unique index
and ``ON DELETE RESTRICT`` self-referencing foreign key unchanged.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003_tx_reversal_lookup_index"
down_revision: Union[str, Sequence[str], None] = "0002_stage2_domain_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the full non-unique lookup index on transactions.reverses_transaction_id."""
    op.create_index(
        "ix_transactions_reverses_transaction_id",
        "transactions",
        ["reverses_transaction_id"],
        unique=False,
    )


def downgrade() -> None:
    """Drop only the full non-unique lookup index on transactions.reverses_transaction_id."""
    op.drop_index(
        "ix_transactions_reverses_transaction_id",
        table_name="transactions",
    )
