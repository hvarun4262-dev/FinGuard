"""Initial empty baseline migration for the Bank Service.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-07 20:15:00+00:00

This baseline intentionally creates no application tables yet. It anchors the
Alembic revision history so future tasks can add financial domain tables on
top of a verified initial revision.
"""

from typing import Sequence, Union


# revision identifiers, used by Alembic.
revision: str = "0001_baseline"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Apply baseline revision (no schema tables defined yet)."""
    pass


def downgrade() -> None:
    """Revert baseline revision."""
    pass
