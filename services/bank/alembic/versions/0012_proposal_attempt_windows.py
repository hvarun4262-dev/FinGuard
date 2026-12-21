"""Add proposal_attempt_windows table and column-level runtime grants.

Revision ID: 0012_proposal_attempt_windows
Revises: 0011_payment_reservations
Create Date: 2026-12-20 18:00:00+00:00

Implements bounded per-principal payment proposal-attempt rate-limit state
(one row per ``(principal_type, principal_id)``) without Redis, background
workers, or unbounded storage growth. Grants ``finguard_bank_runtime``
``SELECT, INSERT`` and explicit column-level ``UPDATE`` strictly on mutable
window counter columns.
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0012_proposal_attempt_windows"
down_revision: str | None = "0011_payment_reservations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create proposal_attempt_windows table and apply least-privilege grants."""
    op.create_table(
        "proposal_attempt_windows",
        sa.Column("principal_type", sa.String(length=32), nullable=False),
        sa.Column("principal_id", sa.String(length=128), nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("current_count", sa.Integer(), nullable=False),
        sa.Column("previous_count", sa.Integer(), nullable=False),
        sa.Column("last_rate_limit_audit_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "principal_type",
            "principal_id",
            name="pk_proposal_attempt_windows",
        ),
        sa.CheckConstraint(
            "current_count >= 0",
            name=op.f("ck_proposal_attempt_windows_current_count_non_negative"),
        ),
        sa.CheckConstraint(
            "previous_count >= 0",
            name=op.f("ck_proposal_attempt_windows_previous_count_non_negative"),
        ),
        sa.CheckConstraint(
            "length(trim(principal_type)) > 0",
            name=op.f("ck_proposal_attempt_windows_principal_type_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(principal_id)) > 0",
            name=op.f("ck_proposal_attempt_windows_principal_id_non_empty"),
        ),
    )

    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.proposal_attempt_windows FROM finguard_bank_runtime';
                EXECUTE 'GRANT SELECT, INSERT ON TABLE public.proposal_attempt_windows TO finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (window_started_at, current_count, previous_count, last_rate_limit_audit_at, updated_at) ON TABLE public.proposal_attempt_windows TO finguard_bank_runtime';
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Revoke grants and drop proposal_attempt_windows table."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                    EXECUTE 'REVOKE ALL ON TABLE public.proposal_attempt_windows FROM finguard_bank_runtime';
                END IF;
            END
            $$;
            """
        )

    op.drop_table("proposal_attempt_windows")
