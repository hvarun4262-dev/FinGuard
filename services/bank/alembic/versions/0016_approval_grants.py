"""Apply least-privilege column-level runtime grants for Stage 4 tables.

Revision ID: 0016_approval_grants
Revises: 0015_payment_exec_transitions
Create Date: 2026-12-27 12:15:00+00:00

Revokes broad ``UPDATE``, ``DELETE``, and ``TRUNCATE`` privileges on
``approvals``, ``review_clearances``, and ``payment_executions`` from
``finguard_bank_runtime`` and grants explicit minimum column-level ``UPDATE``
privileges only (matching ``infra/db/grants.sql``, ``app/db_security.py``, and
ADR 0005 / ADR 0010 / ADR 0011 / ADR 0012 / ADR 0013).
``transactions.request_fingerprint`` remains immutable (no ``UPDATE`` grant).
"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0016_approval_grants"
down_revision: str | None = "0015_payment_exec_transitions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply least-privilege runtime grants on approvals, review_clearances, and payment_executions."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.approvals FROM finguard_bank_runtime';
                EXECUTE 'GRANT SELECT, INSERT ON TABLE public.approvals TO finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, consumed_at, revoked_at, revocation_reason, updated_at) ON TABLE public.approvals TO finguard_bank_runtime';

                EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.review_clearances FROM finguard_bank_runtime';
                EXECUTE 'GRANT SELECT, INSERT ON TABLE public.review_clearances TO finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, invalidated_at, invalidation_reason, consumed_at, updated_at) ON TABLE public.review_clearances TO finguard_bank_runtime';

                EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.payment_executions FROM finguard_bank_runtime';
                EXECUTE 'GRANT SELECT, INSERT ON TABLE public.payment_executions TO finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, transaction_id, failure_code, failure_reason, updated_at, completed_at, reconciled_at, reconciled_by, audit_event_id) ON TABLE public.payment_executions TO finguard_bank_runtime';
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Revoke Stage 4 runtime grants added by 0016."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE ALL ON TABLE public.payment_executions FROM finguard_bank_runtime';
                EXECUTE 'REVOKE ALL ON TABLE public.review_clearances FROM finguard_bank_runtime';
                EXECUTE 'REVOKE ALL ON TABLE public.approvals FROM finguard_bank_runtime';
            END IF;
        END
        $$;
        """
    )
