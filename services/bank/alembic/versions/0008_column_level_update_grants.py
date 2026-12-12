"""Enforce column-level UPDATE grants for finguard_bank_runtime (Decision #2).

Revision ID: 0008_column_level_update_grants
Revises: 0007_audit_hash_chain
Create Date: 2026-12-12 20:00:00+00:00

Implements Approved Decision #2 (``docs/LEDGER_DESIGN.md`` §7.5 and ADR 0005):
- Explicitly revokes table-level ``UPDATE`` privileges from
  ``finguard_bank_runtime`` on all domain tables.
- Grants column-level ``UPDATE (col1, ...)`` solely on approved mutable columns
  for ``accounts``, ``transactions``, ``beneficiaries``, ``invoices``, and
  ``payments``.
- Keeps ``ledger_entries`` and ``audit_events`` strictly ``SELECT, INSERT``
  (zero ``UPDATE``, ``DELETE``, or ``TRUNCATE`` privileges) and ``alembic_version``
  inaccessible to ``finguard_bank_runtime``.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0008_column_level_update_grants"
down_revision: Union[str, Sequence[str], None] = "0007_audit_hash_chain"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Revoke table-level UPDATE and apply column-level UPDATE grants."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "REVOKE UPDATE ON TABLE public.accounts FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.transactions FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.invoices FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.payments FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.ledger_entries FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE ALL ON TABLE public.alembic_version FROM finguard_bank_runtime;"
    )

    op.execute(
        "GRANT UPDATE (balance_minor, status, updated_at) "
        "ON TABLE public.accounts TO finguard_bank_runtime;"
    )
    op.execute(
        "GRANT UPDATE (status, current_attempt_id, executed_at) "
        "ON TABLE public.transactions TO finguard_bank_runtime;"
    )
    op.execute(
        "GRANT UPDATE (status, is_allowlisted, updated_at) "
        "ON TABLE public.beneficiaries TO finguard_bank_runtime;"
    )
    op.execute(
        "GRANT UPDATE (status, updated_at) "
        "ON TABLE public.invoices TO finguard_bank_runtime;"
    )
    op.execute(
        "GRANT UPDATE ("
        "status, rejection_reason, failure_reason, cancellation_reason, "
        "gateway_decision_audit_id, approval_id, transaction_id, "
        "updated_at, executed_at, reversed_at"
        ") ON TABLE public.payments TO finguard_bank_runtime;"
    )


def downgrade() -> None:
    """Remove column-level UPDATE grants added by 0008."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "REVOKE UPDATE ON TABLE public.payments FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.invoices FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.transactions FROM finguard_bank_runtime;"
    )
    op.execute(
        "REVOKE UPDATE ON TABLE public.accounts FROM finguard_bank_runtime;"
    )
