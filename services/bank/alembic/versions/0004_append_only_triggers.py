"""Enforce database-level append-only immutability on ledger_entries and audit_events.

Revision ID: 0004_append_only_triggers
Revises: 0003_tx_reversal_lookup_index
Create Date: 2026-12-11 10:55:00+00:00

Adds defense-in-depth PostgreSQL trigger enforcement (ADR 0005 and
``docs/LEDGER_DESIGN.md`` §7.2-7.3) blocking ``UPDATE``, ``DELETE``, and
``TRUNCATE`` on ``public.ledger_entries`` and ``public.audit_events`` while
preserving legitimate ``INSERT`` operations.

Note on dialect handling:
    ``BEFORE TRUNCATE FOR EACH STATEMENT`` and ``PL/pgSQL`` trigger functions
    are PostgreSQL-specific. Checking ``op.get_bind().dialect.name == "postgresql"``
    emits full PostgreSQL DDL in both live PostgreSQL migrations and Alembic
    offline ``--sql`` generation, while allowing SQLite-backed Alembic chain
    unit tests to step across revisions cleanly.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004_append_only_triggers"
down_revision: Union[str, Sequence[str], None] = "0003_tx_reversal_lookup_index"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create PostgreSQL append-only functions and row/statement triggers."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_ledger_entries_append_only()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "%": % is forbidden.',
                TG_TABLE_NAME, TG_OP;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_ledger_entries_block_update_delete
        BEFORE UPDATE OR DELETE ON public.ledger_entries
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_ledger_entries_append_only();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_ledger_entries_block_truncate
        BEFORE TRUNCATE ON public.ledger_entries
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_ledger_entries_append_only();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_audit_events_append_only()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "%": % is forbidden.',
                TG_TABLE_NAME, TG_OP;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_block_update_delete
        BEFORE UPDATE OR DELETE ON public.audit_events
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_audit_events_append_only();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_block_truncate
        BEFORE TRUNCATE ON public.audit_events
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_audit_events_append_only();
        """
    )


def downgrade() -> None:
    """Remove only the append-only triggers and functions added by 0004."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "DROP TRIGGER IF EXISTS trg_audit_events_block_truncate ON public.audit_events;"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_audit_events_block_update_delete ON public.audit_events;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_audit_events_append_only();"
    )

    op.execute(
        "DROP TRIGGER IF EXISTS trg_ledger_entries_block_truncate ON public.ledger_entries;"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_ledger_entries_block_update_delete ON public.ledger_entries;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_ledger_entries_append_only();"
    )
