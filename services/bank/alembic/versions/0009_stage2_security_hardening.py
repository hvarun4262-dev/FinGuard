"""Enforce Stage 2 payment initial-state and active-account execution invariants.

Revision ID: 0009_stage2_security_hardening
Revises: 0008_column_level_update_grants
Create Date: 2026-12-16 17:00:00+00:00

Implements Task 6G PostgreSQL security hardening:
1. ``trg_payments_enforce_initial_state`` (``BEFORE INSERT FOR EACH ROW`` on
   ``public.payments``): independently enforces ``docs/PAYMENT_STATE_MACHINE.md``
   §2 & §4 so direct SQL inserts cannot bypass ``PaymentService`` by inserting a
   payment directly into ``gateway_approved``, ``approved``, ``executed``,
   ``rejected``, ``failed``, ``cancelled``, or ``reversed`` status, nor attach
   pre-populated gateway/approval/transaction/reason/settlement fields at insert.
2. ``trg_transactions_require_active_accounts`` (``CONSTRAINT TRIGGER ...
   DEFERRABLE INITIALLY DEFERRED`` on ``public.transactions``): enforces
   ``docs/PAYMENT_STATE_MACHINE.md`` §4 & ``LedgerService`` at ``COMMIT`` so any
   ``executed`` transaction requires both ``source_account_id`` and
   ``destination_account_id`` to be in ``active`` status (blocking ``frozen``
   and ``closed`` accounts even on direct SQL writes, while locking rows
   ``FOR SHARE`` in ascending UUID order). Non-executed transactions
   (``pending``, ``authorized``, ``rejected``, ``failed``) remain permitted to
   support failure diagnostics.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0009_stage2_security_hardening"
down_revision: Union[str, Sequence[str], None] = "0008_column_level_update_grants"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create payment initial-state and active-account execution triggers."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_payments_enforce_initial_state()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF NEW.status IS DISTINCT FROM 'proposed' THEN
                RAISE EXCEPTION 'Invalid initial payment status "%": new payments must start in "proposed".',
                    NEW.status;
            END IF;

            IF NEW.gateway_decision_audit_id IS NOT NULL
               OR NEW.approval_id IS NOT NULL
               OR NEW.transaction_id IS NOT NULL
               OR NEW.rejection_reason IS NOT NULL
               OR NEW.failure_reason IS NOT NULL
               OR NEW.cancellation_reason IS NOT NULL
               OR NEW.executed_at IS NOT NULL
               OR NEW.reversed_at IS NOT NULL THEN
                RAISE EXCEPTION 'New payment in status "proposed" cannot carry gateway, approval, execution, reason, or settlement timestamps.';
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_payments_enforce_initial_state
        BEFORE INSERT ON public.payments
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_enforce_initial_state();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_transactions_require_active_accounts()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_tx public.transactions%ROWTYPE;
            v_first_id uuid;
            v_second_id uuid;
            v_acct_row record;
            v_src_status text;
            v_dst_status text;
        BEGIN
            SELECT *
            INTO v_tx
            FROM public.transactions
            WHERE id = NEW.id;

            IF NOT FOUND OR v_tx.status <> 'executed' THEN
                RETURN NULL;
            END IF;

            IF v_tx.source_account_id <= v_tx.destination_account_id THEN
                v_first_id := v_tx.source_account_id;
                v_second_id := v_tx.destination_account_id;
            ELSE
                v_first_id := v_tx.destination_account_id;
                v_second_id := v_tx.source_account_id;
            END IF;

            -- Lock accounts FOR SHARE in ascending UUID order to prevent concurrent status races.
            FOR v_acct_row IN
                SELECT id, status
                FROM public.accounts
                WHERE id IN (v_first_id, v_second_id)
                ORDER BY id ASC
                FOR SHARE
            LOOP
                IF v_acct_row.id = v_tx.source_account_id THEN
                    v_src_status := v_acct_row.status;
                END IF;
                IF v_acct_row.id = v_tx.destination_account_id THEN
                    v_dst_status := v_acct_row.status;
                END IF;
            END LOOP;

            IF v_src_status IS DISTINCT FROM 'active'
               OR v_dst_status IS DISTINCT FROM 'active' THEN
                RAISE EXCEPTION 'Account status violation: executed transaction "%" requires active accounts (source status "%", destination status "%").',
                    v_tx.id, COALESCE(v_src_status, '<missing>'), COALESCE(v_dst_status, '<missing>');
            END IF;

            RETURN NULL;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_transactions_require_active_accounts
        AFTER INSERT OR UPDATE OF
            status,
            source_account_id,
            destination_account_id
        ON public.transactions
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_transactions_require_active_accounts();
        """
    )


def downgrade() -> None:
    """Remove only the triggers and functions introduced by 0009."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "DROP TRIGGER IF EXISTS trg_transactions_require_active_accounts ON public.transactions;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_transactions_require_active_accounts();"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_payments_enforce_initial_state ON public.payments;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_payments_enforce_initial_state();"
    )
