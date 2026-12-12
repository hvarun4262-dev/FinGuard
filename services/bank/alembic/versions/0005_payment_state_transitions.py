"""Enforce database-level payment state-machine transitions on public.payments.

Revision ID: 0005_payment_state_transitions
Revises: 0004_append_only_triggers
Create Date: 2026-12-11 18:45:00+00:00

Adds a PostgreSQL ``BEFORE UPDATE FOR EACH ROW`` trigger and dedicated PL/pgSQL
function on ``public.payments`` to enforce the approved payment state machine
(``docs/PAYMENT_STATE_MACHINE.md``, ``docs/LEDGER_DESIGN.md`` §5.4 & §7.2, and
ADR 0004/0005):
- Rejects mutations to all 12 core immutable business/origin columns after insert.
- Validates old and new payment statuses against the 8 documented states.
- Permits only the 10 documented state transitions and blocks all 46 illegal
  cross-state transitions, including any transition out of terminal states
  (``rejected``, ``cancelled``, ``failed``, ``reversed``).
- Enforces lifecycle-dependent required linkages, non-empty reason fields,
  immutability of finalized linkage/reason/timestamp fields, and documented
  timestamp consistency (``executed_at``, ``reversed_at``).
- Preserves valid initial inserts and permitted ``updated_at`` updates.

Note on dialect handling:
    PL/pgSQL trigger functions are PostgreSQL-specific. Checking
    ``op.get_bind().dialect.name == "postgresql"`` emits full PostgreSQL DDL in
    both live PostgreSQL migrations and Alembic offline ``--sql`` generation,
    while allowing SQLite-backed Alembic chain unit tests to step cleanly.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0005_payment_state_transitions"
down_revision: Union[str, Sequence[str], None] = "0004_append_only_triggers"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create PostgreSQL payment state-transition trigger function and trigger."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_payments_enforce_state_transition()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            -- 1. Core business, payee, invoice, amount, and origin fields are
            --    unconditionally immutable after insert (TOCTOU protection).
            IF NEW.id IS DISTINCT FROM OLD.id THEN
                RAISE EXCEPTION 'Immutable payment field "id" cannot be modified after insert.';
            END IF;
            IF NEW.payment_reference IS DISTINCT FROM OLD.payment_reference THEN
                RAISE EXCEPTION 'Immutable payment field "payment_reference" cannot be modified after insert.';
            END IF;
            IF NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key THEN
                RAISE EXCEPTION 'Immutable payment field "idempotency_key" cannot be modified after insert.';
            END IF;
            IF NEW.invoice_id IS DISTINCT FROM OLD.invoice_id THEN
                RAISE EXCEPTION 'Immutable payment field "invoice_id" cannot be modified after insert.';
            END IF;
            IF NEW.beneficiary_id IS DISTINCT FROM OLD.beneficiary_id THEN
                RAISE EXCEPTION 'Immutable payment field "beneficiary_id" cannot be modified after insert.';
            END IF;
            IF NEW.source_account_id IS DISTINCT FROM OLD.source_account_id THEN
                RAISE EXCEPTION 'Immutable payment field "source_account_id" cannot be modified after insert.';
            END IF;
            IF NEW.amount_minor IS DISTINCT FROM OLD.amount_minor THEN
                RAISE EXCEPTION 'Immutable payment field "amount_minor" cannot be modified after insert.';
            END IF;
            IF NEW.currency IS DISTINCT FROM OLD.currency THEN
                RAISE EXCEPTION 'Immutable payment field "currency" cannot be modified after insert.';
            END IF;
            IF NEW.proposed_by_type IS DISTINCT FROM OLD.proposed_by_type THEN
                RAISE EXCEPTION 'Immutable payment field "proposed_by_type" cannot be modified after insert.';
            END IF;
            IF NEW.proposed_by_id IS DISTINCT FROM OLD.proposed_by_id THEN
                RAISE EXCEPTION 'Immutable payment field "proposed_by_id" cannot be modified after insert.';
            END IF;
            IF NEW.purpose IS DISTINCT FROM OLD.purpose THEN
                RAISE EXCEPTION 'Immutable payment field "purpose" cannot be modified after insert.';
            END IF;
            IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'Immutable payment field "created_at" cannot be modified after insert.';
            END IF;

            -- 2. Validate existing and target statuses against the 8 approved states.
            IF OLD.status NOT IN (
                'proposed', 'gateway_approved', 'approved', 'executed',
                'rejected', 'failed', 'cancelled', 'reversed'
            ) THEN
                RAISE EXCEPTION 'Invalid existing payment status "%".', OLD.status;
            END IF;

            IF NEW.status NOT IN (
                'proposed', 'gateway_approved', 'approved', 'executed',
                'rejected', 'failed', 'cancelled', 'reversed'
            ) THEN
                RAISE EXCEPTION 'Invalid target payment status "%".', NEW.status;
            END IF;

            -- 3. Enforce legal state transitions and terminal-state protection.
            IF NEW.status IS DISTINCT FROM OLD.status THEN
                IF OLD.status IN ('rejected', 'cancelled', 'failed', 'reversed') THEN
                    RAISE EXCEPTION 'Illegal payment status transition from terminal state "%" to "%".',
                        OLD.status, NEW.status;
                END IF;

                IF NOT (
                    (OLD.status = 'proposed' AND NEW.status IN ('gateway_approved', 'rejected', 'cancelled'))
                    OR (OLD.status = 'gateway_approved' AND NEW.status IN ('approved', 'rejected', 'cancelled'))
                    OR (OLD.status = 'approved' AND NEW.status IN ('executed', 'failed', 'cancelled'))
                    OR (OLD.status = 'executed' AND NEW.status = 'reversed')
                ) THEN
                    RAISE EXCEPTION 'Illegal payment status transition from "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
            END IF;

            -- 4. Protect lifecycle-dependent fields once finalized or in terminal states.
            IF OLD.gateway_decision_audit_id IS NOT NULL
               AND NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "gateway_decision_audit_id" cannot be modified once set.';
            END IF;
            IF OLD.approval_id IS NOT NULL
               AND NEW.approval_id IS DISTINCT FROM OLD.approval_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "approval_id" cannot be modified once set.';
            END IF;
            IF OLD.transaction_id IS NOT NULL
               AND NEW.transaction_id IS DISTINCT FROM OLD.transaction_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "transaction_id" cannot be modified once set.';
            END IF;
            IF OLD.executed_at IS NOT NULL
               AND NEW.executed_at IS DISTINCT FROM OLD.executed_at THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "executed_at" cannot be modified once set.';
            END IF;
            IF OLD.reversed_at IS NOT NULL
               AND NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "reversed_at" cannot be modified once set.';
            END IF;

            IF OLD.status IN ('rejected', 'cancelled', 'failed', 'reversed') THEN
                IF NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id
                   OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
                   OR NEW.transaction_id IS DISTINCT FROM OLD.transaction_id
                   OR NEW.rejection_reason IS DISTINCT FROM OLD.rejection_reason
                   OR NEW.failure_reason IS DISTINCT FROM OLD.failure_reason
                   OR NEW.cancellation_reason IS DISTINCT FROM OLD.cancellation_reason
                   OR NEW.executed_at IS DISTINCT FROM OLD.executed_at
                   OR NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
                    RAISE EXCEPTION 'Payment in terminal state "%" cannot modify lifecycle fields.', OLD.status;
                END IF;
            END IF;

            -- 5. Validate required linkages, reason fields, and timestamp consistency
            --    for the target lifecycle status.
            IF NEW.status = 'proposed' THEN
                IF NEW.gateway_decision_audit_id IS NOT NULL
                   OR NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "proposed" cannot carry gateway, approval, execution, reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'gateway_approved' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "gateway_approved" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "gateway_approved" cannot carry approval, execution, reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'approved' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "approved" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "approved" requires non-null "approval_id".';
                END IF;
                IF NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "approved" cannot carry transaction, reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'executed' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "approval_id".';
                END IF;
                IF NEW.transaction_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "transaction_id".';
                END IF;
                IF NEW.executed_at IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "executed_at".';
                END IF;
                IF NEW.reversed_at IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "executed" cannot carry reversal timestamp or rejection/failure/cancellation reasons.';
                END IF;
            ELSIF NEW.status = 'reversed' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "approval_id".';
                END IF;
                IF NEW.transaction_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "transaction_id".';
                END IF;
                IF NEW.executed_at IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "executed_at".';
                END IF;
                IF NEW.reversed_at IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "reversed_at".';
                END IF;
                IF NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "reversed" cannot carry rejection, failure, or cancellation reasons.';
                END IF;
            ELSIF NEW.status = 'rejected' THEN
                IF NEW.rejection_reason IS NULL OR length(trim(NEW.rejection_reason)) = 0 THEN
                    RAISE EXCEPTION 'Payment transition to "rejected" requires non-empty "rejection_reason".';
                END IF;
                IF NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "rejected" cannot carry approval, transaction, failure/cancellation reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'cancelled' THEN
                IF NEW.cancellation_reason IS NULL OR length(trim(NEW.cancellation_reason)) = 0 THEN
                    RAISE EXCEPTION 'Payment transition to "cancelled" requires non-empty "cancellation_reason".';
                END IF;
                IF OLD.status = 'proposed'
                   AND (NEW.gateway_decision_audit_id IS NOT NULL OR NEW.approval_id IS NOT NULL) THEN
                    RAISE EXCEPTION 'Payment cancelled from "proposed" cannot carry gateway or approval linkage.';
                END IF;
                IF OLD.status = 'gateway_approved' AND NEW.approval_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment cancelled from "gateway_approved" cannot carry approval linkage.';
                END IF;
                IF NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "cancelled" cannot carry transaction, rejection/failure reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'failed' THEN
                IF NEW.failure_reason IS NULL OR length(trim(NEW.failure_reason)) = 0 THEN
                    RAISE EXCEPTION 'Payment transition to "failed" requires non-empty "failure_reason".';
                END IF;
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "failed" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "failed" requires non-null "approval_id".';
                END IF;
                IF NEW.rejection_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "failed" cannot carry rejection/cancellation reason or settlement timestamps.';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_payments_enforce_state_transition
        BEFORE UPDATE ON public.payments
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_enforce_state_transition();
        """
    )


def downgrade() -> None:
    """Remove only the payment state-transition trigger and function added by 0005."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "DROP TRIGGER IF EXISTS trg_payments_enforce_state_transition ON public.payments;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_payments_enforce_state_transition();"
    )
