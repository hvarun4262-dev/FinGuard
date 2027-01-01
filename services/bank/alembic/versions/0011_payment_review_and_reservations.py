"""Add pending_review payment lifecycle and payment_reservations foundation.

Revision ID: 0011_payment_reservations
Revises: 0010_beneficiary_allowlisted_at
Create Date: 2026-12-18 19:45:00+00:00

Implements Stage 3C (Payment Review and Reservation Database Foundation):
1. Extends ``public.payments`` status validation (``ck_payments_status_valid``),
   active-invoice lock (``uq_payments_active_invoice``), and PostgreSQL
   ``BEFORE UPDATE`` state-transition enforcement
   (``fn_payments_enforce_state_transition``) to support ``pending_review``
   (``proposed -> pending_review -> gateway_approved | rejected | cancelled``).
2. Adds ``ix_payments_spend_accounting`` partial index on
   ``payments(source_account_id, executed_at)`` for ``executed`` and
   ``reversed`` payments supporting POL-004 rolling-window accounting.
3. Creates ``public.payment_reservations`` with strict constraints, lookup
   indexes, PostgreSQL lifecycle/immutability/concurrency triggers, deferred
   cross-table ``payments <-> payment_reservations`` consistency triggers, and
   least-privilege column-level ``UPDATE (status, released_at)`` grants for
   ``finguard_bank_runtime``.
"""

from collections.abc import Sequence
from typing import Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0011_payment_reservations"
down_revision: Union[str, Sequence[str], None] = "0010_beneficiary_allowlisted_at"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_STAGE2_STATUS_CHECK_SQL = (
    "status IN ('proposed', 'gateway_approved', 'approved', 'executed', "
    "'rejected', 'failed', 'cancelled', 'reversed')"
)
_STAGE3_STATUS_CHECK_SQL = (
    "status IN ('proposed', 'pending_review', 'gateway_approved', "
    "'approved', 'executed', 'rejected', 'failed', 'cancelled', 'reversed')"
)

_STAGE2_ACTIVE_INVOICE_WHERE = (
    "status IN ('proposed', 'gateway_approved', 'approved', 'executed')"
)
_STAGE3_ACTIVE_INVOICE_WHERE = (
    "status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed')"
)

_STAGE2_PAYMENT_TRANSITION_FUNCTION_SQL = """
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

_STAGE3_PAYMENT_TRANSITION_FUNCTION_SQL = """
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

    -- 2. Validate existing and target statuses against the 9 Stage 3 states.
    IF OLD.status NOT IN (
        'proposed', 'pending_review', 'gateway_approved', 'approved', 'executed',
        'rejected', 'failed', 'cancelled', 'reversed'
    ) THEN
        RAISE EXCEPTION 'Invalid existing payment status "%".', OLD.status;
    END IF;

    IF NEW.status NOT IN (
        'proposed', 'pending_review', 'gateway_approved', 'approved', 'executed',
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
            (OLD.status = 'proposed' AND NEW.status IN ('pending_review', 'gateway_approved', 'rejected', 'cancelled'))
            OR (OLD.status = 'pending_review' AND NEW.status IN ('gateway_approved', 'rejected', 'cancelled'))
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
    ELSIF NEW.status = 'pending_review' THEN
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "pending_review" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NOT NULL
           OR NEW.transaction_id IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "pending_review" cannot carry approval, execution, reason, or settlement timestamps.';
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
        IF OLD.status = 'pending_review' AND NEW.approval_id IS NOT NULL THEN
            RAISE EXCEPTION 'Payment cancelled from "pending_review" cannot carry approval linkage.';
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


def _replace_payment_status_check(check_sql: str) -> None:
    """Replace ``ck_payments_status_valid`` safely on PostgreSQL or SQLite."""
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("payments") as batch_op:
            batch_op.drop_constraint(op.f("ck_payments_status_valid"), type_="check")
            batch_op.create_check_constraint(
                op.f("ck_payments_status_valid"),
                check_sql,
            )
    elif bind.dialect.name == "postgresql":
        if op.get_context().as_sql:
            # Offline SQL generation uses MockConnection, which does not support
            # sa.inspect(). Constraint ck_payments_status_valid is created with
            # op.f() in 0002_stage2_domain_schema.
            actual_name = "ck_payments_status_valid"
        else:
            recognized_names = (
                "ck_payments_status_valid",
                "ck_payments_ck_payments_status_valid",
            )
            existing_names = {
                row["name"]
                for row in sa.inspect(bind).get_check_constraints("payments")
                if row.get("name") is not None
            }
            matches = sorted(existing_names.intersection(recognized_names))
            if len(matches) != 1:
                if not matches:
                    raise RuntimeError(
                        "Expected exactly one payment status CHECK constraint on "
                        f"'payments' matching {recognized_names}, found none "
                        f"(existing CHECK constraints: {sorted(existing_names)})."
                    )
                raise RuntimeError(
                    "Expected exactly one payment status CHECK constraint on "
                    f"'payments' matching {recognized_names}, found multiple: {matches}."
                )
            actual_name = matches[0]
        op.drop_constraint(
            op.f(actual_name),
            "payments",
            type_="check",
        )
        op.create_check_constraint(
            op.f("ck_payments_status_valid"),
            "payments",
            check_sql,
        )
    else:
        op.drop_constraint(
            op.f("ck_payments_status_valid"),
            "payments",
            type_="check",
        )
        op.create_check_constraint(
            op.f("ck_payments_status_valid"),
            "payments",
            check_sql,
        )


def upgrade() -> None:
    """Apply Stage 3C pending_review lifecycle and payment_reservations foundation."""
    # 1. Extend payments status constraint, active-invoice lock, and spend index.
    op.drop_index("uq_payments_active_invoice", table_name="payments")
    _replace_payment_status_check(_STAGE3_STATUS_CHECK_SQL)
    op.create_index(
        "uq_payments_active_invoice",
        "payments",
        ["invoice_id"],
        unique=True,
        sqlite_where=sa.text(_STAGE3_ACTIVE_INVOICE_WHERE),
        postgresql_where=sa.text(_STAGE3_ACTIVE_INVOICE_WHERE),
    )
    op.create_index(
        "ix_payments_spend_accounting",
        "payments",
        ["source_account_id", "executed_at"],
        unique=False,
        sqlite_where=sa.text("status IN ('executed', 'reversed')"),
        postgresql_where=sa.text("status IN ('executed', 'reversed')"),
    )

    # 2. Create payment_reservations table and supporting indexes.
    op.create_table(
        "payment_reservations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("payment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_account_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("released_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "amount_minor > 0",
            name=op.f("ck_payment_reservations_amount_positive"),
        ),
        sa.CheckConstraint(
            "currency = 'INR'",
            name=op.f("ck_payment_reservations_currency_inr_only"),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'released', 'consumed')",
            name=op.f("ck_payment_reservations_status_valid"),
        ),
        sa.CheckConstraint(
            "(status = 'released' AND released_at IS NOT NULL) "
            "OR (status <> 'released' AND released_at IS NULL)",
            name=op.f("ck_payment_reservations_released_at_consistency"),
        ),
        sa.ForeignKeyConstraint(
            ["payment_id"],
            ["payments.id"],
            name="fk_payment_reservations_payment_id_payments",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_account_id"],
            ["accounts.id"],
            name="fk_payment_reservations_source_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_payment_reservations"),
        sa.UniqueConstraint(
            "payment_id",
            name="uq_payment_reservations_payment_id",
        ),
    )
    op.create_index(
        "ix_payment_reservations_source_account_status_created",
        "payment_reservations",
        ["source_account_id", "status", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_payment_reservations_status",
        "payment_reservations",
        ["status"],
        unique=False,
    )

    if op.get_bind().dialect.name != "postgresql":
        return

    # 3. Update payment state-transition trigger function for pending_review.
    op.execute(_STAGE3_PAYMENT_TRANSITION_FUNCTION_SQL)

    # 4. Enforce reservation insert invariants & concurrent Account serialization.
    op.execute(
        """
        CREATE FUNCTION public.fn_payment_reservations_enforce_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_acct public.accounts%ROWTYPE;
            v_pay public.payments%ROWTYPE;
            v_active_reserved numeric;
        BEGIN
            IF NEW.status IS DISTINCT FROM 'active' THEN
                RAISE EXCEPTION 'Invalid initial reservation status "%": new reservations must start in "active".',
                    NEW.status;
            END IF;

            IF NEW.released_at IS NOT NULL THEN
                RAISE EXCEPTION 'New reservation in status "active" cannot carry "released_at".';
            END IF;

            -- Serialize concurrent reservations per source account in canonical lock order
            -- (Account -> Payment) so direct SQL cannot race past balance_minor.
            SELECT *
            INTO v_acct
            FROM public.accounts
            WHERE id = NEW.source_account_id
            FOR UPDATE;

            IF NOT FOUND THEN
                -- Defer missing source_account_id to FK constraint (SQLSTATE 23503).
                RETURN NEW;
            END IF;

            IF v_acct.account_type <> 'operating' THEN
                RAISE EXCEPTION 'Reservation violation: source_account_id "%" must have account_type "operating" (found "%").',
                    v_acct.id, v_acct.account_type;
            END IF;

            IF v_acct.status <> 'active' THEN
                RAISE EXCEPTION 'Reservation violation: source_account_id "%" must be "active" (found "%").',
                    v_acct.id, v_acct.status;
            END IF;

            IF NEW.currency IS DISTINCT FROM v_acct.currency THEN
                RAISE EXCEPTION 'Reservation currency "%" must match source account currency "%".',
                    NEW.currency, v_acct.currency;
            END IF;

            SELECT *
            INTO v_pay
            FROM public.payments
            WHERE id = NEW.payment_id;

            IF NOT FOUND THEN
                -- Defer missing payment_id to FK constraint (SQLSTATE 23503).
                RETURN NEW;
            END IF;

            IF NEW.source_account_id IS DISTINCT FROM v_pay.source_account_id THEN
                RAISE EXCEPTION 'Reservation field "source_account_id" must match payment source_account_id.';
            END IF;
            IF NEW.amount_minor IS DISTINCT FROM v_pay.amount_minor THEN
                RAISE EXCEPTION 'Reservation field "amount_minor" must match payment amount_minor.';
            END IF;
            IF NEW.currency IS DISTINCT FROM v_pay.currency THEN
                RAISE EXCEPTION 'Reservation field "currency" must match payment currency.';
            END IF;

            SELECT COALESCE(SUM(amount_minor), 0)
            INTO v_active_reserved
            FROM public.payment_reservations
            WHERE source_account_id = NEW.source_account_id
              AND status = 'active';

            IF (v_active_reserved + NEW.amount_minor::numeric) > v_acct.balance_minor::numeric THEN
                RAISE EXCEPTION 'Reservation capacity violation: account "%" available balance (%) is insufficient for amount (%).',
                    v_acct.id, (v_acct.balance_minor::numeric - v_active_reserved), NEW.amount_minor;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_payment_reservations_enforce_insert
        BEFORE INSERT ON public.payment_reservations
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_reservations_enforce_insert();
        """
    )

    # 5. Enforce reservation immutability, legal transitions, and no-delete/truncate.
    op.execute(
        """
        CREATE FUNCTION public.fn_payment_reservations_enforce_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Historical reservation violation on table "%": DELETE is forbidden.',
                    TG_TABLE_NAME;
            END IF;

            IF NEW.id IS DISTINCT FROM OLD.id THEN
                RAISE EXCEPTION 'Immutable reservation field "id" cannot be modified after insert.';
            END IF;
            IF NEW.payment_id IS DISTINCT FROM OLD.payment_id THEN
                RAISE EXCEPTION 'Immutable reservation field "payment_id" cannot be modified after insert.';
            END IF;
            IF NEW.source_account_id IS DISTINCT FROM OLD.source_account_id THEN
                RAISE EXCEPTION 'Immutable reservation field "source_account_id" cannot be modified after insert.';
            END IF;
            IF NEW.amount_minor IS DISTINCT FROM OLD.amount_minor THEN
                RAISE EXCEPTION 'Immutable reservation field "amount_minor" cannot be modified after insert.';
            END IF;
            IF NEW.currency IS DISTINCT FROM OLD.currency THEN
                RAISE EXCEPTION 'Immutable reservation field "currency" cannot be modified after insert.';
            END IF;
            IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'Immutable reservation field "created_at" cannot be modified after insert.';
            END IF;

            IF OLD.status NOT IN ('active', 'released', 'consumed') THEN
                RAISE EXCEPTION 'Invalid existing reservation status "%".', OLD.status;
            END IF;
            IF NEW.status NOT IN ('active', 'released', 'consumed') THEN
                RAISE EXCEPTION 'Invalid target reservation status "%".', NEW.status;
            END IF;

            IF OLD.status IN ('released', 'consumed') THEN
                IF NEW.status IS DISTINCT FROM OLD.status THEN
                    RAISE EXCEPTION 'Illegal reservation status transition from terminal state "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
                RAISE EXCEPTION 'Reservation in terminal state "%" cannot be modified.',
                    OLD.status;
            END IF;

            IF NEW.status = 'released' THEN
                IF NEW.released_at IS NULL THEN
                    RAISE EXCEPTION 'Reservation transition to "released" requires non-null "released_at".';
                END IF;
            ELSE
                IF NEW.released_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Reservation in status "%" cannot carry "released_at".',
                        NEW.status;
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_payment_reservations_enforce_lifecycle
        BEFORE UPDATE OR DELETE ON public.payment_reservations
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_reservations_enforce_lifecycle();
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.fn_payment_reservations_block_truncate()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Historical reservation violation on table "%": TRUNCATE is forbidden.',
                TG_TABLE_NAME;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_payment_reservations_block_truncate
        BEFORE TRUNCATE ON public.payment_reservations
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_payment_reservations_block_truncate();
        """
    )

    # 6. Dual-path deferred constraint triggers keeping payments and reservations atomic.
    op.execute(
        """
        CREATE FUNCTION public.fn_validate_payment_reservation_consistency(
            p_payment_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_pay public.payments%ROWTYPE;
            v_res public.payment_reservations%ROWTYPE;
            v_has_res boolean;
        BEGIN
            SELECT *
            INTO v_pay
            FROM public.payments
            WHERE id = p_payment_id;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            SELECT *
            INTO v_res
            FROM public.payment_reservations
            WHERE payment_id = v_pay.id;

            v_has_res := FOUND;

            IF v_has_res THEN
                IF v_res.source_account_id IS DISTINCT FROM v_pay.source_account_id
                   OR v_res.amount_minor IS DISTINCT FROM v_pay.amount_minor
                   OR v_res.currency IS DISTINCT FROM v_pay.currency THEN
                    RAISE EXCEPTION 'Reservation consistency violation: reservation "%" does not match payment "%" terms.',
                        v_res.id, v_pay.id;
                END IF;
            END IF;

            IF v_pay.status = 'proposed' THEN
                IF v_has_res THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "proposed" cannot hold a reservation.',
                        v_pay.id;
                END IF;
            ELSIF v_pay.status IN ('pending_review', 'gateway_approved', 'approved') THEN
                IF NOT v_has_res THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires an "active" reservation.',
                        v_pay.id, v_pay.status;
                END IF;
                IF v_res.status IS DISTINCT FROM 'active' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires an "active" reservation (found "%").',
                        v_pay.id, v_pay.status, v_res.status;
                END IF;
            ELSIF v_pay.status IN ('executed', 'reversed') THEN
                IF NOT v_has_res THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires a "consumed" reservation.',
                        v_pay.id, v_pay.status;
                END IF;
                IF v_res.status IS DISTINCT FROM 'consumed' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires a "consumed" reservation (found "%").',
                        v_pay.id, v_pay.status, v_res.status;
                END IF;
            ELSIF v_pay.status IN ('rejected', 'cancelled') THEN
                IF v_has_res AND v_res.status IS DISTINCT FROM 'released' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in terminal status "%" requires reservation to be "released" (found "%").',
                        v_pay.id, v_pay.status, v_res.status;
                END IF;
            ELSIF v_pay.status = 'failed' THEN
                IF NOT v_has_res OR v_res.status IS DISTINCT FROM 'released' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "failed" requires a "released" reservation.',
                        v_pay.id;
                END IF;
            END IF;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.fn_payments_deferred_reconcile_reservation()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_payment_reservation_consistency(NEW.id);
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_payments_reconcile_reservation
        AFTER INSERT OR UPDATE OF status
        ON public.payments
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_deferred_reconcile_reservation();
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.fn_payment_reservations_deferred_reconcile_payment()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_payment_reservation_consistency(NEW.payment_id);
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_payment_reservations_reconcile_payment
        AFTER INSERT OR UPDATE OF
            status,
            payment_id,
            source_account_id,
            amount_minor,
            currency
        ON public.payment_reservations
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_reservations_deferred_reconcile_payment();
        """
    )

    # 7. Align least-privilege runtime grants on payment_reservations.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.payment_reservations FROM finguard_bank_runtime';
                EXECUTE 'GRANT SELECT, INSERT ON TABLE public.payment_reservations TO finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, released_at) ON TABLE public.payment_reservations TO finguard_bank_runtime';
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Remove only Stage 3C objects and restore pre-0011 payment lifecycle."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime')
                   AND to_regclass('public.payment_reservations') IS NOT NULL THEN
                    EXECUTE 'REVOKE ALL ON TABLE public.payment_reservations FROM finguard_bank_runtime';
                END IF;
            END
            $$;
            """
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_payment_reservations_reconcile_payment ON public.payment_reservations;"
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_payments_reconcile_reservation ON public.payments;"
        )
        op.execute(
            "DROP FUNCTION IF EXISTS public.fn_payment_reservations_deferred_reconcile_payment();"
        )
        op.execute(
            "DROP FUNCTION IF EXISTS public.fn_payments_deferred_reconcile_reservation();"
        )
        op.execute(
            "DROP FUNCTION IF EXISTS public.fn_validate_payment_reservation_consistency(uuid);"
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_payment_reservations_block_truncate ON public.payment_reservations;"
        )
        op.execute(
            "DROP FUNCTION IF EXISTS public.fn_payment_reservations_block_truncate();"
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_payment_reservations_enforce_lifecycle ON public.payment_reservations;"
        )
        op.execute(
            "DROP FUNCTION IF EXISTS public.fn_payment_reservations_enforce_lifecycle();"
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_payment_reservations_enforce_insert ON public.payment_reservations;"
        )
        op.execute(
            "DROP FUNCTION IF EXISTS public.fn_payment_reservations_enforce_insert();"
        )
        op.execute(_STAGE2_PAYMENT_TRANSITION_FUNCTION_SQL)

    op.drop_index(
        "ix_payment_reservations_status",
        table_name="payment_reservations",
    )
    op.drop_index(
        "ix_payment_reservations_source_account_status_created",
        table_name="payment_reservations",
    )
    op.drop_table("payment_reservations")

    op.drop_index("ix_payments_spend_accounting", table_name="payments")
    op.drop_index("uq_payments_active_invoice", table_name="payments")
    _replace_payment_status_check(_STAGE2_STATUS_CHECK_SQL)
    op.create_index(
        "uq_payments_active_invoice",
        "payments",
        ["invoice_id"],
        unique=True,
        sqlite_where=sa.text(_STAGE2_ACTIVE_INVOICE_WHERE),
        postgresql_where=sa.text(_STAGE2_ACTIVE_INVOICE_WHERE),
    )
