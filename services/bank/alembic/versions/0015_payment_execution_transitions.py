"""Stage 4 PostgreSQL state-transition, SoD, immutability, and deferred triggers.

Revision ID: 0015_payment_exec_transitions
Revises: 0014_execution_fingerprint
Create Date: 2026-12-27 12:10:00+00:00

Extends Stage 2/3 PostgreSQL integrity protections for Stage 4 Phase 4B
(ADRs 0005, 0010, 0011, 0012, 0013):
1. Updates ``public.fn_payments_enforce_state_transition()`` to preserve all 9
   payment states and existing ``pending_review`` / ``approved`` / ``cancelled``
   / write-once ``approval_id`` protections while adding Gate B rejection
   (``approved -> rejected``, retaining ``approval_id`` strictly when
   ``OLD.status = 'approved'``). Does NOT touch ``0011`` reservation triggers.
2. Enforces ``transactions.request_fingerprint`` lowercase hex format,
   runtime ``NOT NULL`` for ``simulated_payout``/``reversal`` inserts, and
   immutability after insert.
3. Enforces insert validation, SoD (including conditional Gate A distinctness
   ``P != GA``, ``GA != A``, ``GA != R``, ``E != GA``), immutable columns,
   legal lifecycle transitions, and ``DELETE``/``TRUNCATE`` blocking on
   ``approvals``, ``review_clearances``, and ``payment_executions``.
4. Adds ``DEFERRABLE INITIALLY DEFERRED`` commit-time cross-table integrity
   triggers across ``payments``, ``approvals``, ``review_clearances``, and
   ``payment_executions``.

Verified against revision ``0011_payment_reservations``
(``0011_payment_review_and_reservations.py``):
``fn_payments_enforce_state_transition()`` preserves the exact 9-state Stage 3
logic (including the ``pending_review -> cancelled`` condition and message),
adding only Gate B ``approved -> rejected`` in ``upgrade()`` and restoring the
exact ``0011`` function body in ``downgrade()``.
"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0015_payment_exec_transitions"
down_revision: str | None = "0014_execution_fingerprint"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _build_payments_transition_fn_sql(*, allow_approved_to_rejected: bool) -> str:
    approved_targets = (
        "('executed', 'rejected', 'failed', 'cancelled')"
        if allow_approved_to_rejected
        else "('executed', 'failed', 'cancelled')"
    )
    rejected_approval_check = (
        """
                IF OLD.status = 'approved' THEN
                    IF NEW.gateway_decision_audit_id IS NULL THEN
                        RAISE EXCEPTION 'Payment transition from "approved" to "rejected" requires non-null "gateway_decision_audit_id".';
                    END IF;
                    IF NEW.approval_id IS NULL THEN
                        RAISE EXCEPTION 'Payment transition from "approved" to "rejected" requires non-null "approval_id".';
                    END IF;
                ELSIF OLD.status <> 'rejected' AND NEW.approval_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "rejected" from "%" cannot carry approval linkage.', OLD.status;
                END IF;
                IF NEW.transaction_id IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "rejected" cannot carry transaction, failure/cancellation reason, or settlement timestamps.';
                END IF;
        """
        if allow_approved_to_rejected
        else """
                IF NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "rejected" cannot carry approval, transaction, failure/cancellation reason, or settlement timestamps.';
                END IF;
        """
    )

    return f"""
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

            -- 2. Validate existing and target statuses against the 9 approved states.
            IF OLD.status NOT IN (
                'proposed', 'pending_review', 'gateway_approved', 'approved',
                'executed', 'rejected', 'failed', 'cancelled', 'reversed'
            ) THEN
                RAISE EXCEPTION 'Invalid existing payment status "%".', OLD.status;
            END IF;

            IF NEW.status NOT IN (
                'proposed', 'pending_review', 'gateway_approved', 'approved',
                'executed', 'rejected', 'failed', 'cancelled', 'reversed'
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
                    OR (OLD.status = 'approved' AND NEW.status IN {approved_targets})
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

            -- 5. Validate required linkages, reason fields, and timestamp consistency.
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
{rejected_approval_check}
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


def upgrade() -> None:
    """Apply Stage 4 PostgreSQL transition, SoD, immutability, and deferred triggers."""
    if op.get_bind().dialect.name != "postgresql":
        return

    # 1. Extend existing payments transition trigger to allow Gate B approved -> rejected.
    op.execute(_build_payments_transition_fn_sql(allow_approved_to_rejected=True))

    # 2. Enforce transactions.request_fingerprint format, runtime NOT NULL, and immutability.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_transactions_enforce_request_fingerprint_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF NEW.request_fingerprint IS NOT NULL
               AND NEW.request_fingerprint::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Transaction request_fingerprint must be a 64-character lowercase hex digest.';
            END IF;
            IF NEW.transaction_type IN ('simulated_payout', 'reversal')
               AND NEW.request_fingerprint IS NULL THEN
                RAISE EXCEPTION 'Transaction type "%" requires non-null request_fingerprint.',
                    NEW.transaction_type;
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_transactions_enforce_request_fingerprint_insert
        BEFORE INSERT ON public.transactions
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_transactions_enforce_request_fingerprint_insert();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_transactions_enforce_request_fingerprint_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF NEW.request_fingerprint IS DISTINCT FROM OLD.request_fingerprint THEN
                RAISE EXCEPTION 'Immutable transaction field "request_fingerprint" cannot be modified after insert.';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_transactions_enforce_request_fingerprint_immutable
        BEFORE UPDATE ON public.transactions
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_transactions_enforce_request_fingerprint_immutable();
        """
    )

    # 3. Approvals insert, lifecycle, immutability, SoD, and truncate protection.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_approvals_enforce_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_payment public.payments%ROWTYPE;
        BEGIN
            IF NEW.status IS DISTINCT FROM 'active' THEN
                RAISE EXCEPTION 'Invalid initial approval status "%": new approvals must start in "active".',
                    NEW.status;
            END IF;
            IF NEW.consumed_at IS NOT NULL
               OR NEW.revoked_at IS NOT NULL
               OR NEW.revocation_reason IS NOT NULL THEN
                RAISE EXCEPTION 'New approval in status "active" cannot carry consumption or revocation fields.';
            END IF;
            IF NEW.payload_hash::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Approval payload_hash must be a 64-character lowercase hex digest.';
            END IF;
            IF NEW.signing_algorithm = 'HMAC-SHA256'
               AND NEW.signature !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'HMAC-SHA256 approval signature must be a 64-character lowercase hex digest.';
            END IF;
            IF NEW.approver_type IS DISTINCT FROM 'approver' THEN
                RAISE EXCEPTION 'Unauthorized approver_type "%": only "approver" may issue approvals.',
                    NEW.approver_type;
            END IF;

            SELECT *
            INTO v_payment
            FROM public.payments
            WHERE id = NEW.payment_id
            FOR SHARE;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Referenced payment "%" does not exist for approval.', NEW.payment_id;
            END IF;
            IF v_payment.status <> 'gateway_approved' THEN
                RAISE EXCEPTION 'Approval requires payment "%" in status "gateway_approved" (found "%").',
                    v_payment.id, v_payment.status;
            END IF;
            IF v_payment.gateway_decision_audit_id IS DISTINCT FROM NEW.gateway_decision_audit_id THEN
                RAISE EXCEPTION 'Approval gateway_decision_audit_id does not match payment "%".',
                    v_payment.id;
            END IF;
            IF NEW.approver_id = v_payment.proposed_by_id THEN
                RAISE EXCEPTION 'SoD violation (P != A): proposer "%" cannot approve their own payment.',
                    NEW.approver_id;
            END IF;
            IF EXISTS (
                SELECT 1
                FROM public.review_clearances AS ga
                WHERE ga.payment_id = NEW.payment_id
                  AND ga.review_phase = 'gateway_exception_review'
                  AND ga.status = 'cleared'
                  AND ga.reviewer_id = NEW.approver_id
            ) THEN
                RAISE EXCEPTION 'SoD violation (GA != A): Gate A reviewer "%" cannot approve the same payment.',
                    NEW.approver_id;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_approvals_enforce_insert
        BEFORE INSERT ON public.approvals
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_approvals_enforce_insert();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_approvals_enforce_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Append-only violation on table "approvals": DELETE is forbidden.';
            END IF;

            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.payment_id IS DISTINCT FROM OLD.payment_id
               OR NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id
               OR NEW.canonical_version IS DISTINCT FROM OLD.canonical_version
               OR NEW.canonical_payload_json IS DISTINCT FROM OLD.canonical_payload_json
               OR NEW.payload_hash IS DISTINCT FROM OLD.payload_hash
               OR NEW.signing_algorithm IS DISTINCT FROM OLD.signing_algorithm
               OR NEW.key_id IS DISTINCT FROM OLD.key_id
               OR NEW.signature IS DISTINCT FROM OLD.signature
               OR NEW.approver_type IS DISTINCT FROM OLD.approver_type
               OR NEW.approver_id IS DISTINCT FROM OLD.approver_id
               OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
               OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
               OR NEW.audit_event_id IS DISTINCT FROM OLD.audit_event_id THEN
                RAISE EXCEPTION 'Immutable approval payload, signature, or identity fields cannot be modified after insert.';
            END IF;

            IF OLD.status IN ('consumed', 'revoked', 'expired') THEN
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.consumed_at IS DISTINCT FROM OLD.consumed_at
                   OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
                   OR NEW.revocation_reason IS DISTINCT FROM OLD.revocation_reason THEN
                    RAISE EXCEPTION 'Approval in terminal state "%" cannot transition or modify lifecycle fields.',
                        OLD.status;
                END IF;
            ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
                IF NOT (OLD.status = 'active' AND NEW.status IN ('consumed', 'revoked', 'expired')) THEN
                    RAISE EXCEPTION 'Illegal approval status transition from "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_approvals_enforce_lifecycle
        BEFORE UPDATE OR DELETE ON public.approvals
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_approvals_enforce_lifecycle();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_approvals_block_truncate()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "approvals": TRUNCATE is forbidden.';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_approvals_block_truncate
        BEFORE TRUNCATE ON public.approvals
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_approvals_block_truncate();
        """
    )

    # 4. review_clearances insert, Gate A/B & SoD checks, lifecycle, and truncate protection.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_review_clearances_enforce_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_payment public.payments%ROWTYPE;
            v_approval public.approvals%ROWTYPE;
        BEGIN
            IF NEW.status NOT IN ('cleared', 'rejected') THEN
                RAISE EXCEPTION 'Invalid initial review_clearances status "%": must be "cleared" or "rejected".',
                    NEW.status;
            END IF;
            IF NEW.consumed_at IS NOT NULL
               OR NEW.invalidated_at IS NOT NULL
               OR NEW.invalidation_reason IS NOT NULL THEN
                RAISE EXCEPTION 'New review_clearances row cannot carry consumed or invalidated fields.';
            END IF;
            IF NEW.bound_payload_hash::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'review_clearances bound_payload_hash must be a 64-character lowercase hex digest.';
            END IF;
            IF NEW.reviewer_type IS DISTINCT FROM 'approver' THEN
                RAISE EXCEPTION 'Unauthorized reviewer_type "%": only "approver" may record review decisions.',
                    NEW.reviewer_type;
            END IF;

            SELECT *
            INTO v_payment
            FROM public.payments
            WHERE id = NEW.payment_id
            FOR SHARE;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Referenced payment "%" does not exist for review clearance.', NEW.payment_id;
            END IF;
            IF NEW.reviewer_id = v_payment.proposed_by_id THEN
                RAISE EXCEPTION 'SoD violation: proposer "%" cannot review their own payment.',
                    NEW.reviewer_id;
            END IF;

            IF NEW.review_phase = 'gateway_exception_review' THEN
                IF v_payment.status <> 'pending_review' THEN
                    RAISE EXCEPTION 'Gate A review requires payment "%" in status "pending_review" (found "%").',
                        v_payment.id, v_payment.status;
                END IF;
                IF NEW.approval_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Gate A review cannot reference an approval_id.';
                END IF;
                IF v_payment.gateway_decision_audit_id IS DISTINCT FROM NEW.gateway_decision_audit_id THEN
                    RAISE EXCEPTION 'Gate A review gateway_decision_audit_id does not match payment "%".',
                        v_payment.id;
                END IF;
            ELSIF NEW.review_phase = 'pre_execution_review' THEN
                IF v_payment.status <> 'approved' THEN
                    RAISE EXCEPTION 'Gate B review requires payment "%" in status "approved" (found "%").',
                        v_payment.id, v_payment.status;
                END IF;
                IF NEW.approval_id IS NULL OR v_payment.approval_id IS DISTINCT FROM NEW.approval_id THEN
                    RAISE EXCEPTION 'Gate B review approval_id must match payment "%".', v_payment.id;
                END IF;

                SELECT *
                INTO v_approval
                FROM public.approvals
                WHERE id = NEW.approval_id
                FOR SHARE;

                IF NOT FOUND OR v_approval.payment_id IS DISTINCT FROM v_payment.id THEN
                    RAISE EXCEPTION 'Gate B review references invalid approval "%".', NEW.approval_id;
                END IF;
                IF v_approval.status <> 'active' THEN
                    RAISE EXCEPTION 'Gate B review requires approval "%" in status "active" (found "%").',
                        v_approval.id, v_approval.status;
                END IF;
                IF NEW.gateway_decision_audit_id IS DISTINCT FROM v_approval.gateway_decision_audit_id THEN
                    RAISE EXCEPTION 'Gate B review gateway_decision_audit_id does not match approval "%".',
                        v_approval.id;
                END IF;
                IF NEW.bound_payload_hash IS DISTINCT FROM v_approval.payload_hash THEN
                    RAISE EXCEPTION 'Gate B review bound_payload_hash does not match approval payload_hash.';
                END IF;
                IF NEW.expires_at > v_approval.expires_at THEN
                    RAISE EXCEPTION 'Gate B review expires_at cannot exceed approval expires_at.';
                END IF;
                IF NEW.reviewer_id = v_approval.approver_id THEN
                    RAISE EXCEPTION 'SoD violation (A != R): approver "%" cannot review their own approval at Gate B.',
                        NEW.reviewer_id;
                END IF;
                IF EXISTS (
                    SELECT 1
                    FROM public.review_clearances AS ga
                    WHERE ga.payment_id = NEW.payment_id
                      AND ga.review_phase = 'gateway_exception_review'
                      AND ga.status = 'cleared'
                      AND ga.reviewer_id = NEW.reviewer_id
                ) THEN
                    RAISE EXCEPTION 'SoD violation (GA != R): Gate A reviewer "%" cannot perform Gate B review on the same payment.',
                        NEW.reviewer_id;
                END IF;
            ELSE
                RAISE EXCEPTION 'Invalid review_phase "%".', NEW.review_phase;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_review_clearances_enforce_insert
        BEFORE INSERT ON public.review_clearances
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_review_clearances_enforce_insert();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_review_clearances_enforce_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Append-only violation on table "review_clearances": DELETE is forbidden.';
            END IF;

            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.payment_id IS DISTINCT FROM OLD.payment_id
               OR NEW.review_phase IS DISTINCT FROM OLD.review_phase
               OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
               OR NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id
               OR NEW.bound_payload_hash IS DISTINCT FROM OLD.bound_payload_hash
               OR NEW.reviewer_type IS DISTINCT FROM OLD.reviewer_type
               OR NEW.reviewer_id IS DISTINCT FROM OLD.reviewer_id
               OR NEW.decision_reason IS DISTINCT FROM OLD.decision_reason
               OR NEW.reviewed_at IS DISTINCT FROM OLD.reviewed_at
               OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
               OR NEW.audit_event_id IS DISTINCT FROM OLD.audit_event_id THEN
                RAISE EXCEPTION 'Immutable review_clearances fields cannot be modified after insert.';
            END IF;

            IF OLD.status IN ('rejected', 'invalidated', 'expired', 'consumed') THEN
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.consumed_at IS DISTINCT FROM OLD.consumed_at
                   OR NEW.invalidated_at IS DISTINCT FROM OLD.invalidated_at
                   OR NEW.invalidation_reason IS DISTINCT FROM OLD.invalidation_reason THEN
                    RAISE EXCEPTION 'Review clearance in terminal state "%" cannot transition or modify lifecycle fields.',
                        OLD.status;
                END IF;
            ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
                IF NEW.status = 'consumed' AND OLD.review_phase <> 'pre_execution_review' THEN
                    RAISE EXCEPTION 'Only Gate B pre_execution_review clearances may transition to "consumed".';
                END IF;
                IF NOT (OLD.status = 'cleared' AND NEW.status IN ('consumed', 'invalidated', 'expired')) THEN
                    RAISE EXCEPTION 'Illegal review_clearances status transition from "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_review_clearances_enforce_lifecycle
        BEFORE UPDATE OR DELETE ON public.review_clearances
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_review_clearances_enforce_lifecycle();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_review_clearances_block_truncate()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "review_clearances": TRUNCATE is forbidden.';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_review_clearances_block_truncate
        BEFORE TRUNCATE ON public.review_clearances
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_review_clearances_block_truncate();
        """
    )

    # 5. payment_executions insert, idempotency-key reuse, SoD, lifecycle, and truncate protection.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_payment_executions_enforce_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_payment public.payments%ROWTYPE;
            v_approval public.approvals%ROWTYPE;
            v_review public.review_clearances%ROWTYPE;
            v_ga_reviewer_id text;
        BEGIN
            IF NEW.status IS DISTINCT FROM 'in_progress' THEN
                RAISE EXCEPTION 'Invalid initial payment_executions status "%": must start in "in_progress".',
                    NEW.status;
            END IF;
            IF NEW.transaction_id IS NOT NULL
               OR NEW.completed_at IS NOT NULL
               OR NEW.reconciled_at IS NOT NULL
               OR NEW.reconciled_by IS NOT NULL THEN
                RAISE EXCEPTION 'New payment_executions row in "in_progress" cannot carry transaction, completion, or reconciliation fields.';
            END IF;
            IF NEW.execution_fingerprint::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'payment_executions execution_fingerprint must be a 64-character lowercase hex digest.';
            END IF;
            IF NEW.executor_type NOT IN ('operator', 'admin') THEN
                RAISE EXCEPTION 'Unauthorized executor_type "%": only "operator" or "admin" may execute payments.',
                    NEW.executor_type;
            END IF;

            IF EXISTS (
                SELECT 1
                FROM public.payment_executions AS prev
                WHERE prev.execution_idempotency_key = NEW.execution_idempotency_key
                  AND (
                      prev.payment_id IS DISTINCT FROM NEW.payment_id
                      OR prev.execution_fingerprint IS DISTINCT FROM NEW.execution_fingerprint
                      OR prev.executor_type IS DISTINCT FROM NEW.executor_type
                      OR prev.executor_id IS DISTINCT FROM NEW.executor_id
                  )
            ) THEN
                RAISE EXCEPTION 'Idempotency key reuse conflict: execution_idempotency_key "%" is already bound to a different execution.',
                    NEW.execution_idempotency_key;
            END IF;

            SELECT * INTO v_payment FROM public.payments WHERE id = NEW.payment_id FOR SHARE;
            IF NOT FOUND OR v_payment.status <> 'approved' THEN
                RAISE EXCEPTION 'Payment execution requires payment "%" in status "approved".', NEW.payment_id;
            END IF;
            IF v_payment.approval_id IS DISTINCT FROM NEW.approval_id THEN
                RAISE EXCEPTION 'Payment execution approval_id does not match payment "%".', NEW.payment_id;
            END IF;

            SELECT * INTO v_approval FROM public.approvals WHERE id = NEW.approval_id FOR SHARE;
            IF NOT FOUND
               OR v_approval.payment_id IS DISTINCT FROM NEW.payment_id
               OR v_approval.status <> 'active' THEN
                RAISE EXCEPTION 'Payment execution requires active approval "%" bound to payment "%".',
                    NEW.approval_id, NEW.payment_id;
            END IF;

            SELECT * INTO v_review FROM public.review_clearances WHERE id = NEW.review_clearance_id FOR SHARE;
            IF NOT FOUND
               OR v_review.payment_id IS DISTINCT FROM NEW.payment_id
               OR v_review.review_phase <> 'pre_execution_review'
               OR v_review.approval_id IS DISTINCT FROM NEW.approval_id
               OR v_review.status <> 'cleared'
               OR v_review.bound_payload_hash IS DISTINCT FROM v_approval.payload_hash THEN
                RAISE EXCEPTION 'Payment execution requires cleared Gate B pre_execution_review bound to approval "%".',
                    NEW.approval_id;
            END IF;

            IF NEW.executor_id = v_payment.proposed_by_id THEN
                RAISE EXCEPTION 'SoD violation (E != P): proposer "%" cannot execute their own payment.', NEW.executor_id;
            END IF;
            IF NEW.executor_id = v_approval.approver_id THEN
                RAISE EXCEPTION 'SoD violation (E != A): approver "%" cannot execute a payment they approved.', NEW.executor_id;
            END IF;
            IF NEW.executor_id = v_review.reviewer_id THEN
                RAISE EXCEPTION 'SoD violation (E != R): Gate B reviewer "%" cannot execute a payment they cleared.', NEW.executor_id;
            END IF;
            IF v_approval.approver_id = v_payment.proposed_by_id
               OR v_review.reviewer_id = v_payment.proposed_by_id
               OR v_review.reviewer_id = v_approval.approver_id THEN
                RAISE EXCEPTION 'SoD violation across proposer, approver, and Gate B reviewer.';
            END IF;

            FOR v_ga_reviewer_id IN
                SELECT ga.reviewer_id
                FROM public.review_clearances AS ga
                WHERE ga.payment_id = NEW.payment_id
                  AND ga.review_phase = 'gateway_exception_review'
                  AND ga.status = 'cleared'
            LOOP
                IF NEW.executor_id = v_ga_reviewer_id
                   OR v_approval.approver_id = v_ga_reviewer_id
                   OR v_review.reviewer_id = v_ga_reviewer_id
                   OR v_payment.proposed_by_id = v_ga_reviewer_id THEN
                    RAISE EXCEPTION 'SoD violation: Gate A reviewer "%" conflicts with proposer, approver, Gate B reviewer, or executor.',
                        v_ga_reviewer_id;
                END IF;
            END LOOP;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_payment_executions_enforce_insert
        BEFORE INSERT ON public.payment_executions
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_executions_enforce_insert();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_payment_executions_enforce_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Append-only violation on table "payment_executions": DELETE is forbidden.';
            END IF;

            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.payment_id IS DISTINCT FROM OLD.payment_id
               OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
               OR NEW.review_clearance_id IS DISTINCT FROM OLD.review_clearance_id
               OR NEW.execution_idempotency_key IS DISTINCT FROM OLD.execution_idempotency_key
               OR NEW.attempt_number IS DISTINCT FROM OLD.attempt_number
               OR NEW.execution_fingerprint IS DISTINCT FROM OLD.execution_fingerprint
               OR NEW.executor_type IS DISTINCT FROM OLD.executor_type
               OR NEW.executor_id IS DISTINCT FROM OLD.executor_id
               OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
                RAISE EXCEPTION 'Immutable payment_executions identity or fingerprint fields cannot be modified after insert.';
            END IF;

            IF OLD.transaction_id IS NOT NULL
               AND NEW.transaction_id IS DISTINCT FROM OLD.transaction_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment_executions field "transaction_id" cannot be modified once set.';
            END IF;

            IF OLD.status IN ('succeeded', 'failed_retryable', 'failed_terminal') THEN
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.transaction_id IS DISTINCT FROM OLD.transaction_id
                   OR NEW.failure_code IS DISTINCT FROM OLD.failure_code
                   OR NEW.failure_reason IS DISTINCT FROM OLD.failure_reason
                   OR NEW.completed_at IS DISTINCT FROM OLD.completed_at THEN
                    RAISE EXCEPTION 'Payment execution in terminal state "%" cannot transition or modify outcome fields.',
                        OLD.status;
                END IF;
            ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
                IF NOT (
                    (OLD.status = 'in_progress' AND NEW.status IN ('succeeded', 'failed_retryable', 'failed_terminal', 'uncertain'))
                    OR (OLD.status = 'uncertain' AND NEW.status IN ('succeeded', 'failed_retryable', 'failed_terminal'))
                ) THEN
                    RAISE EXCEPTION 'Illegal payment_executions status transition from "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_payment_executions_enforce_lifecycle
        BEFORE UPDATE OR DELETE ON public.payment_executions
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_executions_enforce_lifecycle();
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_payment_executions_block_truncate()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "payment_executions": TRUNCATE is forbidden.';
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_payment_executions_block_truncate
        BEFORE TRUNCATE ON public.payment_executions
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_payment_executions_block_truncate();
        """
    )

    # 6. Deferred commit-time cross-table integrity checks (ADR 0005/0010/0011/0012/0013).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_validate_payment_stage4_consistency(
            p_payment_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_payment public.payments%ROWTYPE;
            v_approval public.approvals%ROWTYPE;
            v_review public.review_clearances%ROWTYPE;
            v_tx public.transactions%ROWTYPE;
            v_exec public.payment_executions%ROWTYPE;
            v_invoice public.invoices%ROWTYPE;
        BEGIN
            SELECT * INTO v_payment FROM public.payments WHERE id = p_payment_id;
            IF NOT FOUND THEN
                RETURN;
            END IF;

            IF v_payment.status = 'approved' THEN
                IF v_payment.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: approved payment "%" lacks approval_id.',
                        v_payment.id;
                END IF;
                SELECT * INTO v_approval FROM public.approvals WHERE id = v_payment.approval_id;
                IF NOT FOUND
                   OR v_approval.payment_id IS DISTINCT FROM v_payment.id
                   OR v_approval.status <> 'active' THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: approved payment "%" must reference an active approval for that payment.',
                        v_payment.id;
                END IF;
            ELSIF v_payment.status = 'executed' THEN
                SELECT * INTO v_approval FROM public.approvals WHERE id = v_payment.approval_id;
                IF NOT FOUND
                   OR v_approval.payment_id IS DISTINCT FROM v_payment.id
                   OR v_approval.status <> 'consumed' THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: executed payment "%" requires a consumed approval.',
                        v_payment.id;
                END IF;

                SELECT *
                INTO v_review
                FROM public.review_clearances
                WHERE payment_id = v_payment.id
                  AND review_phase = 'pre_execution_review'
                  AND approval_id = v_payment.approval_id
                  AND status = 'consumed';
                IF NOT FOUND
                   OR v_review.bound_payload_hash IS DISTINCT FROM v_approval.payload_hash THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: executed payment "%" requires a consumed Gate B review clearance bound to approval payload_hash.',
                        v_payment.id;
                END IF;

                SELECT * INTO v_tx FROM public.transactions WHERE id = v_payment.transaction_id;
                IF NOT FOUND
                   OR v_tx.status <> 'executed'
                   OR v_tx.transaction_type <> 'simulated_payout'
                   OR v_tx.request_fingerprint IS NULL THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: executed payment "%" requires an executed simulated_payout transaction with request_fingerprint.',
                        v_payment.id;
                END IF;

                SELECT *
                INTO v_exec
                FROM public.payment_executions
                WHERE transaction_id = v_payment.transaction_id;
                IF NOT FOUND
                   OR v_exec.payment_id IS DISTINCT FROM v_payment.id
                   OR v_exec.approval_id IS DISTINCT FROM v_payment.approval_id
                   OR v_exec.review_clearance_id IS DISTINCT FROM v_review.id
                   OR v_exec.status <> 'succeeded'
                   OR v_exec.execution_fingerprint IS DISTINCT FROM v_tx.request_fingerprint THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: executed payment "%" requires a succeeded payment_executions row matching transaction request_fingerprint.',
                        v_payment.id;
                END IF;

                SELECT * INTO v_invoice FROM public.invoices WHERE id = v_payment.invoice_id;
                IF NOT FOUND OR v_invoice.status <> 'paid' THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: executed payment "%" requires linked invoice "%" to be paid.',
                        v_payment.id, v_payment.invoice_id;
                END IF;
            ELSIF v_payment.status = 'reversed' THEN
                SELECT * INTO v_tx FROM public.transactions WHERE id = v_payment.transaction_id;
                IF NOT FOUND OR v_tx.status <> 'executed' THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: reversed payment "%" must retain an executed original transaction.',
                        v_payment.id;
                END IF;
                IF NOT EXISTS (
                    SELECT 1
                    FROM public.transactions AS r
                    WHERE r.reverses_transaction_id = v_payment.transaction_id
                      AND r.transaction_type = 'reversal'
                      AND r.status = 'executed'
                ) THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: reversed payment "%" requires a separate executed reversal transaction.',
                        v_payment.id;
                END IF;
            ELSIF v_payment.status IN ('cancelled', 'rejected', 'failed')
                  AND v_payment.approval_id IS NOT NULL THEN
                SELECT * INTO v_approval FROM public.approvals WHERE id = v_payment.approval_id;
                IF NOT FOUND
                   OR v_approval.payment_id IS DISTINCT FROM v_payment.id
                   OR v_approval.status NOT IN ('revoked', 'expired') THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: terminal unexecuted payment "%" (%) cannot leave approval active or consumed.',
                        v_payment.id, v_payment.status;
                END IF;
                IF EXISTS (
                    SELECT 1
                    FROM public.review_clearances AS rc
                    WHERE rc.payment_id = v_payment.id
                      AND rc.review_phase = 'pre_execution_review'
                      AND rc.status = 'cleared'
                ) THEN
                    RAISE EXCEPTION 'Deferred Stage 4 violation: terminal unexecuted payment "%" cannot leave a cleared Gate B review.',
                        v_payment.id;
                END IF;
                IF v_payment.status = 'rejected' THEN
                    IF v_approval.status <> 'revoked' THEN
                        RAISE EXCEPTION 'Deferred Stage 4 violation: Gate B rejected payment "%" must revoke its approval.',
                            v_payment.id;
                    END IF;
                    IF NOT EXISTS (
                        SELECT 1
                        FROM public.review_clearances AS rc
                        WHERE rc.payment_id = v_payment.id
                          AND rc.review_phase = 'pre_execution_review'
                          AND rc.approval_id = v_payment.approval_id
                          AND rc.status = 'rejected'
                    ) THEN
                        RAISE EXCEPTION 'Deferred Stage 4 violation: Gate B rejected payment "%" requires a rejected pre_execution_review record.',
                            v_payment.id;
                    END IF;
                END IF;
                IF v_payment.status = 'failed' AND v_payment.transaction_id IS NOT NULL THEN
                    SELECT * INTO v_tx FROM public.transactions WHERE id = v_payment.transaction_id;
                    IF NOT FOUND OR v_tx.status <> 'failed' THEN
                        RAISE EXCEPTION 'Deferred Stage 4 violation: failed payment "%" diagnostic transaction must have status "failed".',
                            v_payment.id;
                    END IF;
                END IF;
            END IF;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_payments_deferred_stage4()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_payment_stage4_consistency(NEW.id);
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_stage4_child_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_payment_stage4_consistency(NEW.payment_id);
            RETURN NULL;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_payments_reconcile_stage4
        AFTER INSERT OR UPDATE OF status, approval_id, transaction_id
        ON public.payments
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_deferred_stage4();
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_approvals_reconcile_stage4
        AFTER UPDATE OF status
        ON public.approvals
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_stage4_child_deferred_reconcile();
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_review_clearances_reconcile_stage4
        AFTER UPDATE OF status
        ON public.review_clearances
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_stage4_child_deferred_reconcile();
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_payment_executions_reconcile_stage4
        AFTER UPDATE OF status, transaction_id
        ON public.payment_executions
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_stage4_child_deferred_reconcile();
        """
    )


def downgrade() -> None:
    """Drop Stage 4 triggers/functions and restore pre-0015 9-state payment trigger."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute("DROP TRIGGER IF EXISTS trg_payment_executions_reconcile_stage4 ON public.payment_executions;")
    op.execute("DROP TRIGGER IF EXISTS trg_review_clearances_reconcile_stage4 ON public.review_clearances;")
    op.execute("DROP TRIGGER IF EXISTS trg_approvals_reconcile_stage4 ON public.approvals;")
    op.execute("DROP TRIGGER IF EXISTS trg_payments_reconcile_stage4 ON public.payments;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_stage4_child_deferred_reconcile();")
    op.execute("DROP FUNCTION IF EXISTS public.fn_payments_deferred_stage4();")
    op.execute("DROP FUNCTION IF EXISTS public.fn_validate_payment_stage4_consistency(uuid);")

    op.execute("DROP TRIGGER IF EXISTS trg_payment_executions_block_truncate ON public.payment_executions;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_payment_executions_block_truncate();")
    op.execute("DROP TRIGGER IF EXISTS trg_payment_executions_enforce_lifecycle ON public.payment_executions;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_payment_executions_enforce_lifecycle();")
    op.execute("DROP TRIGGER IF EXISTS trg_payment_executions_enforce_insert ON public.payment_executions;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_payment_executions_enforce_insert();")

    op.execute("DROP TRIGGER IF EXISTS trg_review_clearances_block_truncate ON public.review_clearances;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_review_clearances_block_truncate();")
    op.execute("DROP TRIGGER IF EXISTS trg_review_clearances_enforce_lifecycle ON public.review_clearances;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_review_clearances_enforce_lifecycle();")
    op.execute("DROP TRIGGER IF EXISTS trg_review_clearances_enforce_insert ON public.review_clearances;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_review_clearances_enforce_insert();")

    op.execute("DROP TRIGGER IF EXISTS trg_approvals_block_truncate ON public.approvals;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_approvals_block_truncate();")
    op.execute("DROP TRIGGER IF EXISTS trg_approvals_enforce_lifecycle ON public.approvals;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_approvals_enforce_lifecycle();")
    op.execute("DROP TRIGGER IF EXISTS trg_approvals_enforce_insert ON public.approvals;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_approvals_enforce_insert();")

    op.execute("DROP TRIGGER IF EXISTS trg_transactions_enforce_request_fingerprint_immutable ON public.transactions;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_transactions_enforce_request_fingerprint_immutable();")
    op.execute("DROP TRIGGER IF EXISTS trg_transactions_enforce_request_fingerprint_insert ON public.transactions;")
    op.execute("DROP FUNCTION IF EXISTS public.fn_transactions_enforce_request_fingerprint_insert();")

    # Restore pre-0015 9-state function matching revision 0011_payment_reservations.
    op.execute(_build_payments_transition_fn_sql(allow_approved_to_rejected=False))
