"""Add transactions.request_fingerprint and payment_executions table.

Revision ID: 0014_execution_fingerprint
Revises: 0013_approvals_and_reviews
Create Date: 2026-12-27 12:05:00+00:00

Implements Stage 4 Phase 4B schema foundation for execution fingerprints and
persistent idempotent execution attempts (ADR 0012 & ADR 0013).
``transactions.request_fingerprint`` remains nullable so historical Stage 2/3
rows are never rewritten; runtime ``NOT NULL`` enforcement for
``simulated_payout`` and ``reversal`` rows plus immutability triggers live in
``0015_payment_execution_transitions``.
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0014_execution_fingerprint"
down_revision: str | None = "0013_approvals_and_reviews"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TX_FP_CHECK_NAME = "ck_transactions_request_fingerprint_length"
_TX_FP_CHECK_SQL = "request_fingerprint IS NULL OR length(request_fingerprint) = 64"


def upgrade() -> None:
    """Add request_fingerprint to transactions and create payment_executions."""
    op.add_column(
        "transactions",
        sa.Column("request_fingerprint", sa.CHAR(length=64), nullable=True),
    )
    with op.batch_alter_table("transactions") as batch_op:
        batch_op.create_check_constraint(
            op.f(_TX_FP_CHECK_NAME),
            _TX_FP_CHECK_SQL,
        )
    op.create_index(
        "uq_transactions_request_fingerprint_active",
        "transactions",
        ["request_fingerprint"],
        unique=True,
        sqlite_where=sa.text(
            "request_fingerprint IS NOT NULL "
            "AND status IN ('pending', 'authorized', 'executed')"
        ),
        postgresql_where=sa.text(
            "request_fingerprint IS NOT NULL "
            "AND status IN ('pending', 'authorized', 'executed')"
        ),
    )

    op.create_table(
        "payment_executions",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("payment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("approval_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("review_clearance_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("execution_idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("execution_fingerprint", sa.CHAR(length=64), nullable=False),
        sa.Column("transaction_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("executor_type", sa.String(length=32), nullable=False),
        sa.Column("executor_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.Column("failure_reason", sa.String(length=255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reconciled_by", sa.String(length=128), nullable=True),
        sa.Column("audit_event_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.CheckConstraint(
            "attempt_number >= 1",
            name=op.f("ck_payment_executions_attempt_number_positive"),
        ),
        sa.CheckConstraint(
            "length(trim(execution_idempotency_key)) > 0",
            name=op.f("ck_payment_executions_idempotency_key_non_empty"),
        ),
        sa.CheckConstraint(
            "length(execution_fingerprint) = 64",
            name=op.f("ck_payment_executions_execution_fingerprint_length"),
        ),
        sa.CheckConstraint(
            "executor_type IN ('operator', 'admin')",
            name=op.f("ck_payment_executions_executor_type_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(executor_id)) > 0",
            name=op.f("ck_payment_executions_executor_id_non_empty"),
        ),
        sa.CheckConstraint(
            "status IN ('in_progress', 'succeeded', 'failed_retryable', 'failed_terminal', 'uncertain')",
            name=op.f("ck_payment_executions_status_valid"),
        ),
        sa.CheckConstraint(
            "(status IN ('succeeded', 'failed_retryable', 'failed_terminal') AND completed_at IS NOT NULL) "
            "OR (status IN ('in_progress', 'uncertain') AND completed_at IS NULL)",
            name=op.f("ck_payment_executions_completed_at_consistency"),
        ),
        sa.CheckConstraint(
            "(status = 'succeeded' AND transaction_id IS NOT NULL) "
            "OR (status IN ('in_progress', 'failed_retryable', 'uncertain') AND transaction_id IS NULL) "
            "OR (status = 'failed_terminal')",
            name=op.f("ck_payment_executions_transaction_id_consistency"),
        ),
        sa.CheckConstraint(
            "failure_code IS NULL OR length(trim(failure_code)) > 0",
            name=op.f("ck_payment_executions_failure_code_non_empty"),
        ),
        sa.CheckConstraint(
            "failure_reason IS NULL OR length(trim(failure_reason)) > 0",
            name=op.f("ck_payment_executions_failure_reason_non_empty"),
        ),
        sa.CheckConstraint(
            "reconciled_by IS NULL OR length(trim(reconciled_by)) > 0",
            name=op.f("ck_payment_executions_reconciled_by_non_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approvals.id"],
            name="fk_payment_executions_approval_id_approvals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"],
            ["audit_events.id"],
            name="fk_payment_executions_audit_event_id_audit_events",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["payment_id"],
            ["payments.id"],
            name="fk_payment_executions_payment_id_payments",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["review_clearance_id"],
            ["review_clearances.id"],
            name="fk_payment_executions_review_clearance_id_review_clearances",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["transaction_id"],
            ["transactions.id"],
            name="fk_payment_executions_transaction_id_transactions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_payment_executions"),
        sa.UniqueConstraint(
            "execution_idempotency_key",
            "attempt_number",
            name="uq_payment_executions_idempotency_key_attempt",
        ),
        sa.UniqueConstraint(
            "transaction_id",
            name="uq_payment_executions_transaction_id",
        ),
    )
    op.create_index(
        "ix_payment_executions_approval_id",
        "payment_executions",
        ["approval_id"],
        unique=False,
    )
    op.create_index(
        "ix_payment_executions_audit_event_id",
        "payment_executions",
        ["audit_event_id"],
        unique=False,
    )
    op.create_index(
        "ix_payment_executions_payment_id",
        "payment_executions",
        ["payment_id"],
        unique=False,
    )
    op.create_index(
        "ix_payment_executions_review_clearance_id",
        "payment_executions",
        ["review_clearance_id"],
        unique=False,
    )
    op.create_index(
        "uq_payment_executions_active_fingerprint",
        "payment_executions",
        ["execution_fingerprint"],
        unique=True,
        sqlite_where=sa.text("status IN ('in_progress', 'succeeded', 'uncertain')"),
        postgresql_where=sa.text("status IN ('in_progress', 'succeeded', 'uncertain')"),
    )
    op.create_index(
        "uq_payment_executions_active_idempotency_key",
        "payment_executions",
        ["payment_id", "execution_idempotency_key"],
        unique=True,
        sqlite_where=sa.text("status IN ('in_progress', 'succeeded', 'uncertain')"),
        postgresql_where=sa.text("status IN ('in_progress', 'succeeded', 'uncertain')"),
    )
    op.create_index(
        "uq_payment_executions_active_payment",
        "payment_executions",
        ["payment_id"],
        unique=True,
        sqlite_where=sa.text("status IN ('in_progress', 'succeeded', 'uncertain')"),
        postgresql_where=sa.text("status IN ('in_progress', 'succeeded', 'uncertain')"),
    )


def downgrade() -> None:
    """Drop payment_executions and transactions.request_fingerprint."""
    op.drop_index("uq_payment_executions_active_payment", table_name="payment_executions")
    op.drop_index(
        "uq_payment_executions_active_idempotency_key",
        table_name="payment_executions",
    )
    op.drop_index(
        "uq_payment_executions_active_fingerprint",
        table_name="payment_executions",
    )
    op.drop_index(
        "ix_payment_executions_review_clearance_id",
        table_name="payment_executions",
    )
    op.drop_index("ix_payment_executions_payment_id", table_name="payment_executions")
    op.drop_index(
        "ix_payment_executions_audit_event_id",
        table_name="payment_executions",
    )
    op.drop_index("ix_payment_executions_approval_id", table_name="payment_executions")
    op.drop_table("payment_executions")

    op.drop_index(
        "uq_transactions_request_fingerprint_active",
        table_name="transactions",
    )
    with op.batch_alter_table("transactions") as batch_op:
        batch_op.drop_constraint(
            op.f(_TX_FP_CHECK_NAME),
            type_="check",
        )
    op.drop_column("transactions", "request_fingerprint")
