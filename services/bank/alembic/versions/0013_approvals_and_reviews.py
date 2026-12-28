"""Create approvals and review_clearances tables and bind payments.approval_id.

Revision ID: 0013_approvals_and_reviews
Revises: 0012_proposal_attempt_windows
Create Date: 2026-12-27 12:00:00+00:00

Implements Stage 4 Phase 4B schema foundation for signed, payload-bound human
approvals (ADR 0010) and phase-separated independent review clearances
(Gate A ``gateway_exception_review`` and mandatory Gate B
``pre_execution_review``, ADR 0011). Adds ``uq_payments_approval_id`` and
``fk_payments_approval_id_approvals`` (``ON DELETE RESTRICT``) on
``public.payments``.

Note:
    Runtime Alembic head verification against PostgreSQL has not been run by
    the assistant; verify ``alembic heads`` and ``alembic current`` manually
    before applying this migration.
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0013_approvals_and_reviews"
down_revision: str | None = "0012_proposal_attempt_windows"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create approvals and review_clearances tables and link payments.approval_id."""
    op.create_table(
        "approvals",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("payment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("gateway_decision_audit_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("canonical_version", sa.String(length=32), nullable=False),
        sa.Column(
            "canonical_payload_json",
            sa.JSON(none_as_null=True).with_variant(
                postgresql.JSONB(none_as_null=True),
                "postgresql",
            ),
            nullable=False,
        ),
        sa.Column("payload_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("signing_algorithm", sa.String(length=32), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("signature", sa.String(length=128), nullable=False),
        sa.Column("approver_type", sa.String(length=32), nullable=False),
        sa.Column("approver_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.String(length=255), nullable=True),
        sa.Column("audit_event_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('active', 'consumed', 'revoked', 'expired')",
            name=op.f("ck_approvals_status_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(canonical_version)) > 0",
            name=op.f("ck_approvals_canonical_version_non_empty"),
        ),
        sa.CheckConstraint(
            "length(payload_hash) = 64",
            name=op.f("ck_approvals_payload_hash_length"),
        ),
        sa.CheckConstraint(
            "length(trim(signing_algorithm)) > 0",
            name=op.f("ck_approvals_signing_algorithm_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(key_id)) > 0",
            name=op.f("ck_approvals_key_id_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(signature)) > 0 AND length(signature) <= 128",
            name=op.f("ck_approvals_signature_length_valid"),
        ),
        sa.CheckConstraint(
            "approver_type = 'approver'",
            name=op.f("ck_approvals_approver_type_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(approver_id)) > 0",
            name=op.f("ck_approvals_approver_id_non_empty"),
        ),
        sa.CheckConstraint(
            "expires_at > issued_at",
            name=op.f("ck_approvals_expires_after_issued"),
        ),
        sa.CheckConstraint(
            "(status = 'consumed' AND consumed_at IS NOT NULL) "
            "OR (status <> 'consumed' AND consumed_at IS NULL)",
            name=op.f("ck_approvals_consumed_at_consistency"),
        ),
        sa.CheckConstraint(
            "(status = 'revoked' AND revoked_at IS NOT NULL "
            "AND revocation_reason IS NOT NULL AND length(trim(revocation_reason)) > 0) "
            "OR (status <> 'revoked' AND revoked_at IS NULL AND revocation_reason IS NULL)",
            name=op.f("ck_approvals_revoked_consistency"),
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"],
            ["audit_events.id"],
            name="fk_approvals_audit_event_id_audit_events",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["gateway_decision_audit_id"],
            ["audit_events.id"],
            name="fk_approvals_gateway_decision_audit_id_audit_events",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["payment_id"],
            ["payments.id"],
            name="fk_approvals_payment_id_payments",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_approvals"),
    )
    op.create_index(
        "ix_approvals_audit_event_id",
        "approvals",
        ["audit_event_id"],
        unique=False,
    )
    op.create_index(
        "ix_approvals_gateway_decision_audit_id",
        "approvals",
        ["gateway_decision_audit_id"],
        unique=False,
    )
    op.create_index("ix_approvals_key_id", "approvals", ["key_id"], unique=False)
    op.create_index(
        "ix_approvals_payment_id",
        "approvals",
        ["payment_id"],
        unique=False,
    )
    op.create_index("ix_approvals_status", "approvals", ["status"], unique=False)
    op.create_index(
        "uq_approvals_active_or_consumed_payment",
        "approvals",
        ["payment_id"],
        unique=True,
        sqlite_where=sa.text("status IN ('active', 'consumed')"),
        postgresql_where=sa.text("status IN ('active', 'consumed')"),
    )

    op.create_table(
        "review_clearances",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("payment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("review_phase", sa.String(length=32), nullable=False),
        sa.Column("approval_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("gateway_decision_audit_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("bound_payload_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("reviewer_type", sa.String(length=32), nullable=False),
        sa.Column("reviewer_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("decision_reason", sa.String(length=255), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invalidation_reason", sa.String(length=255), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("audit_event_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "review_phase IN ('gateway_exception_review', 'pre_execution_review')",
            name=op.f("ck_review_clearances_review_phase_valid"),
        ),
        sa.CheckConstraint(
            "(review_phase = 'pre_execution_review' AND approval_id IS NOT NULL) "
            "OR (review_phase = 'gateway_exception_review' AND approval_id IS NULL)",
            name=op.f("ck_review_clearances_phase_approval_consistency"),
        ),
        sa.CheckConstraint(
            "status IN ('cleared', 'rejected', 'invalidated', 'expired', 'consumed')",
            name=op.f("ck_review_clearances_status_valid"),
        ),
        sa.CheckConstraint(
            "reviewer_type = 'approver'",
            name=op.f("ck_review_clearances_reviewer_type_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(reviewer_id)) > 0",
            name=op.f("ck_review_clearances_reviewer_id_non_empty"),
        ),
        sa.CheckConstraint(
            "length(bound_payload_hash) = 64",
            name=op.f("ck_review_clearances_bound_payload_hash_length"),
        ),
        sa.CheckConstraint(
            "length(trim(decision_reason)) > 0",
            name=op.f("ck_review_clearances_decision_reason_non_empty"),
        ),
        sa.CheckConstraint(
            "expires_at > reviewed_at",
            name=op.f("ck_review_clearances_expires_after_reviewed"),
        ),
        sa.CheckConstraint(
            "(status = 'consumed' AND consumed_at IS NOT NULL) "
            "OR (status <> 'consumed' AND consumed_at IS NULL)",
            name=op.f("ck_review_clearances_consumed_at_consistency"),
        ),
        sa.CheckConstraint(
            "NOT (status = 'consumed' AND review_phase <> 'pre_execution_review')",
            name=op.f("ck_review_clearances_consumed_phase_gate_b_only"),
        ),
        sa.CheckConstraint(
            "(status = 'invalidated' AND invalidated_at IS NOT NULL "
            "AND invalidation_reason IS NOT NULL AND length(trim(invalidation_reason)) > 0) "
            "OR (status <> 'invalidated' AND invalidated_at IS NULL AND invalidation_reason IS NULL)",
            name=op.f("ck_review_clearances_invalidated_consistency"),
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approvals.id"],
            name="fk_review_clearances_approval_id_approvals",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["audit_event_id"],
            ["audit_events.id"],
            name="fk_review_clearances_audit_event_id_audit_events",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["gateway_decision_audit_id"],
            ["audit_events.id"],
            name="fk_review_clearances_gateway_decision_audit_id_audit_events",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["payment_id"],
            ["payments.id"],
            name="fk_review_clearances_payment_id_payments",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_review_clearances"),
    )
    op.create_index(
        "ix_review_clearances_approval_id",
        "review_clearances",
        ["approval_id"],
        unique=False,
    )
    op.create_index(
        "ix_review_clearances_audit_event_id",
        "review_clearances",
        ["audit_event_id"],
        unique=False,
    )
    op.create_index(
        "ix_review_clearances_gateway_decision_audit_id",
        "review_clearances",
        ["gateway_decision_audit_id"],
        unique=False,
    )
    op.create_index(
        "ix_review_clearances_payment_id",
        "review_clearances",
        ["payment_id"],
        unique=False,
    )
    op.create_index(
        "ix_review_clearances_status",
        "review_clearances",
        ["status"],
        unique=False,
    )
    op.create_index(
        "uq_review_clearances_active_phase",
        "review_clearances",
        ["payment_id", "review_phase"],
        unique=True,
        sqlite_where=sa.text("status IN ('cleared', 'consumed')"),
        postgresql_where=sa.text("status IN ('cleared', 'consumed')"),
    )

    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("payments", schema=None) as batch_op:
            batch_op.create_unique_constraint(
                "uq_payments_approval_id",
                ["approval_id"],
            )
            batch_op.create_foreign_key(
                "fk_payments_approval_id_approvals",
                "approvals",
                ["approval_id"],
                ["id"],
                ondelete="RESTRICT",
            )
    else:
        op.create_unique_constraint(
            "uq_payments_approval_id",
            "payments",
            ["approval_id"],
        )
        op.create_foreign_key(
            "fk_payments_approval_id_approvals",
            "payments",
            "approvals",
            ["approval_id"],
            ["id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    """Drop payments.approval_id binding, review_clearances, and approvals."""
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("payments", schema=None) as batch_op:
            batch_op.drop_constraint(
                "fk_payments_approval_id_approvals",
                type_="foreignkey",
            )
            batch_op.drop_constraint(
                "uq_payments_approval_id",
                type_="unique",
            )
    else:
        op.drop_constraint(
            "fk_payments_approval_id_approvals",
            "payments",
            type_="foreignkey",
        )
        op.drop_constraint(
            "uq_payments_approval_id",
            "payments",
            type_="unique",
        )

    op.drop_index("uq_review_clearances_active_phase", table_name="review_clearances")
    op.drop_index("ix_review_clearances_status", table_name="review_clearances")
    op.drop_index("ix_review_clearances_payment_id", table_name="review_clearances")
    op.drop_index(
        "ix_review_clearances_gateway_decision_audit_id",
        table_name="review_clearances",
    )
    op.drop_index("ix_review_clearances_audit_event_id", table_name="review_clearances")
    op.drop_index("ix_review_clearances_approval_id", table_name="review_clearances")
    op.drop_table("review_clearances")

    op.drop_index("uq_approvals_active_or_consumed_payment", table_name="approvals")
    op.drop_index("ix_approvals_status", table_name="approvals")
    op.drop_index("ix_approvals_payment_id", table_name="approvals")
    op.drop_index("ix_approvals_key_id", table_name="approvals")
    op.drop_index("ix_approvals_gateway_decision_audit_id", table_name="approvals")
    op.drop_index("ix_approvals_audit_event_id", table_name="approvals")
    op.drop_table("approvals")
