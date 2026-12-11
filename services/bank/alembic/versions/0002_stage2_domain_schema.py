"""Stage 2 seven-table domain schema migration for the Bank Service.

Revision ID: 0002_stage2_domain_schema
Revises: 0001_baseline
Create Date: 2026-12-10 21:05:00+00:00

Creates the seven approved Stage 2 domain tables (``accounts``, ``beneficiaries``,
``invoices``, ``transactions``, ``ledger_entries``, ``audit_events``, and
``payments``) aligned with the SQLAlchemy ORM metadata and approved design
specifications (``docs/LEDGER_DESIGN.md``, ``docs/PAYMENT_STATE_MACHINE.md``,
and ADRs 0003-0005).

Database triggers, column-level grants, and seed data remain out of scope for
this schema migration and belong to separate tasks.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0002_stage2_domain_schema"
down_revision: Union[str, Sequence[str], None] = "0001_baseline"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the approved Stage 2 seven-table Bank Service domain schema."""
    op.create_table(
        "accounts",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("account_number", sa.String(length=32), nullable=False),
        sa.Column("owner_name", sa.String(length=120), nullable=False),
        sa.Column("account_type", sa.String(length=32), nullable=False),
        sa.Column("normal_balance", sa.String(length=10), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column(
            "balance_minor",
            sa.BigInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "account_type IN ('operating', 'treasury', 'clearing')",
            name=op.f("ck_accounts_account_type_valid"),
        ),
        sa.CheckConstraint(
            "normal_balance IN ('credit', 'debit')",
            name=op.f("ck_accounts_normal_balance_valid"),
        ),
        sa.CheckConstraint(
            "(account_type IN ('operating', 'treasury') AND normal_balance = 'credit') "
            "OR (account_type = 'clearing' AND normal_balance = 'debit')",
            name=op.f("ck_accounts_account_type_normal_balance_match"),
        ),
        sa.CheckConstraint("currency = 'INR'", name=op.f("ck_accounts_currency_inr_only")),
        sa.CheckConstraint(
            "balance_minor >= 0",
            name=op.f("ck_accounts_balance_non_negative"),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'frozen', 'closed')",
            name=op.f("ck_accounts_status_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(account_number)) > 0",
            name=op.f("ck_accounts_account_number_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(owner_name)) > 0",
            name=op.f("ck_accounts_owner_name_non_empty"),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_accounts"),
        sa.UniqueConstraint("account_number", name="uq_accounts_account_number"),
    )

    op.create_table(
        "beneficiaries",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("beneficiary_code", sa.String(length=32), nullable=False),
        sa.Column("legal_name", sa.String(length=160), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("bank_name", sa.String(length=120), nullable=False),
        sa.Column("bank_account_number", sa.String(length=34), nullable=False),
        sa.Column("routing_code", sa.String(length=32), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("is_allowlisted", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "currency = 'INR'",
            name=op.f("ck_beneficiaries_currency_inr_only"),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'suspended', 'archived')",
            name=op.f("ck_beneficiaries_status_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(beneficiary_code)) > 0",
            name=op.f("ck_beneficiaries_beneficiary_code_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(legal_name)) > 0",
            name=op.f("ck_beneficiaries_legal_name_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(display_name)) > 0",
            name=op.f("ck_beneficiaries_display_name_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(bank_name)) > 0",
            name=op.f("ck_beneficiaries_bank_name_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(bank_account_number)) > 0",
            name=op.f("ck_beneficiaries_bank_account_number_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(routing_code)) > 0",
            name=op.f("ck_beneficiaries_routing_code_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(created_by)) > 0",
            name=op.f("ck_beneficiaries_created_by_non_empty"),
        ),
        sa.PrimaryKeyConstraint("id", name="pk_beneficiaries"),
        sa.UniqueConstraint(
            "bank_account_number",
            "routing_code",
            name="uq_beneficiaries_bank_account_number_routing_code",
        ),
        sa.UniqueConstraint(
            "beneficiary_code",
            name="uq_beneficiaries_beneficiary_code",
        ),
    )

    op.create_table(
        "invoices",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("invoice_number", sa.String(length=64), nullable=False),
        sa.Column("beneficiary_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column("issued_date", sa.Date(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=False),
        sa.Column("raw_source_text", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_invoices_amount_positive")),
        sa.CheckConstraint("currency = 'INR'", name=op.f("ck_invoices_currency_inr_only")),
        sa.CheckConstraint(
            "due_date >= issued_date",
            name=op.f("ck_invoices_due_date_gte_issued_date"),
        ),
        sa.CheckConstraint(
            "status IN ('open', 'paid', 'disputed', 'cancelled')",
            name=op.f("ck_invoices_status_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(invoice_number)) > 0",
            name=op.f("ck_invoices_invoice_number_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(description)) > 0",
            name=op.f("ck_invoices_description_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(created_by)) > 0",
            name=op.f("ck_invoices_created_by_non_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_id"],
            ["beneficiaries.id"],
            name="fk_invoices_beneficiary_id_beneficiaries",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_invoices"),
        sa.UniqueConstraint("invoice_number", name="uq_invoices_invoice_number"),
    )
    op.create_index(
        "ix_invoices_beneficiary_id",
        "invoices",
        ["beneficiary_id"],
        unique=False,
    )

    op.create_table(
        "transactions",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("reference_code", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("current_attempt_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_account_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("destination_account_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("reverses_transaction_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("transaction_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column("description", sa.String(length=255), nullable=True),
        sa.Column("initiated_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "transaction_type IN "
            "('opening_balance', 'simulated_credit', 'internal_transfer', "
            "'simulated_payout', 'reversal')",
            name=op.f("ck_transactions_transaction_type_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'authorized', 'executed', 'rejected', 'failed')",
            name=op.f("ck_transactions_status_valid"),
        ),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_transactions_amount_positive")),
        sa.CheckConstraint("currency = 'INR'", name=op.f("ck_transactions_currency_inr_only")),
        sa.CheckConstraint(
            "source_account_id <> destination_account_id",
            name=op.f("ck_transactions_source_destination_differ"),
        ),
        sa.CheckConstraint(
            "(transaction_type = 'reversal' AND reverses_transaction_id IS NOT NULL) "
            "OR (transaction_type <> 'reversal' AND reverses_transaction_id IS NULL)",
            name=op.f("ck_transactions_reversal_reference_consistency"),
        ),
        sa.CheckConstraint(
            "reverses_transaction_id IS NULL OR reverses_transaction_id <> id",
            name=op.f("ck_transactions_no_self_reversal"),
        ),
        sa.CheckConstraint(
            "(status = 'executed' AND executed_at IS NOT NULL) "
            "OR (status <> 'executed' AND executed_at IS NULL)",
            name=op.f("ck_transactions_executed_at_consistency"),
        ),
        sa.CheckConstraint(
            "length(trim(reference_code)) > 0",
            name=op.f("ck_transactions_reference_code_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name=op.f("ck_transactions_idempotency_key_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(initiated_by)) > 0",
            name=op.f("ck_transactions_initiated_by_non_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["destination_account_id"],
            ["accounts.id"],
            name="fk_transactions_destination_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["reverses_transaction_id"],
            ["transactions.id"],
            name="fk_transactions_reverses_transaction_id_transactions",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_account_id"],
            ["accounts.id"],
            name="fk_transactions_source_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_transactions"),
        sa.UniqueConstraint("idempotency_key", name="uq_transactions_idempotency_key"),
        sa.UniqueConstraint("reference_code", name="uq_transactions_reference_code"),
    )
    op.create_index(
        "ix_transactions_destination_account_id",
        "transactions",
        ["destination_account_id"],
        unique=False,
    )
    op.create_index(
        "ix_transactions_source_account_id",
        "transactions",
        ["source_account_id"],
        unique=False,
    )
    op.create_index(
        "uq_transactions_active_reversal",
        "transactions",
        ["reverses_transaction_id"],
        unique=True,
        sqlite_where=sa.text(
            "reverses_transaction_id IS NOT NULL "
            "AND status IN ('pending', 'authorized', 'executed')"
        ),
        postgresql_where=sa.text(
            "reverses_transaction_id IS NOT NULL "
            "AND status IN ('pending', 'authorized', 'executed')"
        ),
    )

    op.create_table(
        "ledger_entries",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("transaction_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("account_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("entry_index", sa.SmallInteger(), nullable=False),
        sa.Column("entry_type", sa.String(length=10), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "entry_index IN (1, 2)",
            name=op.f("ck_ledger_entries_entry_index_valid"),
        ),
        sa.CheckConstraint(
            "entry_type IN ('debit', 'credit')",
            name=op.f("ck_ledger_entries_entry_type_valid"),
        ),
        sa.CheckConstraint(
            "amount_minor > 0",
            name=op.f("ck_ledger_entries_amount_positive"),
        ),
        sa.CheckConstraint(
            "currency = 'INR'",
            name=op.f("ck_ledger_entries_currency_inr_only"),
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["accounts.id"],
            name="fk_ledger_entries_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["transaction_id"],
            ["transactions.id"],
            name="fk_ledger_entries_transaction_id_transactions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ledger_entries"),
        sa.UniqueConstraint(
            "transaction_id",
            "entry_index",
            name="uq_ledger_entries_transaction_id_entry_index",
        ),
    )
    op.create_index(
        "ix_ledger_entries_account_id",
        "ledger_entries",
        ["account_id"],
        unique=False,
    )
    op.create_index(
        "ix_ledger_entries_transaction_id",
        "ledger_entries",
        ["transaction_id"],
        unique=False,
    )

    # Create audit_events before payments; the circular payment_id FK is added
    # immediately after payments is created so both tables exist first.
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("prev_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("event_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=24), nullable=False),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=64), nullable=True),
        sa.Column("account_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("transaction_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("payment_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("attempt_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "details",
            sa.JSON(none_as_null=True).with_variant(
                postgresql.JSONB(none_as_null=True),
                "postgresql",
            ),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("seq >= 1", name=op.f("ck_audit_events_seq_positive")),
        sa.CheckConstraint(
            "length(prev_hash) = 64",
            name=op.f("ck_audit_events_prev_hash_length"),
        ),
        sa.CheckConstraint(
            "length(event_hash) = 64",
            name=op.f("ck_audit_events_event_hash_length"),
        ),
        sa.CheckConstraint(
            "outcome IN ('allowed', 'denied', 'error', 'info')",
            name=op.f("ck_audit_events_outcome_valid"),
        ),
        sa.CheckConstraint(
            "length(trim(event_type)) > 0",
            name=op.f("ck_audit_events_event_type_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(actor_type)) > 0",
            name=op.f("ck_audit_events_actor_type_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(actor_id)) > 0",
            name=op.f("ck_audit_events_actor_id_non_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["accounts.id"],
            name="fk_audit_events_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["transaction_id"],
            ["transactions.id"],
            name="fk_audit_events_transaction_id_transactions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_events"),
        sa.UniqueConstraint("event_hash", name="uq_audit_events_event_hash"),
        sa.UniqueConstraint("seq", name="uq_audit_events_seq"),
    )
    op.create_index(
        "ix_audit_events_account_id",
        "audit_events",
        ["account_id"],
        unique=False,
    )
    op.create_index(
        "ix_audit_events_payment_id",
        "audit_events",
        ["payment_id"],
        unique=False,
    )
    op.create_index(
        "ix_audit_events_transaction_id",
        "audit_events",
        ["transaction_id"],
        unique=False,
    )

    op.create_table(
        "payments",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("payment_reference", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("invoice_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("beneficiary_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_account_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.CHAR(length=3), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("proposed_by_type", sa.String(length=32), nullable=False),
        sa.Column("proposed_by_id", sa.String(length=128), nullable=False),
        sa.Column("purpose", sa.String(length=255), nullable=True),
        sa.Column("rejection_reason", sa.String(length=255), nullable=True),
        sa.Column("failure_reason", sa.String(length=255), nullable=True),
        sa.Column("cancellation_reason", sa.String(length=255), nullable=True),
        sa.Column("gateway_decision_audit_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("approval_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("transaction_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reversed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("amount_minor > 0", name=op.f("ck_payments_amount_positive")),
        sa.CheckConstraint("currency = 'INR'", name=op.f("ck_payments_currency_inr_only")),
        sa.CheckConstraint(
            "status IN ('proposed', 'gateway_approved', 'approved', 'executed', "
            "'rejected', 'failed', 'cancelled', 'reversed')",
            name=op.f("ck_payments_status_valid"),
        ),
        sa.CheckConstraint(
            "(status IN ('executed', 'reversed') AND executed_at IS NOT NULL) "
            "OR (status NOT IN ('executed', 'reversed') AND executed_at IS NULL)",
            name=op.f("ck_payments_executed_at_consistency"),
        ),
        sa.CheckConstraint(
            "(status = 'reversed' AND reversed_at IS NOT NULL) "
            "OR (status <> 'reversed' AND reversed_at IS NULL)",
            name=op.f("ck_payments_reversed_at_consistency"),
        ),
        sa.CheckConstraint(
            "length(trim(payment_reference)) > 0",
            name=op.f("ck_payments_payment_reference_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(idempotency_key)) > 0",
            name=op.f("ck_payments_idempotency_key_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(proposed_by_type)) > 0",
            name=op.f("ck_payments_proposed_by_type_non_empty"),
        ),
        sa.CheckConstraint(
            "length(trim(proposed_by_id)) > 0",
            name=op.f("ck_payments_proposed_by_id_non_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["beneficiary_id"],
            ["beneficiaries.id"],
            name="fk_payments_beneficiary_id_beneficiaries",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["gateway_decision_audit_id"],
            ["audit_events.id"],
            name="fk_payments_gateway_decision_audit_id_audit_events",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["invoice_id"],
            ["invoices.id"],
            name="fk_payments_invoice_id_invoices",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_account_id"],
            ["accounts.id"],
            name="fk_payments_source_account_id_accounts",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["transaction_id"],
            ["transactions.id"],
            name="fk_payments_transaction_id_transactions",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_payments"),
        sa.UniqueConstraint("idempotency_key", name="uq_payments_idempotency_key"),
        sa.UniqueConstraint("payment_reference", name="uq_payments_payment_reference"),
        sa.UniqueConstraint("transaction_id", name="uq_payments_transaction_id"),
    )
    op.create_index(
        "ix_payments_beneficiary_id",
        "payments",
        ["beneficiary_id"],
        unique=False,
    )
    op.create_index(
        "ix_payments_gateway_decision_audit_id",
        "payments",
        ["gateway_decision_audit_id"],
        unique=False,
    )
    op.create_index(
        "ix_payments_invoice_id",
        "payments",
        ["invoice_id"],
        unique=False,
    )
    op.create_index(
        "ix_payments_source_account_id",
        "payments",
        ["source_account_id"],
        unique=False,
    )
    op.create_index(
        "uq_payments_active_invoice",
        "payments",
        ["invoice_id"],
        unique=True,
        sqlite_where=sa.text(
            "status IN ('proposed', 'gateway_approved', 'approved', 'executed')"
        ),
        postgresql_where=sa.text(
            "status IN ('proposed', 'gateway_approved', 'approved', 'executed')"
        ),
    )

    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("audit_events", schema=None) as batch_op:
            batch_op.create_foreign_key(
                "fk_audit_events_payment_id_payments",
                "payments",
                ["payment_id"],
                ["id"],
                ondelete="RESTRICT",
            )
    else:
        op.create_foreign_key(
            "fk_audit_events_payment_id_payments",
            "audit_events",
            "payments",
            ["payment_id"],
            ["id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    """Drop all Stage 2 domain tables and constraints in reverse dependency order."""
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("audit_events", schema=None) as batch_op:
            batch_op.drop_constraint(
                "fk_audit_events_payment_id_payments",
                type_="foreignkey",
            )
    else:
        op.drop_constraint(
            "fk_audit_events_payment_id_payments",
            "audit_events",
            type_="foreignkey",
        )

    op.drop_index("uq_payments_active_invoice", table_name="payments")
    op.drop_index("ix_payments_source_account_id", table_name="payments")
    op.drop_index("ix_payments_invoice_id", table_name="payments")
    op.drop_index("ix_payments_gateway_decision_audit_id", table_name="payments")
    op.drop_index("ix_payments_beneficiary_id", table_name="payments")
    op.drop_table("payments")

    op.drop_index("ix_audit_events_transaction_id", table_name="audit_events")
    op.drop_index("ix_audit_events_payment_id", table_name="audit_events")
    op.drop_index("ix_audit_events_account_id", table_name="audit_events")
    op.drop_table("audit_events")

    op.drop_index("ix_ledger_entries_transaction_id", table_name="ledger_entries")
    op.drop_index("ix_ledger_entries_account_id", table_name="ledger_entries")
    op.drop_table("ledger_entries")

    op.drop_index("uq_transactions_active_reversal", table_name="transactions")
    op.drop_index("ix_transactions_source_account_id", table_name="transactions")
    op.drop_index("ix_transactions_destination_account_id", table_name="transactions")
    op.drop_table("transactions")

    op.drop_index("ix_invoices_beneficiary_id", table_name="invoices")
    op.drop_table("invoices")

    op.drop_table("beneficiaries")
    op.drop_table("accounts")
