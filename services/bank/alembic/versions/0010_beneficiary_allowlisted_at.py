"""Add beneficiaries.allowlisted_at, lifecycle trigger, and column grants.

Revision ID: 0010_beneficiary_allowlisted_at
Revises: 0009_stage2_security_hardening
Create Date: 2026-12-18 12:25:00
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "0010_beneficiary_allowlisted_at"
down_revision: str | None = "0009_stage2_security_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONSISTENCY_CHECK_NAME = "ck_beneficiaries_allowlisted_at_consistency"
_CONSISTENCY_CHECK_SQL = (
    "(is_allowlisted = true AND allowlisted_at IS NOT NULL) "
    "OR (is_allowlisted = false AND allowlisted_at IS NULL)"
)


def upgrade() -> None:
    """Add allowlisted_at column, backfill existing rows, and enforce lifecycle."""
    op.add_column(
        "beneficiaries",
        sa.Column("allowlisted_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.execute(
        sa.text(
            "UPDATE beneficiaries "
            "SET allowlisted_at = CASE WHEN is_allowlisted THEN created_at ELSE NULL END"
        )
    )

    with op.batch_alter_table("beneficiaries") as batch_op:
        batch_op.create_check_constraint(
            op.f(_CONSISTENCY_CHECK_NAME),
            _CONSISTENCY_CHECK_SQL,
        )

    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE FUNCTION public.enforce_beneficiary_insert_allowlisted_at()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            current_utc TIMESTAMPTZ := pg_catalog.clock_timestamp();
        BEGIN
            IF NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS NULL THEN
                    RAISE EXCEPTION 'allowlisted_at is required when is_allowlisted is true';
                END IF;
                IF NEW.allowlisted_at < current_utc - interval '5 seconds'
                   OR NEW.allowlisted_at > current_utc + interval '5 seconds' THEN
                    RAISE EXCEPTION
                        'allowlisted_at must reflect current UTC time on initial allowlisting';
                END IF;
            ELSE
                IF NEW.allowlisted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'allowlisted_at must be NULL when is_allowlisted is false';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_beneficiaries_insert_allowlisted_at
        BEFORE INSERT ON public.beneficiaries
        FOR EACH ROW
        EXECUTE FUNCTION public.enforce_beneficiary_insert_allowlisted_at();
        """
    )

    op.execute(
        """
        CREATE FUNCTION public.enforce_beneficiary_update_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            current_utc TIMESTAMPTZ := pg_catalog.clock_timestamp();
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.beneficiary_code IS DISTINCT FROM OLD.beneficiary_code
               OR NEW.legal_name IS DISTINCT FROM OLD.legal_name
               OR NEW.display_name IS DISTINCT FROM OLD.display_name
               OR NEW.bank_name IS DISTINCT FROM OLD.bank_name
               OR NEW.bank_account_number IS DISTINCT FROM OLD.bank_account_number
               OR NEW.routing_code IS DISTINCT FROM OLD.routing_code
               OR NEW.currency IS DISTINCT FROM OLD.currency
               OR NEW.created_by IS DISTINCT FROM OLD.created_by
               OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'immutable beneficiary fields cannot be modified';
            END IF;

            IF OLD.status = 'archived' THEN
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.is_allowlisted IS DISTINCT FROM OLD.is_allowlisted
                   OR NEW.allowlisted_at IS DISTINCT FROM OLD.allowlisted_at THEN
                    RAISE EXCEPTION 'archived beneficiary is terminal and cannot be modified';
                END IF;
            ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
                IF NOT (
                    (OLD.status = 'active' AND NEW.status IN ('suspended', 'archived'))
                    OR (OLD.status = 'suspended' AND NEW.status IN ('active', 'archived'))
                ) THEN
                    RAISE EXCEPTION
                        'invalid beneficiary status transition from % to %',
                        OLD.status,
                        NEW.status;
                END IF;
            END IF;

            IF NOT OLD.is_allowlisted AND NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS NULL THEN
                    RAISE EXCEPTION 'allowlisted_at is required when allowlisting a beneficiary';
                END IF;
                IF NEW.allowlisted_at < current_utc - interval '5 seconds'
                   OR NEW.allowlisted_at > current_utc + interval '5 seconds' THEN
                    RAISE EXCEPTION
                        'allowlisted_at must reflect current UTC time when allowlisting';
                END IF;
            ELSIF OLD.is_allowlisted AND NOT NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'allowlisted_at must be cleared when unallowlisting';
                END IF;
            ELSIF OLD.is_allowlisted AND NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS DISTINCT FROM OLD.allowlisted_at THEN
                    RAISE EXCEPTION
                        'allowlisted_at cannot be modified while is_allowlisted remains true';
                END IF;
            ELSE
                IF NEW.allowlisted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'allowlisted_at must remain NULL while is_allowlisted is false';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_beneficiaries_update_lifecycle
        BEFORE UPDATE ON public.beneficiaries
        FOR EACH ROW
        EXECUTE FUNCTION public.enforce_beneficiary_update_lifecycle();
        """
    )

    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, is_allowlisted, allowlisted_at, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime';
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Restore pre-0010 beneficiary grants, remove triggers, and drop allowlisted_at."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                    EXECUTE 'REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime';
                    EXECUTE 'GRANT UPDATE (status, is_allowlisted, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime';
                END IF;
            END
            $$;
            """
        )
        op.execute(
            "DROP TRIGGER IF EXISTS trg_beneficiaries_update_lifecycle ON public.beneficiaries"
        )
        op.execute("DROP FUNCTION IF EXISTS public.enforce_beneficiary_update_lifecycle()")
        op.execute(
            "DROP TRIGGER IF EXISTS trg_beneficiaries_insert_allowlisted_at ON public.beneficiaries"
        )
        op.execute("DROP FUNCTION IF EXISTS public.enforce_beneficiary_insert_allowlisted_at()")

    with op.batch_alter_table("beneficiaries") as batch_op:
        batch_op.drop_constraint(
            op.f(_CONSISTENCY_CHECK_NAME),
            type_="check",
        )

    op.drop_column("beneficiaries", "allowlisted_at")
