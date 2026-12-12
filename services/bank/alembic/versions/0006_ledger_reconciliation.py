"""Enforce deferred PostgreSQL double-entry ledger and balance reconciliation.

Revision ID: 0006_ledger_reconciliation
Revises: 0005_payment_state_transitions
Create Date: 2026-12-11 21:55:00+00:00

Implements Task 6B.3 (``docs/LEDGER_DESIGN.md`` §3.5, §7.1–7.4, §8.1, and
ADR 0005) using ``DEFERRABLE INITIALLY DEFERRED`` constraint triggers across
``public.transactions``, ``public.ledger_entries``, and ``public.accounts``:
- Re-reads final persisted rows by primary/foreign key at ``COMMIT`` rather
  than trusting intermediate ``NEW`` row images captured during multi-statement
  executions.
- Enforces that ``executed`` transactions have exact ``COUNT(*) = 2`` ledger
  entries (1 debit on ``source_account_id`` at ``entry_index = 1``, 1 credit on
  ``destination_account_id`` at ``entry_index = 2``) matching ``amount_minor``,
  ``currency``, non-closed account status, and ``transaction_type`` pairing.
- Enforces that non-executed transactions (``pending``, ``authorized``,
  ``rejected``, ``failed``) hold 0 ledger entries.
- Enforces full-reversal structural invariants against the referenced original
  ``executed`` non-reversal, non-``opening_balance`` transaction.
- Enforces dual-path account balance reconciliation (``accounts.balance_minor``
  equals ledger-derived credit/debit balance >= 0) from both ``accounts`` and
  ``ledger_entries``.

Note on dialect handling:
    PL/pgSQL functions and ``CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED``
    are PostgreSQL-specific. Checking ``op.get_bind().dialect.name == "postgresql"``
    emits full PostgreSQL DDL in live migrations and offline ``--sql`` output
    while allowing SQLite-backed Alembic chain unit tests to step cleanly.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006_ledger_reconciliation"
down_revision: Union[str, Sequence[str], None] = "0005_payment_state_transitions"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create Task 6B.3 deferred ledger and balance reconciliation objects."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_validate_transaction_ledger(
            p_transaction_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_tx public.transactions%ROWTYPE;
            v_orig public.transactions%ROWTYPE;
            v_src_acct public.accounts%ROWTYPE;
            v_dst_acct public.accounts%ROWTYPE;
            v_entry1 public.ledger_entries%ROWTYPE;
            v_entry2 public.ledger_entries%ROWTYPE;
            v_entry_count bigint;
            v_debit_count bigint;
            v_credit_count bigint;
            v_debit_sum bigint;
            v_credit_sum bigint;
            v_currency_mismatch_count bigint;
        BEGIN
            SELECT *
            INTO v_tx
            FROM public.transactions
            WHERE id = p_transaction_id;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            -- Validate full-reversal mirroring whenever a reversal links an original tx.
            IF v_tx.reverses_transaction_id IS NOT NULL THEN
                SELECT *
                INTO v_orig
                FROM public.transactions
                WHERE id = v_tx.reverses_transaction_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: original transaction "%" does not exist.',
                        v_tx.reverses_transaction_id;
                END IF;

                IF v_orig.status <> 'executed' THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: original transaction "%" must be executed (found "%").',
                        v_orig.id, v_orig.status;
                END IF;

                IF v_orig.transaction_type IN ('reversal', 'opening_balance') THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: original transaction "%" of type "%" cannot be reversed.',
                        v_orig.id, v_orig.transaction_type;
                END IF;

                IF v_tx.amount_minor <> v_orig.amount_minor
                   OR v_tx.currency <> v_orig.currency THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: reversal "%" amount/currency must match original transaction "%".',
                        v_tx.id, v_orig.id;
                END IF;

                IF v_tx.source_account_id <> v_orig.destination_account_id
                   OR v_tx.destination_account_id <> v_orig.source_account_id THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: reversal "%" must swap source and destination accounts of "%".',
                        v_tx.id, v_orig.id;
                END IF;
            END IF;

            SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE entry_type = 'debit'),
                COUNT(*) FILTER (WHERE entry_type = 'credit'),
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'debit'), 0),
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'credit'), 0),
                COUNT(*) FILTER (WHERE currency <> v_tx.currency)
            INTO
                v_entry_count,
                v_debit_count,
                v_credit_count,
                v_debit_sum,
                v_credit_sum,
                v_currency_mismatch_count
            FROM public.ledger_entries
            WHERE transaction_id = v_tx.id;

            IF v_tx.status <> 'executed' THEN
                IF v_entry_count <> 0 THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: non-executed transaction "%" (status "%") must have 0 ledger entries, found %.',
                        v_tx.id, v_tx.status, v_entry_count;
                END IF;
                RETURN;
            END IF;

            IF v_entry_count <> 2 THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" must have exactly 2 ledger entries, found %.',
                    v_tx.id, v_entry_count;
            END IF;

            IF v_debit_count <> 1 OR v_credit_count <> 1 THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" must contain 1 debit and 1 credit entry.',
                    v_tx.id;
            END IF;

            IF v_debit_sum <> v_tx.amount_minor OR v_credit_sum <> v_tx.amount_minor THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" debit/credit totals (% / %) must equal amount_minor (%).',
                    v_tx.id, v_debit_sum, v_credit_sum, v_tx.amount_minor;
            END IF;

            IF v_currency_mismatch_count <> 0 THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: all ledger entries for transaction "%" must use currency "%".',
                    v_tx.id, v_tx.currency;
            END IF;

            SELECT *
            INTO v_entry1
            FROM public.ledger_entries
            WHERE transaction_id = v_tx.id AND entry_index = 1;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" is missing entry_index 1.',
                    v_tx.id;
            END IF;

            SELECT *
            INTO v_entry2
            FROM public.ledger_entries
            WHERE transaction_id = v_tx.id AND entry_index = 2;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" is missing entry_index 2.',
                    v_tx.id;
            END IF;

            IF v_entry1.entry_type <> 'debit'
               OR v_entry1.account_id <> v_tx.source_account_id THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: entry_index 1 for transaction "%" must DEBIT source_account_id "%".',
                    v_tx.id, v_tx.source_account_id;
            END IF;

            IF v_entry2.entry_type <> 'credit'
               OR v_entry2.account_id <> v_tx.destination_account_id THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: entry_index 2 for transaction "%" must CREDIT destination_account_id "%".',
                    v_tx.id, v_tx.destination_account_id;
            END IF;

            SELECT *
            INTO v_src_acct
            FROM public.accounts
            WHERE id = v_tx.source_account_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: source account "%" does not exist.',
                    v_tx.source_account_id;
            END IF;

            SELECT *
            INTO v_dst_acct
            FROM public.accounts
            WHERE id = v_tx.destination_account_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: destination account "%" does not exist.',
                    v_tx.destination_account_id;
            END IF;

            IF v_src_acct.status = 'closed' OR v_dst_acct.status = 'closed' THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: closed accounts cannot participate in executed transaction "%".',
                    v_tx.id;
            END IF;

            IF v_src_acct.currency <> v_tx.currency
               OR v_dst_acct.currency <> v_tx.currency THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: account currencies must match transaction "%" currency "%".',
                    v_tx.id, v_tx.currency;
            END IF;

            IF v_tx.transaction_type IN ('opening_balance', 'simulated_credit') THEN
                IF v_src_acct.account_type <> 'clearing'
                   OR v_dst_acct.account_type NOT IN ('treasury', 'operating') THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: "%" requires clearing -> treasury/operating accounts.',
                        v_tx.transaction_type;
                END IF;
            ELSIF v_tx.transaction_type = 'internal_transfer' THEN
                IF v_src_acct.normal_balance <> 'credit'
                   OR v_dst_acct.normal_balance <> 'credit' THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: "internal_transfer" requires credit-normal (treasury/operating) accounts.';
                END IF;
            ELSIF v_tx.transaction_type = 'simulated_payout' THEN
                IF v_src_acct.account_type <> 'operating'
                   OR v_dst_acct.account_type <> 'clearing' THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: "simulated_payout" requires operating -> clearing accounts.';
                END IF;
            ELSIF v_tx.transaction_type <> 'reversal' THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: unsupported transaction_type "%".',
                    v_tx.transaction_type;
            END IF;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_validate_account_balance(
            p_account_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_acct public.accounts%ROWTYPE;
            v_debit_sum bigint;
            v_credit_sum bigint;
            v_currency_mismatch_count bigint;
            v_derived_balance bigint;
        BEGIN
            SELECT *
            INTO v_acct
            FROM public.accounts
            WHERE id = p_account_id
            FOR SHARE;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            SELECT
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'debit'), 0),
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'credit'), 0),
                COUNT(*) FILTER (WHERE currency <> v_acct.currency)
            INTO
                v_debit_sum,
                v_credit_sum,
                v_currency_mismatch_count
            FROM public.ledger_entries
            WHERE account_id = v_acct.id;

            IF v_currency_mismatch_count <> 0 THEN
                RAISE EXCEPTION 'Account balance reconciliation violation: ledger entries for account "%" must match currency "%".',
                    v_acct.id, v_acct.currency;
            END IF;

            IF v_acct.normal_balance = 'credit' THEN
                v_derived_balance := v_credit_sum - v_debit_sum;
            ELSIF v_acct.normal_balance = 'debit' THEN
                v_derived_balance := v_debit_sum - v_credit_sum;
            ELSE
                RAISE EXCEPTION 'Account balance reconciliation violation: invalid normal_balance "%" on account "%".',
                    v_acct.normal_balance, v_acct.id;
            END IF;

            IF v_derived_balance < 0 THEN
                RAISE EXCEPTION 'Account balance reconciliation violation: ledger-derived balance (%) for account "%" cannot be negative.',
                    v_derived_balance, v_acct.id;
            END IF;

            IF v_acct.balance_minor <> v_derived_balance THEN
                RAISE EXCEPTION 'Account balance reconciliation violation: account "%" balance_minor (%) does not match ledger-derived balance (%).',
                    v_acct.id, v_acct.balance_minor, v_derived_balance;
            END IF;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_transactions_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_transaction_ledger(NEW.id);
            RETURN NULL;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_ledger_entries_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_transaction_ledger(NEW.transaction_id);
            PERFORM public.fn_validate_account_balance(NEW.account_id);
            RETURN NULL;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_accounts_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_account_balance(NEW.id);
            RETURN NULL;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_transactions_reconcile_ledger
        AFTER INSERT OR UPDATE OF
            status,
            amount_minor,
            currency,
            source_account_id,
            destination_account_id,
            transaction_type,
            reverses_transaction_id
        ON public.transactions
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_transactions_deferred_reconcile();
        """
    )

    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_ledger_entries_reconcile_ledger
        AFTER INSERT ON public.ledger_entries
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_ledger_entries_deferred_reconcile();
        """
    )

    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_accounts_reconcile_balance
        AFTER INSERT OR UPDATE OF balance_minor, account_type, normal_balance
        ON public.accounts
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_accounts_deferred_reconcile();
        """
    )


def downgrade() -> None:
    """Remove only the deferred ledger and balance reconciliation objects added by 0006."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "DROP TRIGGER IF EXISTS trg_accounts_reconcile_balance ON public.accounts;"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_ledger_entries_reconcile_ledger ON public.ledger_entries;"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS trg_transactions_reconcile_ledger ON public.transactions;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_accounts_deferred_reconcile();"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_ledger_entries_deferred_reconcile();"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_transactions_deferred_reconcile();"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_validate_account_balance(uuid);"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_validate_transaction_ledger(uuid);"
    )
