"""Enforce database-level audit hash-chain continuity and SHA-256 verification.

Revision ID: 0007_audit_hash_chain
Revises: 0006_ledger_reconciliation
Create Date: 2026-12-11 22:00:00+00:00

Implements Task 6B.4 (``docs/LEDGER_DESIGN.md`` §5.7, ADR 0004/0005, and
``services/bank/app/models/audit_event.py`` ``compute_audit_event_hash``) on
``public.audit_events`` using built-in PostgreSQL 16 ``sha256`` and
``pg_advisory_xact_lock`` (no external extensions required):
- Serializes chain appends across concurrent transactions with
  ``pg_advisory_xact_lock``.
- Enforces strictly monotonic ``seq`` starting at ``1`` with no gaps.
- Enforces ``prev_hash`` equals ``GENESIS_AUDIT_PREV_HASH`` (64 ``'0'`` chars)
  for ``seq = 1`` and the immediately preceding event's ``event_hash`` for
  ``seq > 1``.
- Reconstructs the canonical UTF-8 JSON payload (lexicographically sorted keys,
  compact ``,`` / ``:`` separators, ``ensure_ascii=False`` semantics, UTC
  ``isoformat()`` timestamp) and verifies ``event_hash`` matches the SHA-256
  lowercase hex digest.
- Preserves Task 6B.1 append-only triggers blocking ``UPDATE``, ``DELETE``, and
  ``TRUNCATE``.
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0007_audit_hash_chain"
down_revision: Union[str, Sequence[str], None] = "0006_ledger_reconciliation"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create PostgreSQL canonical JSON serializer and audit hash-chain trigger."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_canonical_jsonb_text(val jsonb)
        RETURNS text
        LANGUAGE sql
        IMMUTABLE
        SET search_path = pg_catalog, public
        AS $$
        SELECT CASE
            WHEN val IS NULL THEN 'null'
            WHEN pg_catalog.jsonb_typeof(val) = 'object' THEN
                '{' || COALESCE(
                    (
                        SELECT pg_catalog.string_agg(
                            pg_catalog.to_json(k)::text
                            || ':'
                            || public.fn_canonical_jsonb_text(v),
                            ','
                            ORDER BY k COLLATE "C" ASC
                        )
                        FROM pg_catalog.jsonb_each(val) AS t(k, v)
                    ),
                    ''
                ) || '}'
            WHEN pg_catalog.jsonb_typeof(val) = 'array' THEN
                '[' || COALESCE(
                    (
                        SELECT pg_catalog.string_agg(
                            public.fn_canonical_jsonb_text(elem),
                            ','
                            ORDER BY ord
                        )
                        FROM pg_catalog.jsonb_array_elements(val) WITH ORDINALITY AS t(elem, ord)
                    ),
                    ''
                ) || ']'
            ELSE val::text
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION public.fn_audit_events_enforce_hash_chain()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_last_seq bigint;
            v_last_event_hash text;
            v_created_utc timestamp without time zone;
            v_created_at_iso text;
            v_payload jsonb;
            v_canonical_json text;
            v_expected_hash text;
        BEGIN
            -- Defer NULL checks on required columns to table NOT NULL constraints.
            IF NEW.seq IS NULL
               OR NEW.prev_hash IS NULL
               OR NEW.event_hash IS NULL
               OR NEW.event_type IS NULL
               OR NEW.outcome IS NULL
               OR NEW.actor_type IS NULL
               OR NEW.actor_id IS NULL
               OR NEW.details IS NULL
               OR NEW.created_at IS NULL THEN
                RETURN NEW;
            END IF;

            IF NEW.seq < 1 THEN
                RAISE EXCEPTION 'Audit hash-chain violation: seq must be >= 1, got %.',
                    NEW.seq;
            END IF;

            IF NEW.prev_hash::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Audit hash-chain violation: prev_hash must be a 64-character lowercase hex digest.';
            END IF;

            IF NEW.event_hash::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Audit hash-chain violation: event_hash must be a 64-character lowercase hex digest.';
            END IF;

            -- Serialize chain validation/appends across concurrent transactions.
            PERFORM pg_catalog.pg_advisory_xact_lock(
                pg_catalog.hashtextextended('finguard.audit_events.hash_chain', 0)
            );

            SELECT seq, event_hash::text
            INTO v_last_seq, v_last_event_hash
            FROM public.audit_events
            ORDER BY seq DESC
            LIMIT 1;

            IF v_last_seq IS NULL THEN
                IF NEW.seq <> 1 THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: first audit event must have seq = 1, got %.',
                        NEW.seq;
                END IF;
                IF NEW.prev_hash::text <> pg_catalog.repeat('0', 64) THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: first audit event must use genesis prev_hash.';
                END IF;
            ELSE
                IF NEW.seq <> v_last_seq + 1 THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: expected seq %, got %.',
                        v_last_seq + 1, NEW.seq;
                END IF;
                IF NEW.prev_hash::text <> v_last_event_hash THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: prev_hash does not match prior event_hash for seq %.',
                        v_last_seq;
                END IF;
            END IF;

            v_created_utc := NEW.created_at AT TIME ZONE 'UTC';
            IF pg_catalog.date_trunc('second', v_created_utc) = v_created_utc THEN
                v_created_at_iso := pg_catalog.to_char(
                    v_created_utc,
                    'YYYY-MM-DD"T"HH24:MI:SS"+00:00"'
                );
            ELSE
                v_created_at_iso := pg_catalog.to_char(
                    v_created_utc,
                    'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'
                );
            END IF;

            v_payload := pg_catalog.jsonb_build_object(
                'account_id', CASE WHEN NEW.account_id IS NULL THEN NULL ELSE NEW.account_id::text END,
                'actor_id', NEW.actor_id,
                'actor_type', NEW.actor_type,
                'attempt_id', CASE WHEN NEW.attempt_id IS NULL THEN NULL ELSE NEW.attempt_id::text END,
                'correlation_id', NEW.correlation_id,
                'created_at', v_created_at_iso,
                'details', NEW.details,
                'event_type', NEW.event_type,
                'outcome', NEW.outcome,
                'payment_id', CASE WHEN NEW.payment_id IS NULL THEN NULL ELSE NEW.payment_id::text END,
                'prev_hash', NEW.prev_hash::text,
                'seq', NEW.seq,
                'transaction_id', CASE WHEN NEW.transaction_id IS NULL THEN NULL ELSE NEW.transaction_id::text END
            );

            v_canonical_json := public.fn_canonical_jsonb_text(v_payload);
            v_expected_hash := pg_catalog.encode(
                pg_catalog.sha256(pg_catalog.convert_to(v_canonical_json, 'UTF8')),
                'hex'
            );

            IF NEW.event_hash::text <> v_expected_hash THEN
                RAISE EXCEPTION 'Audit hash-chain violation: event_hash does not match canonical SHA-256 payload digest.';
            END IF;

            RETURN NEW;
        END;
        $$;
        """
    )

    op.execute(
        """
        CREATE TRIGGER trg_audit_events_enforce_hash_chain
        BEFORE INSERT ON public.audit_events
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_audit_events_enforce_hash_chain();
        """
    )


def downgrade() -> None:
    """Remove only the audit hash-chain trigger and functions added by 0007."""
    if op.get_bind().dialect.name != "postgresql":
        return

    op.execute(
        "DROP TRIGGER IF EXISTS trg_audit_events_enforce_hash_chain ON public.audit_events;"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_audit_events_enforce_hash_chain();"
    )
    op.execute(
        "DROP FUNCTION IF EXISTS public.fn_canonical_jsonb_text(jsonb);"
    )
