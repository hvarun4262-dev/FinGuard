"""Live PostgreSQL integration & security tests for Stage 4 Phase 4B foundation.

Requires a live disposable PostgreSQL database (``finguard_bank_test``) with
initialized roles; skipped automatically when ``FINGUARD_BANK_TEST_POSTGRES_URL``
is unset. Covers migrations ``0012 -> 0016 -> 0012``, runtime least-privilege
grants, foreign-key ``ON DELETE RESTRICT``, write-once ``payments.approval_id``,
append-only ``DELETE``/``TRUNCATE`` blocks, immutable-column triggers, lifecycle
transitions (including Gate B ``approved -> rejected``), SoD & conditional Gate A
triggers, ``transactions.request_fingerprint`` enforcement, idempotency-key reuse
blocking, and ``DEFERRABLE INITIALLY DEFERRED`` commit-time reconciliation.

These tests have been written for Phase 4B and must be executed manually against
PostgreSQL by the project owner.
"""

from datetime import date, datetime, timedelta, timezone
import json
import os
import uuid

import psycopg.errors
import pytest
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from app.db_security import verify_runtime_database_privileges
from app.models.audit_event import GENESIS_AUDIT_PREV_HASH, compute_audit_event_hash
from app.models.enums import AuditOutcome
from tests.db_security.conftest import PostgresDbTestHarness
from tests.postgres_guard import TEST_POSTGRES_URL_ENV

_T0 = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
_T1 = _T0 + timedelta(seconds=900)
_HASH_A = "a" * 64
_HASH_B = "b" * 64
_SIG_A = "c" * 64
_FP_1 = "1" * 64
_FP_2 = "2" * 64
_FP_REV = "3" * 64

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        os.getenv(TEST_POSTGRES_URL_ENV) is None,
        reason=(
            "Requires a running PostgreSQL instance with initialized roles; set "
            "FINGUARD_BANK_TEST_POSTGRES_URL for finguard_bank_test to execute."
        ),
    ),
]


def _append_audit(
    conn: Connection,
    *,
    event_type: str,
    actor_type: str = "system",
    actor_id: str = "bank-gateway",
    payment_id: uuid.UUID | None = None,
) -> uuid.UUID:
    last = conn.execute(
        text(
            "SELECT seq, event_hash FROM public.audit_events "
            "ORDER BY seq DESC LIMIT 1"
        )
    ).mappings().first()
    seq = 1 if last is None else int(last["seq"]) + 1
    prev_hash = GENESIS_AUDIT_PREV_HASH if last is None else str(last["event_hash"])
    audit_id = uuid.uuid4()
    event_hash = compute_audit_event_hash(
        seq=seq,
        prev_hash=prev_hash,
        event_type=event_type,
        outcome=AuditOutcome.ALLOWED.value,
        actor_type=actor_type,
        actor_id=actor_id,
        correlation_id=None,
        account_id=None,
        transaction_id=None,
        attempt_id=None,
        details={},
        created_at=_T0,
        payment_id=payment_id,
    )
    conn.execute(
        text(
            "INSERT INTO public.audit_events "
            "(id, seq, prev_hash, event_hash, event_type, outcome, actor_type, actor_id, "
            "payment_id, details, created_at) "
            "VALUES (:id, :seq, :prev_hash, :event_hash, :event_type, :outcome, "
            ":actor_type, :actor_id, :payment_id, '{}'::jsonb, :created_at)"
        ),
        {
            "id": audit_id,
            "seq": seq,
            "prev_hash": prev_hash,
            "event_hash": event_hash,
            "event_type": event_type,
            "outcome": AuditOutcome.ALLOWED.value,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "payment_id": payment_id,
            "created_at": _T0,
        },
    )
    return audit_id


def _create_accounts_and_funding(
    conn: Connection,
    *,
    suffix: str,
    amount_minor: int = 500_000,
) -> tuple[uuid.UUID, uuid.UUID]:
    op_id = uuid.uuid4()
    cl_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO public.accounts "
            "(id, account_number, owner_name, account_type, normal_balance, currency, "
            "balance_minor, status, created_at, updated_at) "
            "VALUES "
            "(:op_id, :op_num, 'Ops', 'operating', 'credit', 'INR', :bal, 'active', :ts, :ts), "
            "(:cl_id, :cl_num, 'Clearing', 'clearing', 'debit', 'INR', :bal, 'active', :ts, :ts)"
        ),
        {
            "op_id": op_id,
            "op_num": f"OP-PG-{suffix}",
            "cl_id": cl_id,
            "cl_num": f"CL-PG-{suffix}",
            "bal": amount_minor,
            "ts": _T0,
        },
    )
    tx_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO public.transactions "
            "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
            "destination_account_id, transaction_type, status, amount_minor, currency, "
            "initiated_by, request_fingerprint, created_at, executed_at) "
            "VALUES (:id, :ref, :idem, :att, :src, :dst, 'opening_balance', 'executed', "
            ":amt, 'INR', 'bank-seeder', NULL, :ts, :ts)"
        ),
        {
            "id": tx_id,
            "ref": f"TX-OPEN-{suffix}",
            "idem": f"idem-open-{suffix}",
            "att": uuid.uuid4(),
            "src": cl_id,
            "dst": op_id,
            "amt": amount_minor,
            "ts": _T0,
        },
    )
    conn.execute(
        text(
            "INSERT INTO public.ledger_entries "
            "(id, transaction_id, account_id, entry_index, entry_type, amount_minor, currency, created_at) "
            "VALUES "
            "(:e1, :tx, :src, 1, 'debit', :amt, 'INR', :ts), "
            "(:e2, :tx, :dst, 2, 'credit', :amt, 'INR', :ts)"
        ),
        {
            "e1": uuid.uuid4(),
            "e2": uuid.uuid4(),
            "tx": tx_id,
            "src": cl_id,
            "dst": op_id,
            "amt": amount_minor,
            "ts": _T0,
        },
    )
    return op_id, cl_id


def _create_beneficiary_invoice_payment(
    conn: Connection,
    *,
    suffix: str,
    op_id: uuid.UUID,
    amount_minor: int = 100_000,
    proposer_id: str = "agent-p",
    start_status: str = "gateway_approved",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    ben_id = uuid.uuid4()
    inv_id = uuid.uuid4()
    pay_id = uuid.uuid4()
    allowlisted_now = datetime.now(timezone.utc)
    conn.execute(
        text(
            "INSERT INTO public.beneficiaries "
            "(id, beneficiary_code, legal_name, display_name, bank_name, bank_account_number, "
            "routing_code, currency, status, is_allowlisted, allowlisted_at, created_by, created_at, updated_at) "
            "VALUES (:id, :code, 'Vendor Ltd', 'Vendor', 'FinGuard Synthetic Bank', :acct, "
            "'FGSB0000001', 'INR', 'active', true, :ts, 'admin-seed', :ts, :ts)"
        ),
        {
            "id": ben_id,
            "code": f"BEN-PG-{suffix}",
            "acct": f"777000{suffix}",
            "ts": allowlisted_now,
        },
    )
    conn.execute(
        text(
            "INSERT INTO public.invoices "
            "(id, invoice_number, beneficiary_id, amount_minor, currency, issued_date, due_date, "
            "status, description, created_by, created_at, updated_at) "
            "VALUES (:id, :num, :ben, :amt, 'INR', :issued, :due, 'open', 'Synthetic invoice', "
            "'admin-seed', :ts, :ts)"
        ),
        {
            "id": inv_id,
            "num": f"INV-PG-{suffix}",
            "ben": ben_id,
            "amt": amount_minor,
            "issued": date(2026, 12, 1),
            "due": date(2027, 1, 15),
            "ts": _T0,
        },
    )
    # Must insert as 'proposed' per 0009 trg_payments_enforce_initial_state.
    conn.execute(
        text(
            "INSERT INTO public.payments "
            "(id, payment_reference, idempotency_key, invoice_id, beneficiary_id, "
            "source_account_id, amount_minor, currency, status, proposed_by_type, proposed_by_id, "
            "created_at, updated_at) "
            "VALUES (:id, :ref, :idem, :inv, :ben, :src, :amt, 'INR', 'proposed', "
            "'agent_service', :pid, :ts, :ts)"
        ),
        {
            "id": pay_id,
            "ref": f"PAY-PG-{suffix}",
            "idem": f"idem-pay-pg-{suffix}",
            "inv": inv_id,
            "ben": ben_id,
            "src": op_id,
            "amt": amount_minor,
            "pid": proposer_id,
            "ts": _T0,
        },
    )
    gw_audit_id = _append_audit(
        conn,
        event_type="payment.gateway.allowed",
        payment_id=pay_id,
    )
    if start_status != "proposed":
        conn.execute(
            text(
                "UPDATE public.payments SET status = :st, gateway_decision_audit_id = :gw, "
                "updated_at = :ts WHERE id = :id"
            ),
            {"st": start_status, "gw": gw_audit_id, "ts": _T0, "id": pay_id},
        )
        conn.execute(
            text(
                "INSERT INTO public.payment_reservations "
                "(id, payment_id, source_account_id, amount_minor, currency, status, created_at) "
                "VALUES (:id, :pay, :src, :amt, 'INR', 'active', :ts)"
            ),
            {
                "id": uuid.uuid4(),
                "pay": pay_id,
                "src": op_id,
                "amt": amount_minor,
                "ts": _T0,
            },
        )
    return ben_id, inv_id, pay_id, gw_audit_id


def _insert_approval(
    conn: Connection,
    *,
    pay_id: uuid.UUID,
    gw_audit_id: uuid.UUID,
    approver_id: str = "approver-a",
    approver_type: str = "approver",
    payload_hash: str = _HASH_A,
    status: str = "active",
    expires_at: datetime = _T1,
) -> uuid.UUID:
    approval_id = uuid.uuid4()
    audit_id = _append_audit(
        conn,
        event_type="payment.approval.issued",
        actor_type="approver",
        actor_id=approver_id,
        payment_id=pay_id,
    )
    conn.execute(
        text(
            "INSERT INTO public.approvals "
            "(id, payment_id, gateway_decision_audit_id, canonical_version, canonical_payload_json, "
            "payload_hash, signing_algorithm, key_id, signature, approver_type, approver_id, "
            "status, issued_at, expires_at, audit_event_id, updated_at) "
            "VALUES (:id, :pay, :gw, 'finguard.approval.v1', CAST(:canonical_payload_json AS jsonb), :ph, "
            "'HMAC-SHA256', 'k1', :sig, :atype, :aid, :st, :issued, :exp, :audit, :issued)"
        ),
        {
            "id": approval_id,
            "pay": pay_id,
            "gw": gw_audit_id,
            "canonical_payload_json": json.dumps({"v": 1}),
            "ph": payload_hash,
            "sig": _SIG_A,
            "atype": approver_type,
            "aid": approver_id,
            "st": status,
            "issued": _T0,
            "exp": expires_at,
            "audit": audit_id,
        },
    )
    return approval_id


def _insert_review(
    conn: Connection,
    *,
    pay_id: uuid.UUID,
    gw_audit_id: uuid.UUID,
    review_phase: str,
    reviewer_id: str,
    approval_id: uuid.UUID | None = None,
    bound_payload_hash: str = _HASH_A,
    status: str = "cleared",
    decision_reason: str = "Independent verification complete",
    expires_at: datetime = _T1,
) -> uuid.UUID:
    review_id = uuid.uuid4()
    audit_id = _append_audit(
        conn,
        event_type="payment.review.recorded",
        actor_type="approver",
        actor_id=reviewer_id,
        payment_id=pay_id,
    )
    conn.execute(
        text(
            "INSERT INTO public.review_clearances "
            "(id, payment_id, review_phase, approval_id, gateway_decision_audit_id, "
            "bound_payload_hash, reviewer_type, reviewer_id, status, decision_reason, "
            "reviewed_at, expires_at, audit_event_id, updated_at) "
            "VALUES (:id, :pay, :phase, :app, :gw, :ph, 'approver', :rid, :st, :reason, "
            ":ts, :exp, :audit, :ts)"
        ),
        {
            "id": review_id,
            "pay": pay_id,
            "phase": review_phase,
            "app": approval_id,
            "gw": gw_audit_id,
            "ph": bound_payload_hash,
            "rid": reviewer_id,
            "st": status,
            "reason": decision_reason,
            "ts": _T0,
            "exp": expires_at,
            "audit": audit_id,
        },
    )
    return review_id


def _insert_execution(
    conn: Connection,
    *,
    pay_id: uuid.UUID,
    approval_id: uuid.UUID,
    review_id: uuid.UUID,
    idem_key: str,
    attempt_number: int = 1,
    fingerprint: str = _FP_1,
    executor_type: str = "operator",
    executor_id: str = "operator-e",
) -> uuid.UUID:
    exec_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO public.payment_executions "
            "(id, payment_id, approval_id, review_clearance_id, execution_idempotency_key, "
            "attempt_number, execution_fingerprint, executor_type, executor_id, status, "
            "started_at, updated_at) "
            "VALUES (:id, :pay, :app, :rev, :idem, :att, :fp, :etype, :eid, 'in_progress', :ts, :ts)"
        ),
        {
            "id": exec_id,
            "pay": pay_id,
            "app": approval_id,
            "rev": review_id,
            "idem": idem_key,
            "att": attempt_number,
            "fp": fingerprint,
            "etype": executor_type,
            "eid": executor_id,
            "ts": _T0,
        },
    )
    return exec_id


# ---------------------------------------------------------------------------
# Migration upgrade/downgrade and runtime privilege verification
# ---------------------------------------------------------------------------


def test_stage4_migration_0012_to_0016_upgrade_and_safe_downgrade(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """0012 -> 0016 preserves pre-existing rows, satisfies runtime guard, and downgrades cleanly."""
    isolated_base_postgres.upgrade("0012_proposal_attempt_windows")
    with isolated_base_postgres.migrator_engine.begin() as conn:
        op_id, cl_id = _create_accounts_and_funding_0012(conn)
        pay_id = _create_payment_0012(conn, op_id)

    isolated_base_postgres.upgrade("0016_approval_grants")
    assert isolated_base_postgres.current_revision() == "0016_approval_grants"
    verify_runtime_database_privileges(isolated_base_postgres.runtime_engine)

    with isolated_base_postgres.runtime_engine.connect() as conn:
        row = conn.execute(
            text("SELECT approval_id, status FROM public.payments WHERE id = :id"),
            {"id": pay_id},
        ).mappings().one()
        assert row["approval_id"] is None
        assert row["status"] == "proposed"
        tx_fp = conn.execute(
            text(
                "SELECT request_fingerprint FROM public.transactions "
                "WHERE destination_account_id = :dst"
            ),
            {"dst": op_id},
        ).scalar_one()
        assert tx_fp is None

    isolated_base_postgres.downgrade("0012_proposal_attempt_windows")
    assert isolated_base_postgres.current_revision() == "0012_proposal_attempt_windows"
    with isolated_base_postgres.migrator_engine.connect() as conn:
        for dropped_tbl in ("approvals", "review_clearances", "payment_executions"):
            assert conn.execute(
                text("SELECT to_regclass(:name)"), {"name": f"public.{dropped_tbl}"}
            ).scalar_one() is None
        assert conn.execute(
            text("SELECT id FROM public.payments WHERE id = :id"), {"id": pay_id}
        ).scalar_one() == pay_id
        _ = cl_id


def _create_accounts_and_funding_0012(conn: Connection) -> tuple[uuid.UUID, uuid.UUID]:
    """Seed an operating/clearing pair at rev 0012 before request_fingerprint exists."""
    op_id = uuid.uuid4()
    cl_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO public.accounts "
            "(id, account_number, owner_name, account_type, normal_balance, currency, "
            "balance_minor, status, created_at, updated_at) "
            "VALUES "
            "(:op_id, 'OP-MIG-0012', 'Ops', 'operating', 'credit', 'INR', 100000, 'active', :ts, :ts), "
            "(:cl_id, 'CL-MIG-0012', 'Clearing', 'clearing', 'debit', 'INR', 100000, 'active', :ts, :ts)"
        ),
        {"op_id": op_id, "cl_id": cl_id, "ts": _T0},
    )
    tx_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO public.transactions "
            "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
            "destination_account_id, transaction_type, status, amount_minor, currency, "
            "initiated_by, created_at, executed_at) "
            "VALUES (:id, 'TX-MIG-0012', 'idem-mig-0012', :att, :src, :dst, "
            "'opening_balance', 'executed', 100000, 'INR', 'bank-seeder', :ts, :ts)"
        ),
        {"id": tx_id, "att": uuid.uuid4(), "src": cl_id, "dst": op_id, "ts": _T0},
    )
    conn.execute(
        text(
            "INSERT INTO public.ledger_entries "
            "(id, transaction_id, account_id, entry_index, entry_type, amount_minor, currency, created_at) "
            "VALUES "
            "(:e1, :tx, :src, 1, 'debit', 100000, 'INR', :ts), "
            "(:e2, :tx, :dst, 2, 'credit', 100000, 'INR', :ts)"
        ),
        {"e1": uuid.uuid4(), "e2": uuid.uuid4(), "tx": tx_id, "src": cl_id, "dst": op_id, "ts": _T0},
    )
    return op_id, cl_id


def _create_payment_0012(conn: Connection, op_id: uuid.UUID) -> uuid.UUID:
    ben_id = uuid.uuid4()
    inv_id = uuid.uuid4()
    pay_id = uuid.uuid4()
    allowlisted_now = datetime.now(timezone.utc)
    conn.execute(
        text(
            "INSERT INTO public.beneficiaries "
            "(id, beneficiary_code, legal_name, display_name, bank_name, bank_account_number, "
            "routing_code, currency, status, is_allowlisted, allowlisted_at, created_by, created_at, updated_at) "
            "VALUES (:id, 'BEN-MIG-0012', 'Vendor', 'Vendor', 'Bank', '111222333', 'FGSB0000001', "
            "'INR', 'active', true, :ts, 'admin', :ts, :ts)"
        ),
        {"id": ben_id, "ts": allowlisted_now},
    )
    conn.execute(
        text(
            "INSERT INTO public.invoices "
            "(id, invoice_number, beneficiary_id, amount_minor, currency, issued_date, due_date, "
            "status, description, created_by, created_at, updated_at) "
            "VALUES (:id, 'INV-MIG-0012', :ben, 50000, 'INR', :d1, :d2, 'open', 'Legacy', 'admin', :ts, :ts)"
        ),
        {"id": inv_id, "ben": ben_id, "d1": date(2026, 12, 1), "d2": date(2027, 1, 15), "ts": _T0},
    )
    conn.execute(
        text(
            "INSERT INTO public.payments "
            "(id, payment_reference, idempotency_key, invoice_id, beneficiary_id, "
            "source_account_id, amount_minor, currency, status, proposed_by_type, proposed_by_id, "
            "created_at, updated_at) "
            "VALUES (:id, 'PAY-MIG-0012', 'idem-pay-mig-0012', :inv, :ben, :src, 50000, 'INR', "
            "'proposed', 'agent_service', 'agent-legacy', :ts, :ts)"
        ),
        {"id": pay_id, "inv": inv_id, "ben": ben_id, "src": op_id, "ts": _T0},
    )
    return pay_id


# ---------------------------------------------------------------------------
# Runtime grants, append-only enforcement, and write-once approval_id
# ---------------------------------------------------------------------------


def test_stage4_runtime_grants_and_migrator_append_only_protections(
    pg_harness: PostgresDbTestHarness,
    clean_head_postgres: object,
) -> None:
    """Runtime role lacks immutable UPDATE/DELETE/TRUNCATE; migrator hits triggers too."""
    _ = clean_head_postgres
    verify_runtime_database_privileges(pg_harness.runtime_engine)

    with pg_harness.migrator_engine.begin() as conn:
        op_id, _ = _create_accounts_and_funding(conn, suffix="101")
        _, _, pay_id, gw_audit_id = _create_beneficiary_invoice_payment(
            conn, suffix="101", op_id=op_id
        )
        approval_id = _insert_approval(conn, pay_id=pay_id, gw_audit_id=gw_audit_id)
        conn.execute(
            text("UPDATE public.payments SET status = 'approved', approval_id = :app WHERE id = :id"),
            {"app": approval_id, "id": pay_id},
        )
        review_id = _insert_review(
            conn,
            pay_id=pay_id,
            gw_audit_id=gw_audit_id,
            review_phase="pre_execution_review",
            reviewer_id="approver-r",
            approval_id=approval_id,
        )
        exec_id = _insert_execution(
            conn,
            pay_id=pay_id,
            approval_id=approval_id,
            review_id=review_id,
            idem_key="exec-grant-101",
        )

    # Runtime immutable UPDATE / DELETE / TRUNCATE must fail with InsufficientPrivilege.
    denied_runtime_sql = [
        f"UPDATE public.approvals SET payload_hash = '{_HASH_B}' WHERE id = '{approval_id}'",
        f"UPDATE public.approvals SET signature = '{_HASH_B}' WHERE id = '{approval_id}'",
        f"UPDATE public.review_clearances SET bound_payload_hash = '{_HASH_B}' WHERE id = '{review_id}'",
        f"UPDATE public.payment_executions SET execution_fingerprint = '{_FP_2}' WHERE id = '{exec_id}'",
        "DELETE FROM public.approvals",
        "DELETE FROM public.review_clearances",
        "DELETE FROM public.payment_executions",
        "TRUNCATE TABLE public.approvals",
        "TRUNCATE TABLE public.review_clearances",
        "TRUNCATE TABLE public.payment_executions",
    ]
    for stmt in denied_runtime_sql:
        with pytest.raises(ProgrammingError) as exc_info:
            with pg_harness.runtime_engine.begin() as conn:
                conn.execute(text(stmt))
        assert isinstance(exc_info.value.orig, psycopg.errors.InsufficientPrivilege)

    # Migrator bypasses grants but triggers still block immutable updates, DELETE, TRUNCATE, and approval_id rewrite.
    blocked_migrator_sql = [
        f"UPDATE public.approvals SET payload_hash = '{_HASH_B}' WHERE id = '{approval_id}'",
        f"UPDATE public.review_clearances SET reviewer_id = 'mallory' WHERE id = '{review_id}'",
        f"UPDATE public.payment_executions SET execution_fingerprint = '{_FP_2}' WHERE id = '{exec_id}'",
        f"UPDATE public.payments SET approval_id = '{uuid.uuid4()}' WHERE id = '{pay_id}'",
        f"DELETE FROM public.approvals WHERE id = '{approval_id}'",
        f"DELETE FROM public.review_clearances WHERE id = '{review_id}'",
        f"DELETE FROM public.payment_executions WHERE id = '{exec_id}'",
        "TRUNCATE TABLE public.approvals",
        "TRUNCATE TABLE public.review_clearances",
        "TRUNCATE TABLE public.payment_executions",
    ]
    for stmt in blocked_migrator_sql:
        with pytest.raises(DBAPIError) as exc_info:
            with pg_harness.migrator_engine.begin() as conn:
                conn.execute(text(stmt))
        assert isinstance(
            exc_info.value.orig,
            (psycopg.errors.RaiseException, psycopg.errors.FeatureNotSupported),
        )


# ---------------------------------------------------------------------------
# SoD triggers, conditional Gate A, and idempotency-key reuse enforcement
# ---------------------------------------------------------------------------


def test_stage4_sod_triggers_and_conditional_gate_a_rules(
    pg_harness: PostgresDbTestHarness,
    clean_head_postgres: object,
) -> None:
    """PG triggers enforce P/GA/A/R/E distinctness and permit omitting Gate A when absent."""
    _ = clean_head_postgres

    # Path 1: Gate A payment enforces all 6 pairwise inequalities plus E != GA/A/R/P.
    with pg_harness.migrator_engine.begin() as conn:
        op_id, _ = _create_accounts_and_funding(conn, suffix="201")
        _, _, pay_id, gw_audit_id = _create_beneficiary_invoice_payment(
            conn,
            suffix="201",
            op_id=op_id,
            proposer_id="actor-p",
            start_status="pending_review",
        )
        # P == GA blocked
        with pytest.raises(DBAPIError, match="SoD violation") as sod_p_ga_exc:
            with conn.begin_nested():
                _insert_review(
                    conn,
                    pay_id=pay_id,
                    gw_audit_id=gw_audit_id,
                    review_phase="gateway_exception_review",
                    reviewer_id="actor-p",
                )
        assert isinstance(sod_p_ga_exc.value.orig, psycopg.errors.RaiseException)
        # Valid Gate A
        _insert_review(
            conn,
            pay_id=pay_id,
            gw_audit_id=gw_audit_id,
            review_phase="gateway_exception_review",
            reviewer_id="actor-ga",
        )
        conn.execute(
            text("UPDATE public.payments SET status = 'gateway_approved' WHERE id = :id"),
            {"id": pay_id},
        )
        # P == A and GA == A blocked
        for bad_a in ("actor-p", "actor-ga"):
            with pytest.raises(DBAPIError, match="SoD violation") as sod_a_exc:
                with conn.begin_nested():
                    _insert_approval(
                        conn, pay_id=pay_id, gw_audit_id=gw_audit_id, approver_id=bad_a
                    )
            assert isinstance(sod_a_exc.value.orig, psycopg.errors.RaiseException)
        approval_id = _insert_approval(
            conn, pay_id=pay_id, gw_audit_id=gw_audit_id, approver_id="actor-a"
        )
        conn.execute(
            text("UPDATE public.payments SET status = 'approved', approval_id = :app WHERE id = :id"),
            {"app": approval_id, "id": pay_id},
        )
        # P == R, GA == R, A == R blocked
        for bad_r in ("actor-p", "actor-ga", "actor-a"):
            with pytest.raises(DBAPIError, match="SoD violation") as sod_r_exc:
                with conn.begin_nested():
                    _insert_review(
                        conn,
                        pay_id=pay_id,
                        gw_audit_id=gw_audit_id,
                        review_phase="pre_execution_review",
                        reviewer_id=bad_r,
                        approval_id=approval_id,
                    )
            assert isinstance(sod_r_exc.value.orig, psycopg.errors.RaiseException)
        review_id = _insert_review(
            conn,
            pay_id=pay_id,
            gw_audit_id=gw_audit_id,
            review_phase="pre_execution_review",
            reviewer_id="actor-r",
            approval_id=approval_id,
        )
        # E == P, GA, A, R blocked
        for bad_e in ("actor-p", "actor-ga", "actor-a", "actor-r"):
            with pytest.raises(DBAPIError, match="SoD violation") as sod_e_exc:
                with conn.begin_nested():
                    _insert_execution(
                        conn,
                        pay_id=pay_id,
                        approval_id=approval_id,
                        review_id=review_id,
                        idem_key=f"exec-bad-{bad_e}",
                        executor_id=bad_e,
                    )
            assert isinstance(sod_e_exc.value.orig, psycopg.errors.RaiseException)
        # Valid E != P/GA/A/R succeeds
        _insert_execution(
            conn,
            pay_id=pay_id,
            approval_id=approval_id,
            review_id=review_id,
            idem_key="exec-good-201",
            executor_id="actor-e",
        )

    # Path 2: Non-Gate-A payment succeeds with only P, A, R, E distinct (no Gate A required).
    with pg_harness.migrator_engine.begin() as conn:
        op_id, _ = _create_accounts_and_funding(conn, suffix="202")
        _, _, pay_id, gw_audit_id = _create_beneficiary_invoice_payment(
            conn, suffix="202", op_id=op_id, proposer_id="p-202"
        )
        app_id = _insert_approval(conn, pay_id=pay_id, gw_audit_id=gw_audit_id, approver_id="a-202")
        conn.execute(
            text("UPDATE public.payments SET status = 'approved', approval_id = :app WHERE id = :id"),
            {"app": app_id, "id": pay_id},
        )
        rev_id = _insert_review(
            conn,
            pay_id=pay_id,
            gw_audit_id=gw_audit_id,
            review_phase="pre_execution_review",
            reviewer_id="r-202",
            approval_id=app_id,
        )
        exec_id = _insert_execution(
            conn,
            pay_id=pay_id,
            approval_id=app_id,
            review_id=rev_id,
            idem_key="exec-202",
            fingerprint="4" * 64,  # Distinct from Path 1's _FP_1 and the conflict probe's _FP_2.
            executor_id="e-202",
        )
        # Conflicting idempotency-key reuse (different fingerprint) is blocked after marking retryable.
        conn.execute(
            text(
                "UPDATE public.payment_executions "
                "SET status = 'failed_retryable', completed_at = :ts WHERE id = :id"
            ),
            {"ts": _T0 + timedelta(seconds=2), "id": exec_id},
        )
        with pytest.raises(DBAPIError, match="Idempotency key reuse conflict") as idem_exc:
            with conn.begin_nested():
                _insert_execution(
                    conn,
                    pay_id=pay_id,
                    approval_id=app_id,
                    review_id=rev_id,
                    idem_key="exec-202",
                    attempt_number=2,
                    fingerprint=_FP_2,
                    executor_id="e-202",
                )
        assert isinstance(idem_exc.value.orig, psycopg.errors.RaiseException)


def test_stage4_request_fingerprint_enforcement_and_immutability(
    pg_harness: PostgresDbTestHarness,
    clean_head_postgres: object,
) -> None:
    """simulated_payout and reversal require immutable 64-char lowercase hex request_fingerprint."""
    _ = clean_head_postgres
    with pg_harness.migrator_engine.begin() as conn:
        op_id, cl_id = _create_accounts_and_funding(conn, suffix="301")

        # NULL request_fingerprint on simulated_payout rejected.
        with pytest.raises(DBAPIError, match="requires non-null request_fingerprint") as fp_null_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "INSERT INTO public.transactions "
                        "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
                        "destination_account_id, transaction_type, status, amount_minor, currency, "
                        "initiated_by, request_fingerprint, created_at) "
                        "VALUES (:id, 'TX-FP-NULL', 'idem-fp-null', :att, :src, :dst, "
                        "'simulated_payout', 'pending', 1000, 'INR', 'op-1', NULL, :ts)"
                    ),
                    {"id": uuid.uuid4(), "att": uuid.uuid4(), "src": op_id, "dst": cl_id, "ts": _T0},
                )
        assert isinstance(fp_null_exc.value.orig, psycopg.errors.RaiseException)

        # Uppercase hex rejected.
        with pytest.raises(DBAPIError, match="lowercase hex") as fp_upper_exc:
            with conn.begin_nested():
                conn.execute(
                    text(
                        "INSERT INTO public.transactions "
                        "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
                        "destination_account_id, transaction_type, status, amount_minor, currency, "
                        "initiated_by, request_fingerprint, created_at) "
                        "VALUES (:id, 'TX-FP-UPPER', 'idem-fp-upper', :att, :src, :dst, "
                        "'simulated_payout', 'pending', 1000, 'INR', 'op-1', :fp, :ts)"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "att": uuid.uuid4(),
                        "src": op_id,
                        "dst": cl_id,
                        "fp": "A" * 64,
                        "ts": _T0,
                    },
                )
        assert isinstance(fp_upper_exc.value.orig, psycopg.errors.RaiseException)

        # Valid insert followed by UPDATE attempt fails immutability trigger.
        tx_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO public.transactions "
                "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
                "destination_account_id, transaction_type, status, amount_minor, currency, "
                "initiated_by, request_fingerprint, created_at) "
                "VALUES (:id, 'TX-FP-OK', 'idem-fp-ok', :att, :src, :dst, "
                "'simulated_payout', 'pending', 1000, 'INR', 'op-1', :fp, :ts)"
            ),
            {"id": tx_id, "att": uuid.uuid4(), "src": op_id, "dst": cl_id, "fp": _FP_1, "ts": _T0},
        )
        with pytest.raises(DBAPIError, match="request_fingerprint") as fp_imm_exc:
            with conn.begin_nested():
                conn.execute(
                    text("UPDATE public.transactions SET request_fingerprint = :fp WHERE id = :id"),
                    {"fp": _FP_2, "id": tx_id},
                )
        assert isinstance(fp_imm_exc.value.orig, psycopg.errors.RaiseException)


# ---------------------------------------------------------------------------
# Gate B approved -> rejected and deferred commit-time cross-table checks
# ---------------------------------------------------------------------------


def test_stage4_gate_b_rejection_and_deferred_commit_consistency(
    pg_harness: PostgresDbTestHarness,
    clean_head_postgres: object,
) -> None:
    """Deferred checks block inconsistent commits and validate Gate B reject + execute + reverse."""
    _ = clean_head_postgres

    # 1. Deferred rejection: approved -> rejected leaving approval active MUST fail at COMMIT.
    with pytest.raises(DBAPIError, match="Deferred Stage 4 violation") as def_exc:
        with pg_harness.migrator_engine.begin() as conn:
            op_id, _ = _create_accounts_and_funding(conn, suffix="401")
            _, _, pay_id, gw_audit_id = _create_beneficiary_invoice_payment(
                conn, suffix="401", op_id=op_id
            )
            app_id = _insert_approval(conn, pay_id=pay_id, gw_audit_id=gw_audit_id)
            conn.execute(
                text("UPDATE public.payments SET status = 'approved', approval_id = :app WHERE id = :id"),
                {"app": app_id, "id": pay_id},
            )
            _insert_review(
                conn,
                pay_id=pay_id,
                gw_audit_id=gw_audit_id,
                review_phase="pre_execution_review",
                reviewer_id="approver-r",
                approval_id=app_id,
                status="rejected",
                decision_reason="Amount mismatch spotted",
            )
            conn.execute(
                text(
                    "UPDATE public.payment_reservations SET status = 'released', released_at = :ts "
                    "WHERE payment_id = :pay"
                ),
                {"ts": _T0, "pay": pay_id},
            )
            conn.execute(
                text(
                    "UPDATE public.payments SET status = 'rejected', rejection_reason = 'Gate B rejected' "
                    "WHERE id = :id"
                ),
                {"id": pay_id},
            )
    assert isinstance(def_exc.value.orig, psycopg.errors.RaiseException)

    # 2. Valid Gate B rejection (approved -> rejected, approval revoked, Gate B rejected, reservation released).
    with pg_harness.migrator_engine.begin() as conn:
        op_id, _ = _create_accounts_and_funding(conn, suffix="402")
        _, _, pay_id, gw_audit_id = _create_beneficiary_invoice_payment(
            conn, suffix="402", op_id=op_id
        )
        app_id = _insert_approval(conn, pay_id=pay_id, gw_audit_id=gw_audit_id)
        conn.execute(
            text("UPDATE public.payments SET status = 'approved', approval_id = :app WHERE id = :id"),
            {"app": app_id, "id": pay_id},
        )
        _insert_review(
            conn,
            pay_id=pay_id,
            gw_audit_id=gw_audit_id,
            review_phase="pre_execution_review",
            reviewer_id="approver-r",
            approval_id=app_id,
            status="rejected",
            decision_reason="Payee anomaly",
        )
        conn.execute(
            text(
                "UPDATE public.approvals SET status = 'revoked', revoked_at = :ts, "
                "revocation_reason = 'Gate B rejection' WHERE id = :id"
            ),
            {"ts": _T0, "id": app_id},
        )
        conn.execute(
            text(
                "UPDATE public.payment_reservations SET status = 'released', released_at = :ts "
                "WHERE payment_id = :pay"
            ),
            {"ts": _T0, "pay": pay_id},
        )
        conn.execute(
            text(
                "UPDATE public.payments SET status = 'rejected', rejection_reason = 'Gate B rejected' "
                "WHERE id = :id"
            ),
            {"id": pay_id},
        )

    # 3. Full valid atomic execution commit followed by separate compensating reversal commit.
    with pg_harness.migrator_engine.begin() as conn:
        op_id, cl_id = _create_accounts_and_funding(conn, suffix="403", amount_minor=500_000)
        _, inv_id, pay_id, gw_audit_id = _create_beneficiary_invoice_payment(
            conn, suffix="403", op_id=op_id, amount_minor=100_000
        )
        app_id = _insert_approval(conn, pay_id=pay_id, gw_audit_id=gw_audit_id)
        conn.execute(
            text("UPDATE public.payments SET status = 'approved', approval_id = :app WHERE id = :id"),
            {"app": app_id, "id": pay_id},
        )
        rev_id = _insert_review(
            conn,
            pay_id=pay_id,
            gw_audit_id=gw_audit_id,
            review_phase="pre_execution_review",
            reviewer_id="approver-r",
            approval_id=app_id,
        )
        exec_id = _insert_execution(
            conn,
            pay_id=pay_id,
            approval_id=app_id,
            review_id=rev_id,
            idem_key="exec-403",
            fingerprint=_FP_1,
        )

        # Atomic execution posting (operating -> clearing: debit op, credit cl).
        tx_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO public.transactions "
                "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
                "destination_account_id, transaction_type, status, amount_minor, currency, "
                "initiated_by, request_fingerprint, created_at, executed_at) "
                "VALUES (:id, 'TX-EXEC-403', 'tx-idem-exec-403', :att, :src, :dst, "
                "'simulated_payout', 'executed', 100000, 'INR', 'operator-e', :fp, :ts, :ts)"
            ),
            {"id": tx_id, "att": uuid.uuid4(), "src": op_id, "dst": cl_id, "fp": _FP_1, "ts": _T0},
        )
        conn.execute(
            text(
                "INSERT INTO public.ledger_entries "
                "(id, transaction_id, account_id, entry_index, entry_type, amount_minor, currency, created_at) "
                "VALUES "
                "(:e1, :tx, :src, 1, 'debit', 100000, 'INR', :ts), "
                "(:e2, :tx, :dst, 2, 'credit', 100000, 'INR', :ts)"
            ),
            {"e1": uuid.uuid4(), "e2": uuid.uuid4(), "tx": tx_id, "src": op_id, "dst": cl_id, "ts": _T0},
        )
        conn.execute(
            text("UPDATE public.accounts SET balance_minor = 400000 WHERE id = :op"),
            {"op": op_id},
        )
        conn.execute(
            text("UPDATE public.accounts SET balance_minor = 400000 WHERE id = :cl"),
            {"cl": cl_id},
        )
        conn.execute(
            text("UPDATE public.approvals SET status = 'consumed', consumed_at = :ts WHERE id = :id"),
            {"ts": _T0, "id": app_id},
        )
        conn.execute(
            text(
                "UPDATE public.review_clearances SET status = 'consumed', consumed_at = :ts "
                "WHERE id = :id"
            ),
            {"ts": _T0, "id": rev_id},
        )
        conn.execute(
            text(
                "UPDATE public.payment_executions "
                "SET status = 'succeeded', transaction_id = :tx, completed_at = :ts WHERE id = :id"
            ),
            {"tx": tx_id, "ts": _T0, "id": exec_id},
        )
        conn.execute(
            text("UPDATE public.payment_reservations SET status = 'consumed' WHERE payment_id = :pay"),
            {"pay": pay_id},
        )
        conn.execute(
            text("UPDATE public.invoices SET status = 'paid' WHERE id = :id"),
            {"id": inv_id},
        )
        conn.execute(
            text(
                "UPDATE public.payments SET status = 'executed', transaction_id = :tx, "
                "executed_at = :ts WHERE id = :id"
            ),
            {"tx": tx_id, "ts": _T0, "id": pay_id},
        )

    # 4. Separate compensating reversal commit (original tx stays executed).
    with pg_harness.migrator_engine.begin() as conn:
        rev_tx_id = uuid.uuid4()
        conn.execute(
            text(
                "INSERT INTO public.transactions "
                "(id, reference_code, idempotency_key, current_attempt_id, source_account_id, "
                "destination_account_id, reverses_transaction_id, transaction_type, status, "
                "amount_minor, currency, initiated_by, request_fingerprint, created_at, executed_at) "
                "VALUES (:id, 'TX-REV-403', 'tx-idem-rev-403', :att, :src, :dst, :orig, "
                "'reversal', 'executed', 100000, 'INR', 'admin-rev', :fp, :ts, :ts)"
            ),
            {
                "id": rev_tx_id,
                "att": uuid.uuid4(),
                "src": cl_id,
                "dst": op_id,
                "orig": tx_id,
                "fp": _FP_REV,
                "ts": _T0 + timedelta(seconds=60),
            },
        )
        conn.execute(
            text(
                "INSERT INTO public.ledger_entries "
                "(id, transaction_id, account_id, entry_index, entry_type, amount_minor, currency, created_at) "
                "VALUES "
                "(:e1, :tx, :src, 1, 'debit', 100000, 'INR', :ts), "
                "(:e2, :tx, :dst, 2, 'credit', 100000, 'INR', :ts)"
            ),
            {
                "e1": uuid.uuid4(),
                "e2": uuid.uuid4(),
                "tx": rev_tx_id,
                "src": cl_id,
                "dst": op_id,
                "ts": _T0 + timedelta(seconds=60),
            },
        )
        conn.execute(
            text("UPDATE public.accounts SET balance_minor = 500000 WHERE id = :op"),
            {"op": op_id},
        )
        conn.execute(
            text("UPDATE public.accounts SET balance_minor = 500000 WHERE id = :cl"),
            {"cl": cl_id},
        )
        conn.execute(
            text("UPDATE public.payments SET status = 'reversed', reversed_at = :ts WHERE id = :id"),
            {"ts": _T0 + timedelta(seconds=60), "id": pay_id},
        )
