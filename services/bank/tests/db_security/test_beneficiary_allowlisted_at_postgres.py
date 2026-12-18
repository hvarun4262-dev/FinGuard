"""Live PostgreSQL tests for Stage 3 Task 3B: beneficiaries.allowlisted_at.

Targets the disposable ``finguard_bank_test`` database exclusively via
``tests/postgres_guard.py`` and verifies:
- Migration ``0010_beneficiary_allowlisted_at`` backfill, upgrade, and downgrade.
- Runtime privilege verification passes with updated column grants on ``beneficiaries``.
- Service-layer lifecycle preserves/resets/clears ``allowlisted_at`` on PostgreSQL.
- PostgreSQL triggers and column privileges block direct SQL tampering.
"""

from datetime import timedelta
import os
import uuid

import psycopg.errors
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.auth import PrincipalType
from app.clock import utc_now
from app.db import create_session_factory
from app.db_security import verify_runtime_database_privileges
from app.exceptions import InvalidStateTransitionError
from app.models.enums import BeneficiaryStatus
from app.schemas.beneficiary import BeneficiaryCreate, BeneficiaryUpdate
from app.schemas.common import ActorContext
from app.services.beneficiary_service import BeneficiaryService
from tests.db_security.conftest import PostgresDbTestHarness
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

_MISSING_PG_ENV = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)
_PG_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
)

ADMIN_ACTOR = ActorContext(
    actor_id="admin-root",
    actor_type=PrincipalType.ADMIN,
)

_EXPECTED_0010_TRIGGERS = {
    "trg_beneficiaries_insert_allowlisted_at",
    "trg_beneficiaries_update_lifecycle",
}
_EXPECTED_0010_FUNCTIONS = {
    "enforce_beneficiary_insert_allowlisted_at",
    "enforce_beneficiary_update_lifecycle",
}


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_migration_0010_backfill_and_downgrade_postgres(
    isolated_base_postgres: PostgresDbTestHarness,
) -> None:
    """Upgrading 0009 -> 0010 backfills allowlisted_at; downgrade removes column and triggers."""
    harness = isolated_base_postgres
    harness.upgrade("0009_stage2_security_hardening")

    with harness.migrator_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO beneficiaries ("
                "id, beneficiary_code, legal_name, display_name, bank_name, "
                "bank_account_number, routing_code, currency, status, is_allowlisted, "
                "created_by, created_at, updated_at"
                ") VALUES "
                "(:id_true, 'BEN-PG-BF-1', 'Alpha Co', 'Alpha', 'SimBank', '9001', 'SBIN0001', 'INR', 'active', true, 'admin-root', '2026-01-10T09:00:00Z', '2026-01-10T09:00:00Z'), "
                "(:id_false, 'BEN-PG-BF-2', 'Beta Co', 'Beta', 'SimBank', '9002', 'SBIN0001', 'INR', 'active', false, 'admin-root', '2026-01-11T10:00:00Z', '2026-01-11T10:00:00Z')"
            ),
            {"id_true": str(uuid.uuid4()), "id_false": str(uuid.uuid4())},
        )

    harness.upgrade("0010_beneficiary_allowlisted_at")

    with harness.migrator_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT beneficiary_code, allowlisted_at, created_at "
                "FROM beneficiaries "
                "WHERE beneficiary_code IN ('BEN-PG-BF-1', 'BEN-PG-BF-2') "
                "ORDER BY beneficiary_code"
            )
        ).all()
        triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid = 'public.beneficiaries'::regclass"
                )
            ).scalars().all()
        )
        functions = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(_EXPECTED_0010_FUNCTIONS)},
            ).scalars().all()
        )

    assert len(rows) == 2
    assert rows[0][0] == "BEN-PG-BF-1"
    assert rows[0][1] == rows[0][2]
    assert rows[1][0] == "BEN-PG-BF-2"
    assert rows[1][1] is None
    assert _EXPECTED_0010_TRIGGERS.issubset(triggers)
    assert functions == _EXPECTED_0010_FUNCTIONS

    # verify_runtime_database_privileges expects a SQLAlchemy Engine and raises on failure.
    verify_runtime_database_privileges(harness.runtime_engine)

    harness.downgrade("0009_stage2_security_hardening")
    with harness.migrator_engine.connect() as conn:
        col_exists = conn.execute(
            text(
                "SELECT EXISTS ("
                "SELECT 1 FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = 'beneficiaries' "
                "AND column_name = 'allowlisted_at'"
                ")"
            )
        ).scalar_one()
        remaining_triggers = set(
            conn.execute(
                text(
                    "SELECT tgname FROM pg_trigger "
                    "WHERE NOT tgisinternal "
                    "AND tgrelid = 'public.beneficiaries'::regclass "
                    "AND tgname = ANY(:names)"
                ),
                {"names": list(_EXPECTED_0010_TRIGGERS)},
            ).scalars().all()
        )
        remaining_functions = set(
            conn.execute(
                text(
                    "SELECT proname FROM pg_proc "
                    "WHERE pronamespace = 'public'::regnamespace "
                    "AND proname = ANY(:names)"
                ),
                {"names": list(_EXPECTED_0010_FUNCTIONS)},
            ).scalars().all()
        )
        beneficiary_update_cols = set(
            conn.execute(
                text(
                    "SELECT column_name FROM information_schema.column_privileges "
                    "WHERE grantee = 'finguard_bank_runtime' "
                    "AND table_schema = 'public' "
                    "AND table_name = 'beneficiaries' "
                    "AND privilege_type = 'UPDATE'"
                )
            ).scalars().all()
        )

    assert col_exists is False
    assert remaining_triggers == set()
    assert remaining_functions == set()
    assert beneficiary_update_cols == {"status", "is_allowlisted", "updated_at"}


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_beneficiary_lifecycle_and_trigger_tampering_blocked_postgres(
    migrated_head_postgres: IsolatedPostgresTestUrls,
    pg_harness: PostgresDbTestHarness,
) -> None:
    """Verify service lifecycle and PostgreSQL rejection of direct timestamp/field tampering."""
    assert migrated_head_postgres.runtime_url is not None
    runtime_engine = pg_harness.runtime_engine
    migrator_engine = pg_harness.migrator_engine
    verify_runtime_database_privileges(runtime_engine)

    session_factory = create_session_factory(runtime_engine)
    tag = uuid.uuid4().hex[:8].upper()

    with session_factory() as db:
        created = BeneficiaryService.create_beneficiary(
            db,
            BeneficiaryCreate(
                beneficiary_code=f"BEN-PGLC1-{tag}",
                legal_name="PG Vendor Pvt Ltd",
                display_name="PG Vendor",
                bank_name="SimBank",
                bank_account_number=f"778801{tag}",
                routing_code="SBIN0001234",
                is_allowlisted=True,
            ),
            ADMIN_ACTOR,
        )
        original_ts = created.allowlisted_at
        assert original_ts is not None

        # Suspension and reactivation preserve allowlisted_at on PostgreSQL.
        suspended = BeneficiaryService.update_beneficiary(
            db,
            created.id,
            BeneficiaryUpdate(status=BeneficiaryStatus.SUSPENDED),
            ADMIN_ACTOR,
        )
        assert suspended.allowlisted_at == original_ts

        reactivated = BeneficiaryService.update_beneficiary(
            db,
            created.id,
            BeneficiaryUpdate(status=BeneficiaryStatus.ACTIVE),
            ADMIN_ACTOR,
        )
        assert reactivated.allowlisted_at == original_ts

        # Unallowlisting clears and re-allowlisting resets allowlisted_at.
        unallowlisted = BeneficiaryService.update_beneficiary(
            db,
            created.id,
            BeneficiaryUpdate(is_allowlisted=False),
            ADMIN_ACTOR,
        )
        assert unallowlisted.allowlisted_at is None

        reallowlisted = BeneficiaryService.update_beneficiary(
            db,
            created.id,
            BeneficiaryUpdate(is_allowlisted=True),
            ADMIN_ACTOR,
        )
        assert reallowlisted.allowlisted_at is not None
        assert reallowlisted.allowlisted_at >= original_ts

        # False -> True allowlisting on a previously unallowlisted beneficiary initializes timestamp.
        flipped = BeneficiaryService.create_beneficiary(
            db,
            BeneficiaryCreate(
                beneficiary_code=f"BEN-PGFL-{tag}",
                legal_name="PG Flipped Vendor Pvt Ltd",
                display_name="PG Flipped Vendor",
                bank_name="SimBank",
                bank_account_number=f"778802{tag}",
                routing_code="SBIN0001234",
                is_allowlisted=False,
            ),
            ADMIN_ACTOR,
        )
        assert flipped.allowlisted_at is None
        flipped_allow = BeneficiaryService.update_beneficiary(
            db,
            flipped.id,
            BeneficiaryUpdate(is_allowlisted=True),
            ADMIN_ACTOR,
        )
        assert flipped_allow.allowlisted_at is not None

        # Archiving preserves allowlisted_at and transitions to terminal state.
        archived = BeneficiaryService.update_beneficiary(
            db,
            flipped.id,
            BeneficiaryUpdate(status=BeneficiaryStatus.ARCHIVED),
            ADMIN_ACTOR,
        )
        assert archived.allowlisted_at == flipped_allow.allowlisted_at
        with pytest.raises(InvalidStateTransitionError):
            BeneficiaryService.update_beneficiary(
                db,
                flipped.id,
                BeneficiaryUpdate(is_allowlisted=False),
                ADMIN_ACTOR,
            )

        unallow_ben = BeneficiaryService.create_beneficiary(
            db,
            BeneficiaryCreate(
                beneficiary_code=f"BEN-PGLC2-{tag}",
                legal_name="PG Unallow Vendor Pvt Ltd",
                display_name="PG Unallow Vendor",
                bank_name="SimBank",
                bank_account_number=f"778803{tag}",
                routing_code="SBIN0001234",
                is_allowlisted=False,
            ),
            ADMIN_ACTOR,
        )
        assert unallow_ben.allowlisted_at is None
        allow_id = str(reallowlisted.id)
        unallow_id = str(unallow_ben.id)
        archived_id = str(archived.id)

    # Direct SQL tampering attempts under finguard_bank_runtime must all fail.
    now = utc_now()
    past_ts = now - timedelta(days=30)
    future_ts = now + timedelta(days=30)

    bad_insert_params = [
        {
            "id": str(uuid.uuid4()),
            "code": f"BEN-PAST-{tag}",
            "acct": f"8001{tag}",
            "allow": True,
            "ts": past_ts,
        },
        {
            "id": str(uuid.uuid4()),
            "code": f"BEN-FUT-{tag}",
            "acct": f"8002{tag}",
            "allow": True,
            "ts": future_ts,
        },
        {
            "id": str(uuid.uuid4()),
            "code": f"BEN-NALL-{tag}",
            "acct": f"8003{tag}",
            "allow": True,
            "ts": None,
        },
        {
            "id": str(uuid.uuid4()),
            "code": f"BEN-SUNL-{tag}",
            "acct": f"8004{tag}",
            "allow": False,
            "ts": now,
        },
    ]

    tamper_updates_trigger = [
        # Backdate while is_allowlisted remains true
        ("UPDATE beneficiaries SET allowlisted_at = :ts WHERE id = :id", {"id": allow_id, "ts": past_ts}),
        # Set future timestamp while is_allowlisted remains true
        ("UPDATE beneficiaries SET allowlisted_at = :ts WHERE id = :id", {"id": allow_id, "ts": future_ts}),
        # Clear timestamp while is_allowlisted remains true
        ("UPDATE beneficiaries SET allowlisted_at = NULL WHERE id = :id", {"id": allow_id}),
        # Backdate during False -> True allowlisting
        ("UPDATE beneficiaries SET is_allowlisted = true, allowlisted_at = :ts WHERE id = :id", {"id": unallow_id, "ts": past_ts}),
        # Set future timestamp during False -> True allowlisting
        ("UPDATE beneficiaries SET is_allowlisted = true, allowlisted_at = :ts WHERE id = :id", {"id": unallow_id, "ts": future_ts}),
        # Set timestamp while is_allowlisted remains false
        ("UPDATE beneficiaries SET allowlisted_at = :ts WHERE id = :id", {"id": unallow_id, "ts": now}),
        # Modify terminal archived beneficiary
        ("UPDATE beneficiaries SET is_allowlisted = false, allowlisted_at = NULL WHERE id = :id", {"id": archived_id}),
    ]
    tamper_updates_privilege = [
        # Blocked by runtime column-level UPDATE grants
        ("UPDATE beneficiaries SET bank_account_number = '99999999' WHERE id = :id", {"id": allow_id}),
        ("UPDATE beneficiaries SET legal_name = 'Hijacked Name' WHERE id = :id", {"id": allow_id}),
        ("UPDATE beneficiaries SET created_at = :ts WHERE id = :id", {"id": allow_id, "ts": past_ts}),
    ]

    with runtime_engine.begin() as conn:
        for params in bad_insert_params:
            with pytest.raises(DBAPIError):
                with conn.begin_nested():
                    conn.execute(
                        text(
                            "INSERT INTO beneficiaries ("
                            "id, beneficiary_code, legal_name, display_name, bank_name, "
                            "bank_account_number, routing_code, currency, status, "
                            "is_allowlisted, allowlisted_at, created_by, created_at, updated_at"
                            ") VALUES ("
                            ":id, :code, 'Tamper Co', 'Tamper', 'SimBank', :acct, 'SBIN0001', "
                            "'INR', 'active', :allow, :ts, 'admin-root', now(), now()"
                            ")"
                        ),
                        params,
                    )

        for stmt, params in tamper_updates_trigger:
            with pytest.raises(DBAPIError) as exc_info:
                with conn.begin_nested():
                    conn.execute(text(stmt), params)
            assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)

        for stmt, params in tamper_updates_privilege:
            with pytest.raises(DBAPIError) as exc_info:
                with conn.begin_nested():
                    conn.execute(text(stmt), params)
            assert isinstance(exc_info.value.orig, psycopg.errors.InsufficientPrivilege)

    # Verify PostgreSQL update trigger independently blocks immutable-column tampering as migrator.
    with migrator_engine.begin() as conn:
        for stmt, params in tamper_updates_privilege:
            with pytest.raises(DBAPIError) as exc_info:
                with conn.begin_nested():
                    conn.execute(text(stmt), params)
            assert isinstance(exc_info.value.orig, psycopg.errors.RaiseException)
