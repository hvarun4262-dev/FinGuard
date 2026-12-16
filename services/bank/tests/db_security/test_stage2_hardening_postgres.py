"""Live PostgreSQL integration tests for Task 6G Stage 2 security hardening.

Targets the disposable ``finguard_bank_test`` database exclusively via
``tests/postgres_guard.py`` and verifies:
- Migration ``0009_stage2_security_hardening`` upgrade/downgrade lifecycle.
- Database-level payment initial-state enforcement against direct SQL inserts.
- Database-level active-account enforcement blocking ``frozen``/``closed``
  accounts on executed transactions (including concurrent freeze vs. transfer).
- Effective PostgreSQL runtime privilege verification (table, column, PUBLIC,
  and inherited role memberships).
- Authenticated denial auditing and append-only hash-chain integrity.
"""

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import os
from pathlib import Path
import uuid

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.auth import PrincipalType, hash_bearer_token
from app.clock import utc_now
from app.config import AuthPrincipalConfig, Settings
from app.db import create_db_engine, create_session_factory
from app.db_security import DatabasePrivilegeError, verify_runtime_database_privileges
from app.exceptions import LedgerIntegrityError
from app.main import create_app
from app.models import (
    Account,
    AccountStatus,
    AccountType,
    Beneficiary,
    BeneficiaryStatus,
    Invoice,
    InvoiceStatus,
    NormalBalance,
    PaymentStatus,
    Transaction,
    TransactionStatus,
    TransactionType,
)
from app.schemas.account import AccountStatusUpdate
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate
from app.services.account_service import AccountService
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"

_MISSING_PG_ENV = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)
_PG_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
)


@pytest.fixture
def migrated_head_postgres(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> Generator[IsolatedPostgresTestUrls, None, None]:
    """Migrate isolated ``finguard_bank_test`` to head (0009) and reset to base."""
    assert postgres_test_migrator_url
    config = Config(str(ALEMBIC_INI_PATH))
    command.upgrade(config, "head")
    try:
        yield postgres_test_all_urls
    finally:
        command.downgrade(config, "base")


def _seed_minimal_prereqs(
    runtime_url: str,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    """Create clearing, treasury, operating accounts, beneficiary, and open invoice."""
    engine = create_db_engine(Settings(database_url=SecretStr(runtime_url)))
    session_factory = create_session_factory(engine)
    tag = uuid.uuid4().hex[:8]
    try:
        with session_factory() as session:
            clearing = Account(
                account_number=f"CL-6G-{tag}",
                owner_name="Clearing 6G",
                account_type=AccountType.CLEARING.value,
                normal_balance=NormalBalance.DEBIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            treasury = Account(
                account_number=f"TR-6G-{tag}",
                owner_name="Treasury 6G",
                account_type=AccountType.TREASURY.value,
                normal_balance=NormalBalance.CREDIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            operating = Account(
                account_number=f"OP-6G-{tag}",
                owner_name="Operating 6G",
                account_type=AccountType.OPERATING.value,
                normal_balance=NormalBalance.CREDIT.value,
                currency="INR",
                status=AccountStatus.ACTIVE.value,
            )
            ben = Beneficiary(
                beneficiary_code=f"BEN-6G-{tag}",
                legal_name="6G Synthetic Vendor",
                display_name="6G Vendor",
                bank_name="Simulated Bank",
                bank_account_number=f"9910{tag}",
                routing_code=f"SIMB{tag[:6].upper()}",
                currency="INR",
                status=BeneficiaryStatus.ACTIVE.value,
                is_allowlisted=True,
                created_by="admin-root",
            )
            session.add_all([clearing, treasury, operating, ben])
            session.flush()

            today = utc_now().date()
            inv = Invoice(
                invoice_number=f"INV-6G-{tag}",
                beneficiary_id=ben.id,
                amount_minor=50_000,
                currency="INR",
                issued_date=today,
                due_date=today + timedelta(days=30),
                status=InvoiceStatus.OPEN.value,
                description="6G hardening test invoice",
                created_by="admin-root",
            )
            session.add(inv)
            session.commit()
            return clearing.id, treasury.id, operating.id, ben.id, inv.id
    finally:
        engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_postgres_0009_upgrade_and_downgrade_lifecycle(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> None:
    """0009 creates only its triggers/functions and downgrades cleanly to 0008."""
    assert postgres_test_migrator_url
    assert postgres_test_all_urls.migrator_url is not None
    config = Config(str(ALEMBIC_INI_PATH))
    engine = create_db_engine(
        Settings(database_url=SecretStr(postgres_test_all_urls.migrator_url))
    )
    try:
        command.upgrade(config, "0008_column_level_update_grants")
        command.upgrade(config, "head")
        with engine.connect() as conn:
            rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert rev == "0009_stage2_security_hardening"
            triggers = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal "
                        "AND tgname IN ('trg_payments_enforce_initial_state', 'trg_transactions_require_active_accounts')"
                    )
                ).scalars().all()
            )
            assert triggers == {
                "trg_payments_enforce_initial_state",
                "trg_transactions_require_active_accounts",
            }

        command.downgrade(config, "0008_column_level_update_grants")
        with engine.connect() as conn:
            rev_down = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert rev_down == "0008_column_level_update_grants"
            remaining_triggers = set(
                conn.execute(
                    text(
                        "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal "
                        "AND tgname IN ('trg_payments_enforce_initial_state', 'trg_transactions_require_active_accounts')"
                    )
                ).scalars().all()
            )
            assert remaining_triggers == set()
            # 0005 trigger remains intact.
            assert (
                conn.execute(
                    text(
                        "SELECT COUNT(*) FROM pg_trigger WHERE NOT tgisinternal "
                        "AND tgname = 'trg_payments_enforce_state_transition'"
                    )
                ).scalar_one()
                == 1
            )
    finally:
        engine.dispose()
        command.downgrade(config, "base")


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_postgres_payment_initial_state_enforced_against_direct_sql(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Direct SQL cannot insert payments in non-proposed status or with forged links."""
    assert migrated_head_postgres.runtime_url is not None
    runtime_url = migrated_head_postgres.runtime_url
    _, _, operating_id, ben_id, inv_id = _seed_minimal_prereqs(runtime_url)
    runtime_engine = create_db_engine(Settings(database_url=SecretStr(runtime_url)))
    try:
        # 1. Valid direct SQL insert with status='proposed' succeeds.
        valid_pid = uuid.uuid4()
        with runtime_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO public.payments ("
                    "id, payment_reference, idempotency_key, invoice_id, beneficiary_id, "
                    "source_account_id, amount_minor, currency, status, proposed_by_type, proposed_by_id"
                    ") VALUES ("
                    ":id, :ref, :idem, :inv, :ben, :src, 50000, 'INR', 'proposed', 'operator', 'op-alice'"
                    ")"
                ),
                {
                    "id": valid_pid,
                    "ref": f"PAY-{uuid.uuid4().hex[:8]}",
                    "idem": f"idem-{uuid.uuid4().hex}",
                    "inv": inv_id,
                    "ben": ben_id,
                    "src": operating_id,
                },
            )
            # Legal transition proposed -> cancelled still succeeds.
            conn.execute(
                text(
                    "UPDATE public.payments SET status = 'cancelled', cancellation_reason = 'test' "
                    "WHERE id = :id"
                ),
                {"id": valid_pid},
            )

        # 2. Direct SQL insert in ANY non-proposed status is rejected.
        for bad_status in (
            PaymentStatus.GATEWAY_APPROVED.value,
            PaymentStatus.APPROVED.value,
            PaymentStatus.EXECUTED.value,
            PaymentStatus.REJECTED.value,
            PaymentStatus.FAILED.value,
            PaymentStatus.CANCELLED.value,
            PaymentStatus.REVERSED.value,
        ):
            now = utc_now()
            with pytest.raises(DBAPIError):
                with runtime_engine.begin() as conn:
                    conn.execute(
                        text(
                            "INSERT INTO public.payments ("
                            "id, payment_reference, idempotency_key, invoice_id, beneficiary_id, "
                            "source_account_id, amount_minor, currency, status, proposed_by_type, "
                            "proposed_by_id, executed_at, reversed_at"
                            ") VALUES ("
                            ":id, :ref, :idem, :inv, :ben, :src, 50000, 'INR', :status, 'operator', "
                            "'op-alice', :exec_at, :rev_at"
                            ")"
                        ),
                        {
                            "id": uuid.uuid4(),
                            "ref": f"PAY-{uuid.uuid4().hex[:8]}",
                            "idem": f"idem-{uuid.uuid4().hex}",
                            "inv": inv_id,
                            "ben": ben_id,
                            "src": operating_id,
                            "status": bad_status,
                            "exec_at": now if bad_status in {"executed", "reversed"} else None,
                            "rev_at": now if bad_status == "reversed" else None,
                        },
                    )

        # 3. Direct SQL insert with status='proposed' but non-null approval_id is rejected.
        with pytest.raises(DBAPIError):
            with runtime_engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO public.payments ("
                        "id, payment_reference, idempotency_key, invoice_id, beneficiary_id, "
                        "source_account_id, amount_minor, currency, status, proposed_by_type, "
                        "proposed_by_id, approval_id"
                        ") VALUES ("
                        ":id, :ref, :idem, :inv, :ben, :src, 50000, 'INR', 'proposed', 'operator', "
                        "'op-alice', :appr_id"
                        ")"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "ref": f"PAY-{uuid.uuid4().hex[:8]}",
                        "idem": f"idem-{uuid.uuid4().hex}",
                        "inv": inv_id,
                        "ben": ben_id,
                        "src": operating_id,
                        "appr_id": uuid.uuid4(),
                    },
                )
    finally:
        runtime_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_postgres_frozen_account_blocked_from_direct_sql_and_concurrent_execution(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Frozen and closed accounts cannot participate in executed transactions (even via SQL or race)."""
    assert migrated_head_postgres.runtime_url is not None
    runtime_url = migrated_head_postgres.runtime_url
    clearing_id, treasury_id, operating_id, _, _ = _seed_minimal_prereqs(runtime_url)
    runtime_engine = create_db_engine(Settings(database_url=SecretStr(runtime_url)))
    session_factory = create_session_factory(runtime_engine)
    system_actor = ActorContext.system("bank-seeder")
    admin_actor = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")

    try:
        # Fund treasury (active) and allocate to operating (active).
        with session_factory() as session:
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key=f"pg-6g-open-{uuid.uuid4().hex}",
                    source_account_id=clearing_id,
                    destination_account_id=treasury_id,
                    transaction_type=TransactionType.OPENING_BALANCE,
                    amount_minor=200_000,
                ),
                system_actor,
            )
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key=f"pg-6g-alloc-{uuid.uuid4().hex}",
                    source_account_id=treasury_id,
                    destination_account_id=operating_id,
                    transaction_type=TransactionType.INTERNAL_TRANSFER,
                    amount_minor=50_000,
                ),
                admin_actor,
            )

        # Concurrency check: race freezing operating account vs. transferring from it.
        def _freeze_operating() -> str:
            with session_factory() as s:
                AccountService.update_account_status(
                    s,
                    operating_id,
                    AccountStatusUpdate(status=AccountStatus.FROZEN),
                    admin_actor,
                )
                return "frozen"

        def _transfer_from_operating() -> str:
            with session_factory() as s:
                try:
                    LedgerService.post_internal_transaction(
                        s,
                        InternalTransactionCreate(
                            idempotency_key=f"pg-6g-race-{uuid.uuid4().hex}",
                            source_account_id=operating_id,
                            destination_account_id=treasury_id,
                            transaction_type=TransactionType.INTERNAL_TRANSFER,
                            amount_minor=10_000,
                        ),
                        admin_actor,
                    )
                    return "transferred"
                except (LedgerIntegrityError, DBAPIError):
                    return "rejected"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_freeze = pool.submit(_freeze_operating)
            f_xfer = pool.submit(_transfer_from_operating)
            assert f_freeze.result() == "frozen"
            assert f_xfer.result() in {"transferred", "rejected"}

        # Now operating is definitely frozen: direct SQL executed transaction must fail at COMMIT.
        for src_id, dst_id in ((operating_id, treasury_id), (treasury_id, operating_id)):
            tx_id = uuid.uuid4()
            now = utc_now()
            with pytest.raises(DBAPIError):
                with runtime_engine.begin() as conn:
                    conn.execute(
                        text(
                            "INSERT INTO public.transactions ("
                            "id, reference_code, idempotency_key, current_attempt_id, "
                            "source_account_id, destination_account_id, transaction_type, "
                            "status, amount_minor, currency, initiated_by, executed_at"
                            ") VALUES ("
                            ":id, :ref, :idem, :att, :src, :dst, 'internal_transfer', "
                            "'executed', 1000, 'INR', 'sql-bypass', :exec_at"
                            ")"
                        ),
                        {
                            "id": tx_id,
                            "ref": f"TX-{uuid.uuid4().hex[:8]}",
                            "idem": f"idem-{uuid.uuid4().hex}",
                            "att": uuid.uuid4(),
                            "src": src_id,
                            "dst": dst_id,
                            "exec_at": now,
                        },
                    )
                    conn.execute(
                        text(
                            "INSERT INTO public.ledger_entries ("
                            "id, transaction_id, account_id, entry_index, entry_type, amount_minor, currency"
                            ") VALUES "
                            "(:id1, :tx_id, :src, 1, 'debit', 1000, 'INR'), "
                            "(:id2, :tx_id, :dst, 2, 'credit', 1000, 'INR')"
                        ),
                        {
                            "id1": uuid.uuid4(),
                            "id2": uuid.uuid4(),
                            "tx_id": tx_id,
                            "src": src_id,
                            "dst": dst_id,
                        },
                    )

        # Non-executed diagnostic Transaction(status='failed') on frozen account remains permitted.
        with runtime_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO public.transactions ("
                    "id, reference_code, idempotency_key, current_attempt_id, "
                    "source_account_id, destination_account_id, transaction_type, "
                    "status, amount_minor, currency, initiated_by, executed_at"
                    ") VALUES ("
                    ":id, :ref, :idem, :att, :src, :dst, 'internal_transfer', "
                    "'failed', 1000, 'INR', 'diag', NULL"
                    ")"
                ),
                {
                    "id": uuid.uuid4(),
                    "ref": f"TX-{uuid.uuid4().hex[:8]}",
                    "idem": f"idem-{uuid.uuid4().hex}",
                    "att": uuid.uuid4(),
                    "src": operating_id,
                    "dst": treasury_id,
                },
            )

        with session_factory() as verify_session:
            assert LedgerService.verify_reconciliation(verify_session).is_balanced is True
    finally:
        runtime_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_postgres_effective_runtime_privilege_verification_catches_all_escalations(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """verify_runtime_database_privileges accepts 0009 runtime and catches table/col/PUBLIC/inherited grants."""
    assert migrated_head_postgres.runtime_url is not None
    assert migrated_head_postgres.migrator_url is not None
    assert migrated_head_postgres.admin_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_head_postgres.runtime_url))
    )
    migrator_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_head_postgres.migrator_url))
    )
    admin_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_head_postgres.admin_url))
    )
    inherited_role = "finguard_test_inherited_priv_role"

    try:
        # 1. Intended 0008/0009 runtime role passes effective privilege verification.
        verify_runtime_database_privileges(runtime_engine)

        # 2. Table-level UPDATE escalation detected.
        with migrator_engine.begin() as conn:
            conn.execute(text("GRANT UPDATE ON TABLE public.accounts TO finguard_bank_runtime"))
        try:
            with pytest.raises(DatabasePrivilegeError):
                verify_runtime_database_privileges(runtime_engine)
        finally:
            with migrator_engine.begin() as conn:
                conn.execute(text("REVOKE UPDATE ON TABLE public.accounts FROM finguard_bank_runtime"))
                conn.execute(
                    text(
                        "GRANT UPDATE (balance_minor, status, updated_at) "
                        "ON TABLE public.accounts TO finguard_bank_runtime"
                    )
                )

        # 3. Column-level UPDATE escalation detected.
        with migrator_engine.begin() as conn:
            conn.execute(
                text("GRANT UPDATE (amount_minor) ON TABLE public.payments TO finguard_bank_runtime")
            )
        try:
            with pytest.raises(DatabasePrivilegeError):
                verify_runtime_database_privileges(runtime_engine)
        finally:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("REVOKE UPDATE (amount_minor) ON TABLE public.payments FROM finguard_bank_runtime")
                )

        # 4. DELETE escalation detected.
        with migrator_engine.begin() as conn:
            conn.execute(text("GRANT DELETE ON TABLE public.invoices TO finguard_bank_runtime"))
        try:
            with pytest.raises(DatabasePrivilegeError):
                verify_runtime_database_privileges(runtime_engine)
        finally:
            with migrator_engine.begin() as conn:
                conn.execute(text("REVOKE DELETE ON TABLE public.invoices FROM finguard_bank_runtime"))

        # 5. Unexpected INSERT on alembic_version detected.
        with migrator_engine.begin() as conn:
            conn.execute(
                text("GRANT INSERT ON TABLE public.alembic_version TO finguard_bank_runtime")
            )
        try:
            with pytest.raises(DatabasePrivilegeError):
                verify_runtime_database_privileges(runtime_engine)
        finally:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text("REVOKE INSERT ON TABLE public.alembic_version FROM finguard_bank_runtime")
                )

        # 6. PUBLIC grant escalation detected.
        with migrator_engine.begin() as conn:
            conn.execute(text("GRANT UPDATE (amount_minor) ON TABLE public.invoices TO PUBLIC"))
        try:
            with pytest.raises(DatabasePrivilegeError):
                verify_runtime_database_privileges(runtime_engine)
        finally:
            with migrator_engine.begin() as conn:
                conn.execute(text("REVOKE UPDATE (amount_minor) ON TABLE public.invoices FROM PUBLIC"))

        # 7. Inherited role membership escalation detected.
        with admin_engine.begin() as conn:
            conn.execute(text(f"DROP ROLE IF EXISTS {inherited_role}"))
            conn.execute(text(f"CREATE ROLE {inherited_role} NOLOGIN"))
            conn.execute(text(f"GRANT {inherited_role} TO finguard_bank_runtime"))
        with migrator_engine.begin() as conn:
            conn.execute(
                text(f"GRANT UPDATE (amount_minor) ON TABLE public.payments TO {inherited_role}")
            )
        try:
            with pytest.raises(DatabasePrivilegeError):
                verify_runtime_database_privileges(runtime_engine)
        finally:
            with migrator_engine.begin() as conn:
                conn.execute(
                    text(f"REVOKE ALL ON TABLE public.payments FROM {inherited_role}")
                )
            with admin_engine.begin() as conn:
                conn.execute(text(f"REVOKE {inherited_role} FROM finguard_bank_runtime"))
                conn.execute(text(f"DROP ROLE IF EXISTS {inherited_role}"))

        # 8. After cleanups, runtime role passes again.
        verify_runtime_database_privileges(runtime_engine)
    finally:
        runtime_engine.dispose()
        migrator_engine.dispose()
        admin_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_PG_ENV, reason=_PG_SKIP_REASON)
def test_postgres_authenticated_denial_auditing_and_chain_integrity(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Authenticated 403 emits hash-chained AuditEvent and preserves append-only integrity."""
    assert migrated_head_postgres.runtime_url is not None
    runtime_url = migrated_head_postgres.runtime_url
    agent_token = "pg-6g-agent-token"
    settings = Settings(
        environment="test",
        database_url=SecretStr(runtime_url),
        auth_principals=(
            AuthPrincipalConfig(
                principal_id="agent-langgraph-1",
                principal_type="agent_service",
                token_digests=(SecretStr(hash_bearer_token(agent_token)),),
            ),
        ),
        _env_file=None,
    )
    app = create_app(settings=settings)
    with TestClient(app) as client:
        denied = client.get(
            "/api/v1/ledger-entries",
            headers={"Authorization": f"Bearer {agent_token}"},
        )
        assert denied.status_code == 403

    engine = create_db_engine(Settings(database_url=SecretStr(runtime_url)))
    try:
        with create_session_factory(engine)() as session:
            chain = AuditService.verify_chain(session)
            assert chain.is_valid is True
            assert chain.checked_events >= 1
    finally:
        engine.dispose()
