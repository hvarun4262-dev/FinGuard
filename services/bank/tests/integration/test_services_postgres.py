"""Live PostgreSQL integration tests for Stage 2 Section 6C domain services.

Exercises the domain service layer directly against the isolated disposable
``finguard_bank_test`` database migrated to ``head`` (``0008_column_level_update_grants``):
- Verifies ``AccountService``, ``BeneficiaryService``, ``InvoiceService``,
  ``PaymentService``, ``LedgerService``, and ``AuditService`` integrate cleanly
  with PostgreSQL column-level UPDATE grants (0008), audit hash-chain triggers
  + ``pg_advisory_xact_lock`` (0007), deferred ledger reconciliation triggers
  (0006), payment state-transition triggers (0005), and append-only triggers
  (0004) under the least-privilege ``finguard_bank_runtime`` role.
"""

from collections.abc import Generator
from datetime import date
import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from pydantic import SecretStr
import pytest
from sqlalchemy import text

from app.auth import PrincipalType
from app.config import Settings
from app.db import create_db_engine, create_session_factory
from app.exceptions import InvalidStateTransitionError, LedgerIntegrityError
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentStatus,
    TransactionStatus,
    TransactionType,
)
from app.schemas import (
    AccountCreate,
    AccountStatusUpdate,
    ActorContext,
    AuditEventFilter,
    BeneficiaryCreate,
    BeneficiaryUpdate,
    InternalTransactionCreate,
    InvoiceCreate,
    InvoiceStatusUpdate,
    PaymentCancel,
    PaymentPropose,
    ReversalTransactionCreate,
)
from app.services import (
    AccountService,
    AuditService,
    BeneficiaryService,
    InvoiceService,
    LedgerService,
    PaymentService,
)
from tests.postgres_guard import (
    TEST_MIGRATOR_URL_ENV,
    TEST_POSTGRES_URL_ENV,
    TEST_RUNTIME_URL_ENV,
    IsolatedPostgresTestUrls,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"

_POSTGRES_SKIP_REASON = (
    "Requires live PostgreSQL admin, migrator, and runtime URLs for "
    "finguard_bank_test; set FINGUARD_BANK_TEST_* to execute."
)
_MISSING_POSTGRES_TEST_ENV = (
    os.getenv(TEST_POSTGRES_URL_ENV) is None
    or os.getenv(TEST_MIGRATOR_URL_ENV) is None
    or os.getenv(TEST_RUNTIME_URL_ENV) is None
)

ADMIN_ACTOR = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")
OPERATOR_ACTOR = ActorContext(actor_type=PrincipalType.OPERATOR, actor_id="op-alice")
SEED_ACTOR = ActorContext.system("bank-seeder")


@pytest.fixture
def migrated_head_postgres(
    postgres_test_all_urls: IsolatedPostgresTestUrls,
    postgres_test_migrator_url: str,
) -> Generator[IsolatedPostgresTestUrls, None, None]:
    """Migrate isolated ``finguard_bank_test`` to head (0007) and reset to base."""
    assert postgres_test_migrator_url
    config = Config(str(ALEMBIC_INI_PATH))
    command.upgrade(config, "head")
    try:
        yield postgres_test_all_urls
    finally:
        command.downgrade(config, "base")


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_ledger_and_account_services_pass_deferred_reconciliation(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """LedgerService and AccountService commit cleanly under 0006/0007 triggers as runtime."""
    assert migrated_head_postgres.runtime_url is not None
    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_head_postgres.runtime_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        with runtime_session_factory() as session:
            clearing = AccountService.create_account(
                session,
                AccountCreate(
                    account_number="CL-PG-001",
                    owner_name="Clearing Reserve",
                    account_type=AccountType.CLEARING,
                ),
                ADMIN_ACTOR,
            )
            treasury = AccountService.create_account(
                session,
                AccountCreate(
                    account_number="TR-PG-001",
                    owner_name="Core Treasury",
                    account_type=AccountType.TREASURY,
                ),
                ADMIN_ACTOR,
            )
            operating = AccountService.create_account(
                session,
                AccountCreate(
                    account_number="OP-PG-001",
                    owner_name="Acme Operating",
                    account_type=AccountType.OPERATING,
                ),
                ADMIN_ACTOR,
            )

            open_tx = LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="pg:seed:open:tr",
                    source_account_id=clearing.id,
                    destination_account_id=treasury.id,
                    transaction_type=TransactionType.OPENING_BALANCE,
                    amount_minor=100_000_000,
                    description="Opening balance",
                ),
                SEED_ACTOR,
            )
            assert open_tx.status == TransactionStatus.EXECUTED.value
            assert open_tx.initiated_by == "system_seed"

            alloc_tx = LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="pg:seed:alloc:op",
                    source_account_id=treasury.id,
                    destination_account_id=operating.id,
                    transaction_type=TransactionType.INTERNAL_TRANSFER,
                    amount_minor=25_000_000,
                    description="Operating allocation",
                ),
                SEED_ACTOR,
            )
            assert alloc_tx.status == TransactionStatus.EXECUTED.value

            # Reversal of internal_transfer passes 0006 deferred reversal and balance triggers.
            rev_tx = LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=alloc_tx.id,
                    idempotency_key="pg:rev:alloc",
                    description="Reverse allocation",
                ),
                ADMIN_ACTOR,
            )
            assert rev_tx.status == TransactionStatus.EXECUTED.value

            # Failed overdraft leaves zero partial rows or balance changes.
            with pytest.raises(LedgerIntegrityError):
                LedgerService.post_internal_transaction(
                    session,
                    InternalTransactionCreate(
                        idempotency_key="pg:overdraft",
                        source_account_id=operating.id,
                        destination_account_id=treasury.id,
                        transaction_type=TransactionType.INTERNAL_TRANSFER,
                        amount_minor=1_000_000,
                    ),
                    ADMIN_ACTOR,
                )

            report = LedgerService.verify_reconciliation(session)
            assert report.is_balanced is True
            assert report.clearing_total_minor == 100_000_000
            assert report.treasury_total_minor == 100_000_000
            assert report.operating_total_minor == 0

            # Freeze and close account via runtime role.
            frozen = AccountService.update_account_status(
                session,
                operating.id,
                AccountStatusUpdate(status=AccountStatus.FROZEN),
                ADMIN_ACTOR,
            )
            assert frozen.status == AccountStatus.FROZEN.value

            chain = AuditService.verify_chain(session)
            assert chain.is_valid is True
            assert chain.checked_events >= 6
    finally:
        runtime_engine.dispose()


@pytest.mark.postgres
@pytest.mark.skipif(_MISSING_POSTGRES_TEST_ENV, reason=_POSTGRES_SKIP_REASON)
def test_postgres_payment_invoice_beneficiary_services_and_triggers(
    migrated_head_postgres: IsolatedPostgresTestUrls,
) -> None:
    """Payment, Beneficiary, and Invoice services integrate with 0005/0007/0008 as runtime."""
    assert migrated_head_postgres.runtime_url is not None

    runtime_engine = create_db_engine(
        Settings(database_url=SecretStr(migrated_head_postgres.runtime_url))
    )
    runtime_session_factory = create_session_factory(runtime_engine)

    try:
        with runtime_session_factory() as session:
            operating = AccountService.create_account(
                session,
                AccountCreate(
                    account_number="OP-PG-PAY-1",
                    owner_name="Acme Operating",
                    account_type=AccountType.OPERATING,
                ),
                ADMIN_ACTOR,
            )
            beneficiary = BeneficiaryService.create_beneficiary(
                session,
                BeneficiaryCreate(
                    beneficiary_code="BEN-PG-001",
                    legal_name="Vendor PG Pvt Ltd",
                    display_name="Vendor PG",
                    bank_name="Sim Bank",
                    bank_account_number="501000998877",
                    routing_code="SBIN0007788",
                    is_allowlisted=True,
                ),
                ADMIN_ACTOR,
            )
            invoice = InvoiceService.create_invoice(
                session,
                InvoiceCreate(
                    invoice_number="INV-PG-001",
                    beneficiary_id=beneficiary.id,
                    amount_minor=150_000,
                    issued_date=date(2026, 12, 1),
                    due_date=date(2026, 12, 31),
                    description="PG integration invoice",
                ),
                ADMIN_ACTOR,
            )
            payment = PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="pg:pay:1",
                    invoice_id=invoice.id,
                    beneficiary_id=beneficiary.id,
                    source_account_id=operating.id,
                    amount_minor=150_000,
                    purpose="Pay INV-PG-001",
                ),
                OPERATOR_ACTOR,
            )
            assert payment.status == PaymentStatus.PROPOSED.value

            cancelled = PaymentService.cancel_payment(
                session,
                payment.id,
                PaymentCancel(cancellation_reason="Operator cancelled in PG test"),
                OPERATOR_ACTOR,
            )
            assert cancelled.status == PaymentStatus.CANCELLED.value

            with pytest.raises(InvalidStateTransitionError):
                PaymentService.cancel_payment(
                    session,
                    payment.id,
                    PaymentCancel(cancellation_reason="Retry cancel"),
                    ADMIN_ACTOR,
                )

            updated_ben = BeneficiaryService.update_beneficiary(
                session,
                beneficiary.id,
                BeneficiaryUpdate(
                    status=BeneficiaryStatus.SUSPENDED,
                    is_allowlisted=False,
                ),
                ADMIN_ACTOR,
            )
            assert updated_ben.status == BeneficiaryStatus.SUSPENDED.value

            updated_inv = InvoiceService.update_invoice_status(
                session,
                invoice.id,
                InvoiceStatusUpdate(status=InvoiceStatus.DISPUTED),
                ADMIN_ACTOR,
            )
            assert updated_inv.status == InvoiceStatus.DISPUTED.value

            payment_audits = AuditService.list_events(
                session, AuditEventFilter(payment_id=payment.id)
            )
            assert [e.event_type for e in payment_audits] == [
                "payment.proposed",
                "payment.cancelled",
                "payment.cancel.denied",
            ]
            assert payment_audits[-1].outcome == AuditOutcome.DENIED.value

            # Verify PostgreSQL 0007 trigger and Python verify_chain agree completely.
            chain = AuditService.verify_chain(session)
            assert chain.is_valid is True
            seq_count = session.execute(
                text("SELECT COUNT(*) FROM public.audit_events")
            ).scalar_one()
            assert chain.checked_events == seq_count
    finally:
        runtime_engine.dispose()
