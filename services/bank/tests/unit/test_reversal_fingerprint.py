"""Unit tests for ADR 0012 deterministic reversal fingerprinting and LedgerService integration.

Covers ``compute_reversal_fingerprint()`` (``finguard.rev_fp.v1``) and generic
non-payment reversal integration inside ``LedgerService.post_reversal_transaction()``
using in-memory SQLite. Live PostgreSQL trigger enforcement is verified
separately via ``tests/integration/test_services_postgres.py`` and
``tests/db_security/test_stage4_approval_foundation_postgres.py``.
"""

from collections.abc import Generator
import hashlib
import json
import re
import uuid

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.auth import PrincipalType
from app.clock import utc_now
from app.db import Base
from app.exceptions import AuthorizationRequiredError, LedgerIntegrityError
from app.models import Account, Transaction
from app.models.enums import (
    AccountStatus,
    AccountType,
    NormalBalance,
    TransactionStatus,
    TransactionType,
)
from app.schemas import (
    ActorContext,
    InternalTransactionCreate,
    ReversalTransactionCreate,
)
from app.services.ledger_service import (
    REVERSAL_FINGERPRINT_VERSION_V1,
    LedgerService,
    compute_reversal_fingerprint,
)

_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ADMIN_ACTOR = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-rev-test")
_SEED_ACTOR = ActorContext.system("bank-seeder")


@pytest.fixture
def sqlite_session() -> Generator[Session, None, None]:
    """Yield an in-memory SQLite Session with FOREIGN KEY enforcement enabled."""
    engine = create_engine("sqlite+pysqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_conn: object, _record: object) -> None:
        cursor = dbapi_conn.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session = Session(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _seed_funded_accounts(
    session: Session,
) -> tuple[Account, Account, Account]:
    clearing = Account(
        account_number="CL-RFP-001",
        owner_name="Clearing",
        account_type=AccountType.CLEARING.value,
        normal_balance=NormalBalance.DEBIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    treasury = Account(
        account_number="TR-RFP-001",
        owner_name="Treasury",
        account_type=AccountType.TREASURY.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    operating = Account(
        account_number="OP-RFP-001",
        owner_name="Operating",
        account_type=AccountType.OPERATING.value,
        normal_balance=NormalBalance.CREDIT.value,
        currency="INR",
        status=AccountStatus.ACTIVE.value,
    )
    session.add_all([clearing, treasury, operating])
    session.commit()

    LedgerService.post_internal_transaction(
        session,
        InternalTransactionCreate(
            idempotency_key="rfp:seed:open",
            source_account_id=clearing.id,
            destination_account_id=treasury.id,
            transaction_type=TransactionType.OPENING_BALANCE,
            amount_minor=500_000,
            description="Seed treasury",
        ),
        _SEED_ACTOR,
    )
    return clearing, treasury, operating


def test_compute_reversal_fingerprint_format_determinism_and_exact_payload() -> None:
    """Output is lowercase 64-char SHA-256 matching exact ADR 0012 canonical JSON."""
    orig_tx_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    src_id = uuid.UUID("22222222-2222-2222-2222-222222222222")
    dst_id = uuid.UUID("33333333-3333-3333-3333-333333333333")

    fp1 = compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=125_000,
        currency="INR",
    )
    fp2 = compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=125_000,
        currency="INR",
    )

    assert _LOWER_SHA256_RE.fullmatch(fp1) is not None
    assert fp1 == fp2

    expected_canonical = (
        '{"amount_minor":125000,"currency":"INR",'
        '"destination_account_id":"33333333-3333-3333-3333-333333333333",'
        f'"fingerprint_version":"{REVERSAL_FINGERPRINT_VERSION_V1}",'
        '"operation_type":"reversal",'
        '"original_payment_id":null,'
        '"original_transaction_id":"11111111-1111-1111-1111-111111111111",'
        '"source_account_id":"22222222-2222-2222-2222-222222222222"}'
    )
    expected_digest = hashlib.sha256(expected_canonical.encode("utf-8")).hexdigest()
    assert json.loads(expected_canonical)["original_payment_id"] is None
    assert fp1 == expected_digest


def test_compute_reversal_fingerprint_sensitivity_and_validation() -> None:
    """Changing any bound field changes the digest; invalid inputs fail closed."""
    orig_tx_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    pay_id = uuid.UUID("44444444-4444-4444-4444-444444444444")
    src_id = uuid.UUID("22222222-2222-2222-2222-222222222222")
    dst_id = uuid.UUID("33333333-3333-3333-3333-333333333333")
    alt_id = uuid.UUID("55555555-5555-5555-5555-555555555555")

    base = compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=10_000,
        currency="INR",
    )

    assert base != compute_reversal_fingerprint(
        original_transaction_id=alt_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=10_000,
        currency="INR",
    )
    assert base != compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=pay_id,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=10_000,
        currency="INR",
    )
    assert base != compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=alt_id,
        destination_account_id=dst_id,
        amount_minor=10_000,
        currency="INR",
    )
    assert base != compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=alt_id,
        amount_minor=10_000,
        currency="INR",
    )
    assert base != compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=10_001,
        currency="INR",
    )
    assert base != compute_reversal_fingerprint(
        original_transaction_id=orig_tx_id,
        original_payment_id=None,
        source_account_id=src_id,
        destination_account_id=dst_id,
        amount_minor=10_000,
        currency="USD",
    )

    invalid_cases = [
        {"amount_minor": 0},
        {"amount_minor": -100},
        {"amount_minor": True},
        {"currency": "inr"},
        {"currency": "IN"},
        {"currency": "INR "},
        {"source_account_id": dst_id},
        {"original_transaction_id": "not-a-uuid"},
    ]
    for overrides in invalid_cases:
        kwargs = {
            "original_transaction_id": orig_tx_id,
            "original_payment_id": None,
            "source_account_id": src_id,
            "destination_account_id": dst_id,
            "amount_minor": 10_000,
            "currency": "INR",
            **overrides,
        }
        with pytest.raises(LedgerIntegrityError):
            compute_reversal_fingerprint(**kwargs)  # type: ignore[arg-type]


def test_post_reversal_transaction_persists_fingerprint_and_preserves_internal_transfer(
    sqlite_session: Session,
) -> None:
    """Generic internal_transfer reversal persists finguard.rev_fp.v1 and restores balances."""
    clearing, treasury, operating = _seed_funded_accounts(sqlite_session)
    alloc_tx = LedgerService.post_internal_transaction(
        sqlite_session,
        InternalTransactionCreate(
            idempotency_key="rfp:alloc:1",
            source_account_id=treasury.id,
            destination_account_id=operating.id,
            transaction_type=TransactionType.INTERNAL_TRANSFER,
            amount_minor=100_000,
            description="Allocate operating",
        ),
        _SEED_ACTOR,
    )
    assert alloc_tx.request_fingerprint is None

    rev_tx = LedgerService.post_reversal_transaction(
        sqlite_session,
        ReversalTransactionCreate(
            original_transaction_id=alloc_tx.id,
            idempotency_key="rfp:rev:1",
            description="Reverse allocation",
        ),
        _ADMIN_ACTOR,
    )
    expected_fp = compute_reversal_fingerprint(
        original_transaction_id=alloc_tx.id,
        original_payment_id=None,
        source_account_id=operating.id,
        destination_account_id=treasury.id,
        amount_minor=100_000,
        currency="INR",
    )
    assert rev_tx.status == TransactionStatus.EXECUTED.value
    assert rev_tx.reverses_transaction_id == alloc_tx.id
    assert rev_tx.source_account_id == operating.id
    assert rev_tx.destination_account_id == treasury.id
    assert rev_tx.request_fingerprint == expected_fp

    # Idempotent replay returns the exact same committed reversal transaction.
    replayed = LedgerService.post_reversal_transaction(
        sqlite_session,
        ReversalTransactionCreate(
            original_transaction_id=alloc_tx.id,
            idempotency_key="rfp:rev:1",
            description="Reverse allocation",
        ),
        _ADMIN_ACTOR,
    )
    assert replayed.id == rev_tx.id
    assert replayed.request_fingerprint == expected_fp

    report = LedgerService.verify_reconciliation(sqlite_session)
    assert report.is_balanced is True
    assert report.clearing_total_minor == 500_000
    assert report.treasury_total_minor == 500_000
    assert report.operating_total_minor == 0
    _ = clearing


def test_post_reversal_transaction_rejects_simulated_payout(
    sqlite_session: Session,
) -> None:
    """Generic non-payment reversal refuses SIMULATED_PAYOUT until payment-aware reversal exists."""
    clearing, _treasury, operating = _seed_funded_accounts(sqlite_session)
    payout_tx = Transaction(
        reference_code="TX-RFP-PAYOUT-1",
        idempotency_key="rfp:payout:1",
        source_account_id=operating.id,
        destination_account_id=clearing.id,
        transaction_type=TransactionType.SIMULATED_PAYOUT.value,
        status=TransactionStatus.EXECUTED.value,
        amount_minor=25_000,
        currency="INR",
        initiated_by="exec-carol",
        request_fingerprint="a" * 64,
        executed_at=utc_now(),
    )
    sqlite_session.add(payout_tx)
    sqlite_session.commit()

    with pytest.raises(AuthorizationRequiredError, match="payment-aware reversal"):
        LedgerService.post_reversal_transaction(
            sqlite_session,
            ReversalTransactionCreate(
                original_transaction_id=payout_tx.id,
                idempotency_key="rfp:rev:payout:denied",
                description="Attempt generic payout reversal",
            ),
            _ADMIN_ACTOR,
        )

    assert (
        sqlite_session.query(Transaction)
        .filter(Transaction.reverses_transaction_id == payout_tx.id)
        .count()
        == 0
    )
