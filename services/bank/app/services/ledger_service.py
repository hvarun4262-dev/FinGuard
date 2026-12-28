"""Double-entry ledger posting, querying, and reconciliation domain service."""

from datetime import datetime
import hashlib
import hmac
import json
import uuid

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app import clock
from app.auth import PrincipalType
from app.exceptions import (
    AuthorizationRequiredError,
    ConflictError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    LedgerIntegrityError,
    NotFoundError,
)
from app.models import Account, LedgerEntry, Payment, Transaction
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    LedgerEntryType,
    NormalBalance,
    TransactionStatus,
    TransactionType,
)
from app.money import Money
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.ledger import (
    AccountReconciliationStatus,
    LedgerEntryFilter,
    LedgerReconciliationReport,
)
from app.schemas.transaction import (
    InternalTransactionCreate,
    ReversalTransactionCreate,
)
from app.services._db_utils import commit_session, flush_session
from app.services.audit_service import AuditService

REVERSAL_FINGERPRINT_VERSION_V1: str = "finguard.rev_fp.v1"

_ACTIVE_REVERSAL_STATUSES: tuple[str, ...] = (
    TransactionStatus.PENDING.value,
    TransactionStatus.AUTHORIZED.value,
    TransactionStatus.EXECUTED.value,
)
_INTERNAL_POST_ACTORS: frozenset[PrincipalType] = frozenset(
    {PrincipalType.ADMIN, PrincipalType.SYSTEM}
)


def compute_reversal_fingerprint(
    *,
    original_transaction_id: uuid.UUID,
    original_payment_id: uuid.UUID | None,
    source_account_id: uuid.UUID,
    destination_account_id: uuid.UUID,
    amount_minor: int,
    currency: str,
) -> str:
    """Compute the ADR 0012 deterministic SHA-256 reversal fingerprint.

    Uses canonical compact UTF-8 JSON (``finguard.rev_fp.v1``) excluding caller
    idempotency keys, timestamps, correlation/attempt IDs, and free-text
    descriptions or reasons.
    """
    if not isinstance(original_transaction_id, uuid.UUID):
        raise LedgerIntegrityError("original_transaction_id must be a UUID.")
    if original_payment_id is not None and not isinstance(
        original_payment_id, uuid.UUID
    ):
        raise LedgerIntegrityError("original_payment_id must be a UUID or None.")
    if not isinstance(source_account_id, uuid.UUID):
        raise LedgerIntegrityError("source_account_id must be a UUID.")
    if not isinstance(destination_account_id, uuid.UUID):
        raise LedgerIntegrityError("destination_account_id must be a UUID.")
    if source_account_id == destination_account_id:
        raise LedgerIntegrityError(
            "Reversal source_account_id and destination_account_id must be distinct."
        )
    if (
        isinstance(amount_minor, bool)
        or not isinstance(amount_minor, int)
        or amount_minor <= 0
    ):
        raise LedgerIntegrityError("amount_minor must be a positive integer.")
    if (
        not isinstance(currency, str)
        or len(currency) != 3
        or not currency.isascii()
        or not currency.isalpha()
        or not currency.isupper()
    ):
        raise LedgerIntegrityError(
            "currency must be a 3-character uppercase ASCII ISO-4217 code."
        )

    payload = {
        "amount_minor": amount_minor,
        "currency": currency,
        "destination_account_id": str(destination_account_id),
        "fingerprint_version": REVERSAL_FINGERPRINT_VERSION_V1,
        "operation_type": TransactionType.REVERSAL.value,
        "original_payment_id": (
            None if original_payment_id is None else str(original_payment_id)
        ),
        "original_transaction_id": str(original_transaction_id),
        "source_account_id": str(source_account_id),
    }
    canonical_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _generate_tx_reference() -> str:
    """Generate a unique synthetic transaction reference code."""
    return f"TXN-{uuid.uuid4().hex[:12].upper()}"


def _lock_accounts_ordered(
    session: Session,
    first_id: uuid.UUID,
    second_id: uuid.UUID,
) -> dict[uuid.UUID, Account]:
    """Acquire row locks on two distinct accounts in ascending UUID order."""
    ordered_ids = sorted([first_id, second_id])
    rows = list(
        session.scalars(
            select(Account)
            .where(Account.id.in_(ordered_ids))
            .order_by(Account.id.asc())
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
    )
    by_id = {acct.id: acct for acct in rows}
    if first_id not in by_id:
        raise NotFoundError(f"Account {first_id} was not found.")
    if second_id not in by_id:
        raise NotFoundError(f"Account {second_id} was not found.")
    return by_id


def _apply_leg_balance_delta(
    account: Account,
    *,
    entry_type: LedgerEntryType,
    amount_minor: int,
) -> int:
    """Compute and validate new account balance after applying a debit or credit leg."""
    current = Money(account.balance_minor, account.currency)
    delta = Money(amount_minor, account.currency)

    increases_balance = (
        (
            account.normal_balance == NormalBalance.CREDIT.value
            and entry_type == LedgerEntryType.CREDIT
        )
        or (
            account.normal_balance == NormalBalance.DEBIT.value
            and entry_type == LedgerEntryType.DEBIT
        )
    )
    updated = current + delta if increases_balance else current - delta
    if updated.amount_minor < 0:
        raise LedgerIntegrityError(
            f"Insufficient balance on account {account.account_number!r} "
            f"for {entry_type.value} of {amount_minor} {account.currency}."
        )
    return updated.amount_minor


def _compute_account_ledger_balance(session: Session, account: Account) -> int:
    """Derive exact account balance strictly from append-only ledger_entries."""
    debit_sum, credit_sum = session.execute(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (
                            LedgerEntry.entry_type == LedgerEntryType.DEBIT.value,
                            LedgerEntry.amount_minor,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
            func.coalesce(
                func.sum(
                    case(
                        (
                            LedgerEntry.entry_type == LedgerEntryType.CREDIT.value,
                            LedgerEntry.amount_minor,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        ).where(LedgerEntry.account_id == account.id)
    ).one()

    debit_total = int(debit_sum)
    credit_total = int(credit_sum)
    if account.normal_balance == NormalBalance.CREDIT.value:
        return credit_total - debit_total
    return debit_total - credit_total


def _validate_account_pair_for_type(
    *,
    tx_type: TransactionType,
    source_account: Account,
    destination_account: Account,
    currency: str,
) -> None:
    """Enforce documented account status, currency, and category pairing rules."""
    if (
        source_account.status != AccountStatus.ACTIVE.value
        or destination_account.status != AccountStatus.ACTIVE.value
    ):
        raise LedgerIntegrityError(
            "Both source and destination accounts must be in 'active' status."
        )
    if source_account.currency != currency or destination_account.currency != currency:
        raise LedgerIntegrityError(
            "Account currencies must match transaction currency."
        )

    if tx_type in {TransactionType.OPENING_BALANCE, TransactionType.SIMULATED_CREDIT}:
        if (
            source_account.account_type != AccountType.CLEARING.value
            or destination_account.account_type
            not in {AccountType.TREASURY.value, AccountType.OPERATING.value}
        ):
            raise LedgerIntegrityError(
                f"{tx_type.value!r} requires clearing -> treasury/operating accounts."
            )
    elif tx_type == TransactionType.INTERNAL_TRANSFER:
        if (
            source_account.normal_balance != NormalBalance.CREDIT.value
            or destination_account.normal_balance != NormalBalance.CREDIT.value
        ):
            raise LedgerIntegrityError(
                "'internal_transfer' requires credit-normal (treasury/operating) accounts."
            )
    elif tx_type == TransactionType.SIMULATED_PAYOUT:
        if (
            source_account.account_type != AccountType.OPERATING.value
            or destination_account.account_type != AccountType.CLEARING.value
        ):
            raise LedgerIntegrityError(
                "'simulated_payout' requires operating -> clearing accounts."
            )


def _post_double_entry_flush_only(
    session: Session,
    *,
    reference_code: str,
    idempotency_key: str,
    source_account: Account,
    destination_account: Account,
    transaction_type: TransactionType,
    amount_minor: int,
    currency: str,
    description: str | None,
    initiated_by: str,
    reverses_transaction_id: uuid.UUID | None,
    request_fingerprint: str | None = None,
    current_attempt_id: uuid.UUID | None = None,
    posted_at: datetime | None = None,
) -> tuple[Transaction, datetime]:
    """Insert pending -> authorized -> executed tx, 2 balanced entries, and balances WITHOUT committing.

    Caller owns the enclosing database transaction boundary (``commit`` / ``rollback``)
    and audit event insertion so business state, approvals, review clearances,
    reservations, ledger postings, and audits commit atomically.
    """
    new_src_balance = _apply_leg_balance_delta(
        source_account,
        entry_type=LedgerEntryType.DEBIT,
        amount_minor=amount_minor,
    )
    new_dst_balance = _apply_leg_balance_delta(
        destination_account,
        entry_type=LedgerEntryType.CREDIT,
        amount_minor=amount_minor,
    )

    now = clock.utc_now() if posted_at is None else posted_at
    tx = Transaction(
        reference_code=reference_code,
        idempotency_key=idempotency_key,
        current_attempt_id=current_attempt_id or uuid.uuid4(),
        source_account_id=source_account.id,
        destination_account_id=destination_account.id,
        reverses_transaction_id=reverses_transaction_id,
        transaction_type=transaction_type.value,
        status=TransactionStatus.PENDING.value,
        amount_minor=amount_minor,
        currency=currency,
        description=description,
        initiated_by=initiated_by,
        request_fingerprint=request_fingerprint,
        created_at=now,
        executed_at=None,
    )
    session.add(tx)
    flush_session(
        session,
        conflict_message="Transaction reference, idempotency key, or active reversal conflicts.",
        validation_message="Transaction violates domain constraints.",
    )

    tx.status = TransactionStatus.AUTHORIZED.value
    flush_session(
        session,
        conflict_message="Transaction conflicts with existing reversal or reference.",
        validation_message="Transaction authorization transition failed.",
    )

    debit_entry = LedgerEntry(
        transaction_id=tx.id,
        account_id=source_account.id,
        entry_index=1,
        entry_type=LedgerEntryType.DEBIT.value,
        amount_minor=amount_minor,
        currency=currency,
        created_at=now,
    )
    credit_entry = LedgerEntry(
        transaction_id=tx.id,
        account_id=destination_account.id,
        entry_index=2,
        entry_type=LedgerEntryType.CREDIT.value,
        amount_minor=amount_minor,
        currency=currency,
        created_at=now,
    )
    session.add_all([debit_entry, credit_entry])

    source_account.balance_minor = new_src_balance
    source_account.updated_at = now
    destination_account.balance_minor = new_dst_balance
    destination_account.updated_at = now

    tx.status = TransactionStatus.EXECUTED.value
    tx.executed_at = now
    flush_session(
        session,
        conflict_message="Ledger posting conflicts with existing entries.",
        validation_message="Ledger posting violates double-entry constraints.",
    )
    return tx, now


def _execute_atomic_double_entry(
    session: Session,
    *,
    reference_code: str,
    idempotency_key: str,
    source_account: Account,
    destination_account: Account,
    transaction_type: TransactionType,
    amount_minor: int,
    currency: str,
    description: str | None,
    initiated_by: str,
    reverses_transaction_id: uuid.UUID | None,
    actor: ActorContext,
    audit_event_type: str,
    audit_details: dict[str, object],
    request_fingerprint: str | None = None,
) -> Transaction:
    """Insert pending -> authorized -> executed tx, 2 balanced entries, audit, and commit."""
    tx, _ = _post_double_entry_flush_only(
        session,
        reference_code=reference_code,
        idempotency_key=idempotency_key,
        source_account=source_account,
        destination_account=destination_account,
        transaction_type=transaction_type,
        amount_minor=amount_minor,
        currency=currency,
        description=description,
        initiated_by=initiated_by,
        reverses_transaction_id=reverses_transaction_id,
        request_fingerprint=request_fingerprint,
    )

    AuditService.append_event(
        session,
        AuditEventCreate(
            event_type=audit_event_type,
            outcome=AuditOutcome.ALLOWED,
            actor_type=actor.actor_type.value,
            actor_id=actor.actor_id,
            correlation_id=actor.correlation_id,
            account_id=source_account.id,
            transaction_id=tx.id,
            attempt_id=tx.current_attempt_id,
            details=audit_details,
        ),
    )
    commit_session(
        session,
        conflict_message="Transaction conflicts with existing ledger or transaction records.",
        validation_message="Ledger reconciliation rejected the transaction.",
    )
    return tx


class LedgerService:
    """Service for double-entry ledger queries, reconciliation, and internal posting."""

    @staticmethod
    def list_ledger_entries(
        session: Session,
        filters: LedgerEntryFilter,
    ) -> list[LedgerEntry]:
        """List immutable double-entry ledger rows with optional filters."""
        stmt = select(LedgerEntry)
        if filters.transaction_id is not None:
            stmt = stmt.where(LedgerEntry.transaction_id == filters.transaction_id)
        if filters.account_id is not None:
            stmt = stmt.where(LedgerEntry.account_id == filters.account_id)
        if filters.entry_type is not None:
            stmt = stmt.where(LedgerEntry.entry_type == filters.entry_type.value)

        stmt = (
            stmt.order_by(
                LedgerEntry.created_at.asc(),
                LedgerEntry.transaction_id.asc(),
                LedgerEntry.entry_index.asc(),
            )
            .offset(filters.offset)
            .limit(filters.limit)
        )
        return list(session.scalars(stmt).all())

    @staticmethod
    def get_account_ledger_balance(
        session: Session,
        account_id: uuid.UUID,
    ) -> int:
        """Compute an account's authoritative balance from ``ledger_entries``."""
        account = session.get(Account, account_id)
        if account is None:
            raise NotFoundError(f"Account {account_id} was not found.")
        return _compute_account_ledger_balance(session, account)

    @staticmethod
    def verify_reconciliation(
        session: Session,
        *,
        currency: str = "INR",
    ) -> LedgerReconciliationReport:
        """Verify per-account projections and FinGuard's closed-system INR identity."""
        accounts = list(
            session.scalars(
                select(Account)
                .where(Account.currency == currency)
                .order_by(Account.account_number.asc())
            ).all()
        )
        mismatches: list[AccountReconciliationStatus] = []
        clearing_total = 0
        treasury_total = 0
        operating_total = 0

        for account in accounts:
            derived = _compute_account_ledger_balance(session, account)
            is_reconciled = derived >= 0 and account.balance_minor == derived
            if not is_reconciled:
                mismatches.append(
                    AccountReconciliationStatus(
                        account_id=account.id,
                        account_number=account.account_number,
                        account_type=account.account_type,
                        normal_balance=account.normal_balance,
                        currency=account.currency,
                        stored_balance_minor=account.balance_minor,
                        ledger_derived_balance_minor=derived,
                        is_reconciled=False,
                    )
                )
            if account.account_type == AccountType.CLEARING.value:
                clearing_total += account.balance_minor
            elif account.account_type == AccountType.TREASURY.value:
                treasury_total += account.balance_minor
            elif account.account_type == AccountType.OPERATING.value:
                operating_total += account.balance_minor

        is_balanced = (
            len(mismatches) == 0
            and clearing_total == (treasury_total + operating_total)
        )
        return LedgerReconciliationReport(
            currency=currency,
            is_balanced=is_balanced,
            clearing_total_minor=clearing_total,
            treasury_total_minor=treasury_total,
            operating_total_minor=operating_total,
            mismatched_accounts=tuple(mismatches),
        )

    @staticmethod
    def post_internal_transaction(
        session: Session,
        data: InternalTransactionCreate,
        actor: ActorContext,
    ) -> Transaction:
        """Post an internal/bootstrap double-entry transaction atomically.

        ``simulated_payout`` is always refused here until Stage 3 Security Gateway
        and Stage 4 cryptographic human approval authorization exist.
        ``opening_balance`` is restricted strictly to non-HTTP ``system`` actors.
        """
        if data.transaction_type == TransactionType.SIMULATED_PAYOUT:
            raise AuthorizationRequiredError(
                "Simulated payouts require Stage 3 Security Gateway validation and "
                "Stage 4 human approval and cannot be posted directly."
            )
        if data.transaction_type == TransactionType.OPENING_BALANCE:
            if actor.actor_type != PrincipalType.SYSTEM:
                raise AuthorizationRequiredError(
                    "opening_balance transactions are restricted strictly to internal system_seed execution."
                )
            initiated_by = "system_seed"
            audit_event_type = "seed.opening_balance.executed"
        else:
            if actor.actor_type not in _INTERNAL_POST_ACTORS:
                raise AuthorizationRequiredError(
                    "Only admin or internal system actors may post internal ledger transactions."
                )
            initiated_by = (
                "system_seed"
                if actor.actor_type == PrincipalType.SYSTEM
                and actor.actor_id in {"bank-seeder", "system_seed"}
                else actor.actor_id
            )
            audit_event_type = f"transaction.{data.transaction_type.value}.executed"

        existing_by_key = session.scalar(
            select(Transaction).where(
                Transaction.idempotency_key == data.idempotency_key
            )
        )
        if existing_by_key is not None:
            matches = (
                existing_by_key.source_account_id == data.source_account_id
                and existing_by_key.destination_account_id == data.destination_account_id
                and existing_by_key.transaction_type == data.transaction_type.value
                and existing_by_key.amount_minor == data.amount_minor
                and existing_by_key.currency == data.currency
                and existing_by_key.description == data.description
                and existing_by_key.reverses_transaction_id is None
            )
            if matches:
                return existing_by_key
            raise IdempotencyConflictError(
                "Idempotency key has already been used for a different transaction."
            )

        accounts = _lock_accounts_ordered(
            session,
            data.source_account_id,
            data.destination_account_id,
        )
        source_account = accounts[data.source_account_id]
        destination_account = accounts[data.destination_account_id]

        _validate_account_pair_for_type(
            tx_type=data.transaction_type,
            source_account=source_account,
            destination_account=destination_account,
            currency=data.currency,
        )

        reference_code = data.reference_code or _generate_tx_reference()
        return _execute_atomic_double_entry(
            session,
            reference_code=reference_code,
            idempotency_key=data.idempotency_key,
            source_account=source_account,
            destination_account=destination_account,
            transaction_type=data.transaction_type,
            amount_minor=data.amount_minor,
            currency=data.currency,
            description=data.description,
            initiated_by=initiated_by,
            reverses_transaction_id=None,
            actor=actor,
            audit_event_type=audit_event_type,
            audit_details={
                "reference_code": reference_code,
                "transaction_type": data.transaction_type.value,
                "source_account_id": source_account.id,
                "destination_account_id": destination_account.id,
                "amount_minor": data.amount_minor,
                "currency": data.currency,
            },
        )

    @staticmethod
    def post_reversal_transaction(
        session: Session,
        data: ReversalTransactionCreate,
        actor: ActorContext,
    ) -> Transaction:
        """Post a full, mirrored reversal for an executed non-payment transaction.

        Enforces canonical lock order (``Account`` ascending UUID -> ``Payment``
        -> ``Transaction`` ascending UUID -> Audit advisory lock), blocks any
        payment-linked transaction (anti-bypass), and binds idempotent replays to
        ``(transaction_type, reverses_transaction_id, description, initiated_by,
        request_fingerprint)``.
        """
        if actor.actor_type not in _INTERNAL_POST_ACTORS:
            raise AuthorizationRequiredError(
                "Only admin or internal system actors may post transaction reversals."
            )

        # Non-locking snapshot to determine accounts for canonical Account -> Payment -> Transaction lock order.
        original_snapshot = session.get(Transaction, data.original_transaction_id)
        if original_snapshot is None:
            existing_conflict = session.scalar(
                select(Transaction.id).where(
                    Transaction.idempotency_key == data.idempotency_key
                )
            )
            if existing_conflict is not None:
                raise IdempotencyConflictError(
                    "Idempotency key has already been used for a different transaction."
                )
            raise NotFoundError(
                f"Original transaction {data.original_transaction_id} was not found."
            )

        # Canonical lock slot 1: Accounts in ascending UUID order.
        accounts = _lock_accounts_ordered(
            session,
            original_snapshot.destination_account_id,
            original_snapshot.source_account_id,
        )

        # Canonical lock slot 4: Reject any payment-linked transaction (anti-bypass).
        linked_payment = session.scalar(
            select(Payment)
            .where(Payment.transaction_id == data.original_transaction_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if linked_payment is not None:
            raise AuthorizationRequiredError(
                "Payment-linked transactions require the Stage 4 payment-specific reversal "
                "workflow and cannot be reversed through the generic non-payment reversal path."
            )

        # Canonical lock slot 8: Original Transaction (with populate_existing).
        original = session.scalar(
            select(Transaction)
            .where(Transaction.id == data.original_transaction_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if original is None:
            raise NotFoundError(
                f"Original transaction {data.original_transaction_id} was not found."
            )
        if (
            original.source_account_id != original_snapshot.source_account_id
            or original.destination_account_id != original_snapshot.destination_account_id
        ):
            raise LedgerIntegrityError(
                "Original transaction account bindings changed during lock acquisition."
            )

        if original.transaction_type == TransactionType.SIMULATED_PAYOUT.value:
            raise AuthorizationRequiredError(
                "Simulated payout reversals require the Stage 4 payment-aware reversal "
                "workflow and cannot be posted through the generic non-payment reversal path."
            )
        if original.transaction_type in {
            TransactionType.REVERSAL.value,
            TransactionType.OPENING_BALANCE.value,
        }:
            raise LedgerIntegrityError(
                f"Transactions of type {original.transaction_type!r} cannot be reversed."
            )
        if original.status != TransactionStatus.EXECUTED.value:
            raise InvalidStateTransitionError(
                f"Cannot reverse transaction in status {original.status!r}; only 'executed' transactions can be reversed."
            )

        reversal_source = accounts[original.destination_account_id]
        reversal_destination = accounts[original.source_account_id]
        request_fingerprint = compute_reversal_fingerprint(
            original_transaction_id=original.id,
            original_payment_id=None,
            source_account_id=reversal_source.id,
            destination_account_id=reversal_destination.id,
            amount_minor=original.amount_minor,
            currency=original.currency,
        )

        # Full replay comparison under lock: binds type, target, description, actor, and fingerprint.
        existing_by_key = session.scalar(
            select(Transaction)
            .where(Transaction.idempotency_key == data.idempotency_key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if existing_by_key is not None:
            fp_matches = (
                isinstance(existing_by_key.request_fingerprint, str)
                and hmac.compare_digest(
                    existing_by_key.request_fingerprint, request_fingerprint
                )
            )
            if (
                existing_by_key.transaction_type == TransactionType.REVERSAL.value
                and existing_by_key.reverses_transaction_id
                == data.original_transaction_id
                and existing_by_key.description == data.description
                and existing_by_key.initiated_by == actor.actor_id
                and fp_matches
            ):
                return existing_by_key
            raise IdempotencyConflictError(
                "Idempotency key has already been used for a different transaction."
            )

        existing_active_reversal = session.scalar(
            select(Transaction.id)
            .where(
                Transaction.reverses_transaction_id == original.id,
                Transaction.status.in_(_ACTIVE_REVERSAL_STATUSES),
            )
            .order_by(Transaction.id.asc())
            .with_for_update()
        )
        if existing_active_reversal is not None:
            raise ConflictError(
                f"Transaction {original.id} already has an active or executed reversal."
            )

        if (
            reversal_source.status != AccountStatus.ACTIVE.value
            or reversal_destination.status != AccountStatus.ACTIVE.value
        ):
            raise LedgerIntegrityError(
                "Both involved accounts must be active to post a reversal."
            )
        if (
            reversal_source.currency != original.currency
            or reversal_destination.currency != original.currency
        ):
            raise LedgerIntegrityError(
                "Account currencies must match original transaction currency."
            )

        reference_code = data.reference_code or _generate_tx_reference()
        return _execute_atomic_double_entry(
            session,
            reference_code=reference_code,
            idempotency_key=data.idempotency_key,
            source_account=reversal_source,
            destination_account=reversal_destination,
            transaction_type=TransactionType.REVERSAL,
            amount_minor=original.amount_minor,
            currency=original.currency,
            description=data.description,
            initiated_by=actor.actor_id,
            reverses_transaction_id=original.id,
            actor=actor,
            audit_event_type="transaction.reversal.executed",
            audit_details={
                "reference_code": reference_code,
                "reverses_transaction_id": original.id,
                "source_account_id": reversal_source.id,
                "destination_account_id": reversal_destination.id,
                "amount_minor": original.amount_minor,
                "currency": original.currency,
                "reversal_fingerprint": request_fingerprint,
            },
            request_fingerprint=request_fingerprint,
        )

    @staticmethod
    def post_reversal_flush_only(
        session: Session,
        *,
        idempotency_key: str,
        original_transaction: Transaction,
        reversal_source_account: Account,
        reversal_destination_account: Account,
        original_payment_id: uuid.UUID | None,
        description: str | None,
        initiated_by: str,
        request_fingerprint: str,
        reference_code: str | None = None,
        current_attempt_id: uuid.UUID | None = None,
        posted_at: datetime | None = None,
    ) -> Transaction:
        """Flush a mirrored ``reversal`` double-entry posting inside a caller-owned ``Tx1``.

        Does NOT commit and does NOT append an audit event; caller owns the
        enclosing database transaction so the compensating ``Transaction``,
        2 mirrored ``LedgerEntry`` rows, ``Account`` balance updates,
        ``Payment``/``Invoice`` transitions, and ``AuditEvent`` commit atomically.
        """
        if original_transaction.status != TransactionStatus.EXECUTED.value:
            raise InvalidStateTransitionError(
                f"Cannot reverse transaction in status {original_transaction.status!r}; "
                "only 'executed' transactions can be reversed."
            )
        if original_transaction.transaction_type in {
            TransactionType.REVERSAL.value,
            TransactionType.OPENING_BALANCE.value,
        }:
            raise LedgerIntegrityError(
                f"Transactions of type {original_transaction.transaction_type!r} cannot be reversed."
            )
        if reversal_source_account.id == reversal_destination_account.id:
            raise LedgerIntegrityError(
                "Reversal source and destination accounts must be distinct."
            )
        if (
            reversal_source_account.id != original_transaction.destination_account_id
            or reversal_destination_account.id != original_transaction.source_account_id
        ):
            raise LedgerIntegrityError(
                "Reversal accounts must exactly mirror the original transaction accounts."
            )
        if (
            reversal_source_account.status != AccountStatus.ACTIVE.value
            or reversal_destination_account.status != AccountStatus.ACTIVE.value
        ):
            raise LedgerIntegrityError(
                "Both involved accounts must be active to post a reversal."
            )
        if (
            reversal_source_account.currency != original_transaction.currency
            or reversal_destination_account.currency != original_transaction.currency
        ):
            raise LedgerIntegrityError(
                "Account currencies must match original transaction currency."
            )
        expected_fp = compute_reversal_fingerprint(
            original_transaction_id=original_transaction.id,
            original_payment_id=original_payment_id,
            source_account_id=reversal_source_account.id,
            destination_account_id=reversal_destination_account.id,
            amount_minor=original_transaction.amount_minor,
            currency=original_transaction.currency,
        )
        if (
            not isinstance(request_fingerprint, str)
            or not hmac.compare_digest(request_fingerprint, expected_fp)
        ):
            raise LedgerIntegrityError(
                "Reversal request_fingerprint does not match the canonical finguard.rev_fp.v1 digest."
            )

        resolved_reference = reference_code or _generate_tx_reference()
        tx, _ = _post_double_entry_flush_only(
            session,
            reference_code=resolved_reference,
            idempotency_key=idempotency_key,
            source_account=reversal_source_account,
            destination_account=reversal_destination_account,
            transaction_type=TransactionType.REVERSAL,
            amount_minor=original_transaction.amount_minor,
            currency=original_transaction.currency,
            description=description,
            initiated_by=initiated_by,
            reverses_transaction_id=original_transaction.id,
            request_fingerprint=expected_fp,
            current_attempt_id=current_attempt_id,
            posted_at=posted_at,
        )
        return tx

    @staticmethod
    def post_simulated_payout_flush_only(
        session: Session,
        *,
        idempotency_key: str,
        source_account: Account,
        destination_account: Account,
        amount_minor: int,
        currency: str,
        description: str | None,
        initiated_by: str,
        request_fingerprint: str,
        attempt_id: uuid.UUID,
        posted_at: datetime,
    ) -> Transaction:
        """Flush a ``simulated_payout`` double-entry posting inside caller-owned ``Tx1``.

        Must ONLY be called by ``ExecutionService`` after all Stage 3/4A-4D
        preconditions pass under canonical ``FOR UPDATE`` locks. Does NOT commit
        and does NOT append an audit event; caller commits ``Transaction``,
        ``LedgerEntry``, ``Account``, ``Payment``, ``Invoice``,
        ``PaymentReservation``, ``Approval``, ``ReviewClearance``,
        ``PaymentExecution``, and ``AuditEvent`` atomically in one transaction.
        """
        if source_account.id == destination_account.id:
            raise LedgerIntegrityError(
                "Source and destination accounts for simulated payout must be distinct."
            )
        if not isinstance(request_fingerprint, str) or len(request_fingerprint) != 64:
            raise LedgerIntegrityError(
                "Simulated payout requires a 64-character lowercase hex request_fingerprint."
            )
        _validate_account_pair_for_type(
            tx_type=TransactionType.SIMULATED_PAYOUT,
            source_account=source_account,
            destination_account=destination_account,
            currency=currency,
        )
        reference_code = _generate_tx_reference()
        tx, _ = _post_double_entry_flush_only(
            session,
            reference_code=reference_code,
            idempotency_key=idempotency_key,
            source_account=source_account,
            destination_account=destination_account,
            transaction_type=TransactionType.SIMULATED_PAYOUT,
            amount_minor=amount_minor,
            currency=currency,
            description=description,
            initiated_by=initiated_by,
            reverses_transaction_id=None,
            request_fingerprint=request_fingerprint,
            current_attempt_id=attempt_id,
            posted_at=posted_at,
        )
        return tx
