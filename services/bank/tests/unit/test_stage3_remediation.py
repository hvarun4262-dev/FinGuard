"""Focused unit tests for Stage 3 remediation Issues 3, 4, 5, and 6."""

from collections.abc import Generator
from datetime import date, datetime, timedelta, timezone
from typing import Any
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import Engine, event, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app import clock
from app.auth import Principal, PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory
from app.exceptions import (
    ConflictError,
    NotFoundError,
    PersistenceError,
    ProposalRateLimitUnavailableError,
    RateLimitExceededError,
    ValidationDomainError,
)
from app.main import create_app
from app.models import (
    Account,
    AuditEvent,
    Beneficiary,
    Invoice,
    Payment,
    ProposalAttemptWindow,
)
from app.models.enums import (
    ACCOUNT_TYPE_NORMAL_BALANCE,
    AccountStatus,
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentStatus,
)
from app.policy import PolicyConfiguration, PolicyVerdict
from app.schemas.audit import AuditEventCreate
from app.schemas.common import ActorContext
from app.schemas.payment import PaymentPropose
from app.services.audit_service import AuditService
from app.services.gateway_context_service import SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE
from app.services.payment_service import PaymentService
from app.services.proposal_rate_limit_service import (
    ProposalRateLimitConfig,
    ProposalRateLimitService,
)

_HIGH_RATE_LIMIT = ProposalRateLimitConfig(max_attempts=100, window_seconds=60)


def _enable_sqlite_fk(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


@pytest.fixture
def sqlite_session_factory() -> Generator[tuple[Engine, sessionmaker[Session]], None, None]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )
    _enable_sqlite_fk(engine)
    Base.metadata.create_all(engine)
    sf = create_session_factory(engine)
    try:
        yield engine, sf
    finally:
        engine.dispose()


def _policy_config() -> PolicyConfiguration:
    return PolicyConfiguration(
        config_version="2026.12.20-remediation-test",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=0,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_00,
        single_payment_review_enabled=False,
        single_payment_review_threshold_minor=None,
        period_spend_limit_minor=25_000_00,
        spend_window_seconds=86_400,
        min_account_balance_minor=0,
        velocity_max_count=10,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=False,
        duplicate_heuristic_window_seconds=None,
    )


def _seed_entities(
    session: Session,
    *,
    account_type: AccountType = AccountType.OPERATING,
    balance_minor: int = 50_000_00,
) -> tuple[Account, Beneficiary, Invoice]:
    now = clock.utc_now()
    suffix = uuid.uuid4().hex[:8].upper()
    account = Account(
        account_number=f"AC-{suffix}",
        owner_name="Remediation Ops",
        account_type=account_type.value,
        normal_balance=ACCOUNT_TYPE_NORMAL_BALANCE[account_type].value,
        currency="INR",
        balance_minor=balance_minor,
        status=AccountStatus.ACTIVE.value,
        created_at=now - timedelta(days=2),
        updated_at=now - timedelta(days=1),
    )
    beneficiary = Beneficiary(
        beneficiary_code=f"BEN-{suffix}",
        legal_name="Remediation Vendor Ltd",
        display_name="Remediation Vendor",
        bank_name="Sim Bank",
        bank_account_number=f"9988{suffix}",
        routing_code=f"SIMB{suffix[:4]}",
        currency="INR",
        status=BeneficiaryStatus.ACTIVE.value,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(days=2),
        created_by="admin-root",
    )
    session.add_all([account, beneficiary])
    session.flush()
    invoice = Invoice(
        invoice_number=f"INV-{suffix}",
        beneficiary_id=beneficiary.id,
        amount_minor=1_000_00,
        currency="INR",
        issued_date=date.today() - timedelta(days=1),
        due_date=date.today() + timedelta(days=10),
        status=InvoiceStatus.OPEN.value,
        description="Remediation invoice",
        created_by="admin-root",
    )
    session.add(invoice)
    session.commit()
    return account, beneficiary, invoice


# ---------------------------------------------------------------------------
# Issue 3 — Audit all pre-gateway proposal rejections
# ---------------------------------------------------------------------------


def test_pre_gateway_rejections_emit_distinct_durable_audit_events(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
) -> None:
    """Every pre-gateway rejection category logs payment.proposal.rejected with no fake Payment."""
    _, sf = sqlite_session_factory
    with sf() as session:
        op_acct, ben, inv = _seed_entities(session, account_type=AccountType.OPERATING)
        treasury_acct, _, _ = _seed_entities(session, account_type=AccountType.TREASURY)
        op_id, tr_id, ben_id, inv_id = op_acct.id, treasury_acct.id, ben.id, inv.id

    principal = Principal(
        principal_id="agent-rem-3",
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset({op_id, tr_id}),
    )

    # 1. Unknown invoice_id -> NotFoundError + INVOICE_NOT_FOUND audit
    with sf() as session:
        with pytest.raises(NotFoundError):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="rem3-unknown-inv",
                    invoice_id=uuid.uuid4(),
                    beneficiary_id=ben_id,
                    source_account_id=op_id,
                    amount_minor=1_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=_policy_config(),
                rate_limit_config=_HIGH_RATE_LIMIT,
            )

    # 2. Unknown beneficiary_id -> NotFoundError + BENEFICIARY_NOT_FOUND audit
    with sf() as session:
        with pytest.raises(NotFoundError):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="rem3-unknown-ben",
                    invoice_id=inv_id,
                    beneficiary_id=uuid.uuid4(),
                    source_account_id=op_id,
                    amount_minor=1_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=_policy_config(),
                rate_limit_config=_HIGH_RATE_LIMIT,
            )

    # 3. Non-operating source account -> ValidationDomainError + SOURCE_ACCOUNT_NOT_OPERATING audit
    with sf() as session:
        with pytest.raises(ValidationDomainError):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="rem3-non-operating",
                    invoice_id=inv_id,
                    beneficiary_id=ben_id,
                    source_account_id=tr_id,
                    amount_minor=1_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=_policy_config(),
                rate_limit_config=_HIGH_RATE_LIMIT,
            )

    # 4. Currency mismatch (simulated via account currency mismatch in DB)
    with sf() as session:
        acct = session.get(Account, op_id)
        assert acct is not None
        # Bypass check constraint test only via direct monkeypatch on instance attribute
        # after lock by reading a non-matching currency object from a second mock check.
        # Here we verify active duplicate payment first using real DB state.
        ok_payment = PaymentService.propose_payment(
            session,
            PaymentPropose(
                idempotency_key="rem3-valid-active",
                invoice_id=inv_id,
                beneficiary_id=ben_id,
                source_account_id=op_id,
                amount_minor=1_000_00,
                currency="INR",
            ),
            principal,
            policy_config=_policy_config(),
            rate_limit_config=_HIGH_RATE_LIMIT,
        )
        assert ok_payment.status == PaymentStatus.GATEWAY_APPROVED.value

    # 5. Duplicate active payment for same invoice -> ConflictError + DUPLICATE_ACTIVE_INVOICE_PAYMENT
    with sf() as session:
        with pytest.raises(ConflictError):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="rem3-dup-invoice",
                    invoice_id=inv_id,
                    beneficiary_id=ben_id,
                    source_account_id=op_id,
                    amount_minor=1_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=_policy_config(),
                rate_limit_config=_HIGH_RATE_LIMIT,
            )

    with sf() as session:
        rejected_audits = list(
            session.scalars(
                select(AuditEvent)
                .where(AuditEvent.event_type == "payment.proposal.rejected")
                .order_by(AuditEvent.seq.asc())
            ).all()
        )
        assert [ev.details["reason_code"] for ev in rejected_audits] == [
            "INVOICE_NOT_FOUND",
            "BENEFICIARY_NOT_FOUND",
            "SOURCE_ACCOUNT_NOT_OPERATING",
            "DUPLICATE_ACTIVE_INVOICE_PAYMENT",
        ]
        assert all(ev.outcome == AuditOutcome.DENIED.value for ev in rejected_audits)
        assert all(ev.payment_id is None for ev in rejected_audits)
        assert all(ev.details["stage"] == "pre_gateway" for ev in rejected_audits)
        assert session.scalar(select(func.count(Payment.id))) == 1
        assert AuditService.verify_chain(session, batch_size=2).is_valid is True


def test_pre_gateway_currency_mismatch_is_audited(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Currency mismatch between source account and proposal emits CURRENCY_MISMATCH audit."""
    from app.services import payment_service as payment_service_mod

    _, sf = sqlite_session_factory
    with sf() as session:
        op_acct, ben, inv = _seed_entities(session)
        op_id, ben_id, inv_id = op_acct.id, ben.id, inv.id

    principal = Principal(
        principal_id="agent-rem-curr",
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset({op_id}),
    )

    orig_lock = payment_service_mod.GatewayContextService.lock_proposal_entities

    def _mock_lock(session: Session, **kwargs: Any) -> tuple[Any, Any, Any]:
        acct, invoice_obj, beneficiary_obj = orig_lock(session, **kwargs)
        # Simulate mismatched currency returned by DB row without weakening DB CHECKs.
        acct.currency = "USD"
        session.expunge(acct)
        return acct, invoice_obj, beneficiary_obj

    monkeypatch.setattr(
        payment_service_mod.GatewayContextService,
        "lock_proposal_entities",
        _mock_lock,
    )

    with sf() as session:
        with pytest.raises(ValidationDomainError, match="currency"):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="rem3-currency-mismatch",
                    invoice_id=inv_id,
                    beneficiary_id=ben_id,
                    source_account_id=op_id,
                    amount_minor=1_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=_policy_config(),
                rate_limit_config=_HIGH_RATE_LIMIT,
            )

    with sf() as session:
        events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "payment.proposal.rejected"
                )
            ).all()
        )
        assert len(events) == 1
        assert events[0].details["reason_code"] == "CURRENCY_MISMATCH"
        assert events[0].details["account_currency"] == "USD"
        assert events[0].payment_id is None


def test_pre_gateway_audit_write_failure_is_not_swallowed(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Audit persistence failure on pre-gateway rejection propagates explicitly."""
    from app.services import payment_service as payment_service_mod

    _, sf = sqlite_session_factory
    with sf() as session:
        op_acct, ben, inv = _seed_entities(session)
        op_id, ben_id, inv_id = op_acct.id, ben.id, inv.id

    def _boom_record(_session: Session, _event_in: Any) -> AuditEvent:
        raise PersistenceError("audit store down")

    monkeypatch.setattr(payment_service_mod.AuditService, "record_event", _boom_record)

    principal = Principal(
        principal_id="agent-rem-audit-fail",
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset(),
    )
    with sf() as session:
        with pytest.raises(PersistenceError, match="audit store down"):
            PaymentService.propose_payment(
                session,
                PaymentPropose(
                    idempotency_key="rem3-audit-fail",
                    invoice_id=inv_id,
                    beneficiary_id=ben_id,
                    source_account_id=op_id,
                    amount_minor=1_000_00,
                    currency="INR",
                ),
                principal,
                policy_config=_policy_config(),
                rate_limit_config=_HIGH_RATE_LIMIT,
            )


# ---------------------------------------------------------------------------
# Issue 4 — Authorization before protected-resource locking & enumeration resistance
# ---------------------------------------------------------------------------


def test_unauthorized_and_nonexistent_accounts_return_identical_404_without_resource_queries(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
) -> None:
    """Unauthorized, empty-scope, and nonexistent accounts are indistinguishable via HTTP."""
    engine, sf = sqlite_session_factory
    with sf() as session:
        real_acct, ben, inv = _seed_entities(session)
        real_acct_id, ben_id, inv_id = real_acct.id, ben.id, inv.id

    missing_acct_id = uuid.uuid4()
    token_empty = "token-issue4-empty-scope-0001"
    token_missing_allowed = "token-issue4-missing-acct-0002"

    app = create_app(
        settings=Settings(
            environment="test",
            database_url=None,
            proposal_attempt_limit=100,
            proposal_attempt_window_seconds=60,
            auth_principals=(
                AuthPrincipalConfig(
                    principal_id="agent-empty",
                    principal_type="agent_service",
                    token_digests=(SecretStr(hash_bearer_token(token_empty)),),
                    authorized_account_ids=(),
                ),
                AuthPrincipalConfig(
                    principal_id="agent-stale-acl",
                    principal_type="agent_service",
                    token_digests=(SecretStr(hash_bearer_token(token_missing_allowed)),),
                    authorized_account_ids=(missing_acct_id,),
                ),
            ),
            _env_file=None,
        ),
        policy_config=_policy_config(),
    )
    app.state.db_engine = engine
    app.state.session_factory = sf

    captured_sql: list[str] = []

    def _capture(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        captured_sql.append(statement)

    with TestClient(app) as client:
        event.listen(engine, "before_cursor_execute", _capture)
        try:
            r_unauth = client.post(
                "/api/v1/payments",
                headers={"Authorization": f"Bearer {token_empty}"},
                json={
                    "idempotency_key": "issue4-unauth-real",
                    "invoice_id": str(uuid.uuid4()),
                    "beneficiary_id": str(uuid.uuid4()),
                    "source_account_id": str(real_acct_id),
                    "amount_minor": 1_000_00,
                    "currency": "INR",
                },
            )
        finally:
            event.remove(engine, "before_cursor_execute", _capture)

        r_nonexistent = client.post(
            "/api/v1/payments",
            headers={"Authorization": f"Bearer {token_missing_allowed}"},
            json={
                "idempotency_key": "issue4-nonexistent",
                "invoice_id": str(inv_id),
                "beneficiary_id": str(ben_id),
                "source_account_id": str(missing_acct_id),
                "amount_minor": 1_000_00,
                "currency": "INR",
            },
        )

    assert r_unauth.status_code == 404
    assert r_nonexistent.status_code == 404
    assert r_unauth.json() == {"detail": SOURCE_ACCOUNT_UNAVAILABLE_MESSAGE}
    assert r_nonexistent.json() == r_unauth.json()

    # Unauthorized request must never query accounts, invoices, beneficiaries, or payments.
    joined_sql = "\n".join(captured_sql).lower()
    assert "from accounts" not in joined_sql
    assert "from invoices" not in joined_sql
    assert "from beneficiaries" not in joined_sql
    assert "from payments" not in joined_sql


# ---------------------------------------------------------------------------
# Issue 5 — Proposal-attempt volume protection & bounded audit emission
# ---------------------------------------------------------------------------


def test_proposal_rate_limit_counts_rejected_attempts_bounds_audits_and_fails_closed(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rate limiter counts rejected attempts, caps rate-limit audits to 1/window, and fails closed."""
    _, sf = sqlite_session_factory
    base_time = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    current_time = [base_time]
    monkeypatch.setattr(clock, "utc_now", lambda: current_time[0])

    cfg = ProposalRateLimitConfig(max_attempts=3, window_seconds=60)
    actor = ActorContext(actor_type=PrincipalType.AGENT_SERVICE, actor_id="agent-rl-1")

    # 1. Missing config fails closed.
    with sf() as session:
        with pytest.raises(ProposalRateLimitUnavailableError):
            ProposalRateLimitService.consume_attempt(
                session, actor=actor, config=None
            )

    # 2. First 3 attempts allowed (even if they represent rejected proposals).
    for _ in range(3):
        with sf() as session:
            ProposalRateLimitService.consume_attempt(session, actor=actor, config=cfg)

    # 3. Attempts 4, 5, 6 in same window are rejected with RateLimitExceededError,
    #    and emit EXACTLY ONE payment.proposal.rate_limited audit event.
    for _ in range(3):
        with sf() as session:
            with pytest.raises(RateLimitExceededError) as exc_info:
                ProposalRateLimitService.consume_attempt(
                    session, actor=actor, config=cfg
                )
            assert exc_info.value.retry_after_seconds >= 1

    with sf() as session:
        rl_audits = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "payment.proposal.rate_limited"
                )
            ).all()
        )
        assert len(rl_audits) == 1
        assert rl_audits[0].outcome == AuditOutcome.DENIED.value
        assert rl_audits[0].details["audit_bounded_per_window"] is True
        # Fixed cardinality: strictly 1 row per principal.
        assert session.scalar(select(func.count(ProposalAttemptWindow.principal_id))) == 1

    # 4. Advancing past 2x window resets the sliding counter and allows new attempts.
    current_time[0] = base_time + timedelta(seconds=125)
    with sf() as session:
        ProposalRateLimitService.consume_attempt(session, actor=actor, config=cfg)

    # 5. Sliding-window rollover prevents double-limit burst right across 1x window boundary.
    actor_burst = ActorContext(
        actor_type=PrincipalType.OPERATOR, actor_id="op-burst-check"
    )
    current_time[0] = base_time + timedelta(seconds=200)
    for _ in range(3):
        with sf() as session:
            ProposalRateLimitService.consume_attempt(
                session, actor=actor_burst, config=cfg
            )
    # 1 second into next window: weighted previous = floor(3 * 59 / 60) = 2; 2 + 1 == 3 allowed, 4th denied.
    current_time[0] = base_time + timedelta(seconds=261)
    with sf() as session:
        ProposalRateLimitService.consume_attempt(
            session, actor=actor_burst, config=cfg
        )
    with sf() as session:
        with pytest.raises(RateLimitExceededError):
            ProposalRateLimitService.consume_attempt(
                session, actor=actor_burst, config=cfg
            )

    # 6. Clock regression fails closed.
    current_time[0] = base_time + timedelta(seconds=100)
    with sf() as session:
        with pytest.raises(ProposalRateLimitUnavailableError):
            ProposalRateLimitService.consume_attempt(
                session, actor=actor_burst, config=cfg
            )

    # 7. DB failure during evaluation fails closed (never allows unlimited proposals).
    def _boom_execute(*_args: Any, **_kwargs: Any) -> Any:
        raise OperationalError("SELECT 1", {}, Exception("db unavailable"))

    monkeypatch.setattr(Session, "scalar", _boom_execute)
    with sf() as session:
        with pytest.raises(ProposalRateLimitUnavailableError):
            ProposalRateLimitService.consume_attempt(
                session, actor=actor, config=cfg
            )


# ---------------------------------------------------------------------------
# Issue 6 — Bounded-memory multi-batch audit hash-chain verification
# ---------------------------------------------------------------------------


def test_verify_chain_across_multiple_batches_and_boundaries(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
) -> None:
    """verify_chain validates empty, exact-multiple, partial, and tampered multi-batch chains."""
    _, sf = sqlite_session_factory

    with sf() as session:
        empty = AuditService.verify_chain(session, batch_size=2)
        assert empty.is_valid is True
        assert empty.checked_events == 0
        assert empty.latest_seq is None
        assert empty.latest_event_hash is None

        with pytest.raises(ValueError, match="positive integer"):
            AuditService.verify_chain(session, batch_size=0)

        for idx in range(7):
            AuditService.record_event(
                session,
                AuditEventCreate(
                    event_type="audit.batch.probe",
                    outcome=AuditOutcome.INFO,
                    actor_type="system",
                    actor_id="test-batch",
                    details={"index": idx},
                ),
            )

        # Verify across multiple batch sizes including exact boundary and batch_size=1.
        for size in (1, 2, 3, 7, 10):
            res = AuditService.verify_chain(session, batch_size=size)
            assert res.is_valid is True
            assert res.checked_events == 7
            assert res.latest_seq == 7
            assert res.latest_event_hash is not None

        # Tamper with event at batch boundary (seq=4) and confirm detection under batch_size=3.
        boundary_ev = session.scalar(select(AuditEvent).where(AuditEvent.seq == 4))
        assert boundary_ev is not None
        boundary_ev.details = {"index": 999}
        session.commit()

        tampered = AuditService.verify_chain(session, batch_size=3)
        assert tampered.is_valid is False
        assert tampered.checked_events == 3
        assert tampered.latest_seq == 3
        assert "seq 4" in (tampered.error_message or "")


def test_rate_limiter_samples_clock_after_acquiring_locks(
    sqlite_session_factory: tuple[Engine, sessionmaker[Session]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """clock.utc_now() must be evaluated after acquiring rate-limit DB locks."""
    from app import clock as clock_mod
    from app.services import proposal_rate_limit_service as rl_mod

    _, sf = sqlite_session_factory
    events: list[str] = []
    orig_sessionmaker = rl_mod.sessionmaker
    orig_utc_now = clock_mod.utc_now

    def _recording_sessionmaker(*args: Any, **kwargs: Any) -> Any:
        factory = orig_sessionmaker(*args, **kwargs)

        def _wrapped_factory() -> Session:
            sess = factory()
            orig_scalar = sess.scalar

            def _wrapped_scalar(stmt: Any, *s_args: Any, **s_kwargs: Any) -> Any:
                events.append("lock_query")
                return orig_scalar(stmt, *s_args, **s_kwargs)

            sess.scalar = _wrapped_scalar  # type: ignore[method-assign]
            return sess

        return _wrapped_factory

    def _recording_utc_now() -> Any:
        events.append("utc_now")
        return orig_utc_now()

    monkeypatch.setattr(rl_mod, "sessionmaker", _recording_sessionmaker)
    monkeypatch.setattr(clock_mod, "utc_now", _recording_utc_now)

    actor = ActorContext(actor_type=PrincipalType.AGENT_SERVICE, actor_id="agent-lock-order")
    with sf() as session:
        ProposalRateLimitService.consume_attempt(
            session,
            actor=actor,
            config=ProposalRateLimitConfig(max_attempts=5, window_seconds=60),
        )

    assert events == ["lock_query", "utc_now"]
