"""Tests for Stage 3 GET /api/v1/audit-events/verify endpoint."""

from collections.abc import Generator
from typing import Any

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy import event, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.auth import PrincipalType, hash_bearer_token
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, create_db_engine, create_session_factory, get_db
from app.main import create_app
from app.models import AuditEvent
from app.models.enums import AuditOutcome
from app.schemas.audit import AuditEventCreate
from app.services.audit_service import AuditService

_TEST_TOKENS: dict[str, str] = {
    "agent_service": "audit-verify-agent-token-0123456789abcdef",
    "operator": "audit-verify-operator-token-0123456789abc",
    "approver": "audit-verify-approver-token-0123456789abc",
    "admin": "audit-verify-admin-token-0123456789abcdef",
    "evaluator_readonly": "audit-verify-eval-token-0123456789abcd",
}


def _auth_header(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {_TEST_TOKENS[role]}"}


def _build_settings() -> Settings:
    principals = (
        AuthPrincipalConfig(
            principal_id="agent-1",
            principal_type=PrincipalType.AGENT_SERVICE.value,
            token_digests=(SecretStr(hash_bearer_token(_TEST_TOKENS["agent_service"])),),
        ),
        AuthPrincipalConfig(
            principal_id="op-1",
            principal_type=PrincipalType.OPERATOR.value,
            token_digests=(SecretStr(hash_bearer_token(_TEST_TOKENS["operator"])),),
        ),
        AuthPrincipalConfig(
            principal_id="appr-1",
            principal_type=PrincipalType.APPROVER.value,
            token_digests=(SecretStr(hash_bearer_token(_TEST_TOKENS["approver"])),),
        ),
        AuthPrincipalConfig(
            principal_id="admin-1",
            principal_type=PrincipalType.ADMIN.value,
            token_digests=(SecretStr(hash_bearer_token(_TEST_TOKENS["admin"])),),
        ),
        AuthPrincipalConfig(
            principal_id="eval-1",
            principal_type=PrincipalType.EVALUATOR_READONLY.value,
            token_digests=(
                SecretStr(hash_bearer_token(_TEST_TOKENS["evaluator_readonly"])),
            ),
        ),
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=principals,
        _env_file=None,
    )


@pytest.fixture
def audit_verify_env() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    engine = create_db_engine(
        Settings(database_url=SecretStr("sqlite+pysqlite:///:memory:"), _env_file=None)
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = create_session_factory(engine)
    application = create_app(settings=_build_settings())

    def _override_get_db() -> Generator[Session, None, None]:
        session = session_factory()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    application.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(application) as client:
            yield client, session_factory
    finally:
        application.dependency_overrides.clear()
        engine.dispose()


def test_audit_verify_authentication_and_rbac_authorization(
    audit_verify_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Enforces 401 unauthenticated, 403 for agent_service, and 200 for audit:read roles."""
    client, session_factory = audit_verify_env

    # Unauthenticated / invalid bearer token -> 401
    assert client.get("/api/v1/audit-events/verify").status_code == 401
    assert (
        client.get(
            "/api/v1/audit-events/verify",
            headers={"Authorization": "Bearer invalid-token"},
        ).status_code
        == 401
    )

    # agent_service lacks audit:read -> 403 (and audited denial recorded)
    denied = client.get(
        "/api/v1/audit-events/verify",
        headers=_auth_header("agent_service"),
    )
    assert denied.status_code == 403

    # Authorized roles (operator, approver, admin, evaluator_readonly) -> 200
    for role in ("operator", "approver", "admin", "evaluator_readonly"):
        res = client.get("/api/v1/audit-events/verify", headers=_auth_header(role))
        assert res.status_code == 200
        body = res.json()
        assert body["is_valid"] is True

    with session_factory() as session:
        denied_events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.event_type == "auth.authorization.denied",
                    AuditEvent.actor_type == "agent_service",
                )
            ).all()
        )
        assert len(denied_events) == 1


def test_audit_verify_empty_chain_and_read_only_semantics(
    audit_verify_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Empty chain returns documented valid zero-count state without mutating audit_events."""
    client, session_factory = audit_verify_env

    res = client.get("/api/v1/audit-events/verify", headers=_auth_header("admin"))
    assert res.status_code == 200
    assert res.json() == {
        "is_valid": True,
        "checked_events": 0,
        "latest_seq": None,
        "latest_event_hash": None,
        "error_message": None,
    }

    with session_factory() as session:
        assert list(session.scalars(select(AuditEvent)).all()) == []


def test_audit_verify_valid_chain_and_no_mutation(
    audit_verify_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Valid chain returns is_valid=True with latest seq/hash and never mutates audit_events."""
    client, session_factory = audit_verify_env

    with session_factory() as session:
        e1 = AuditService.record_event(
            session,
            AuditEventCreate(
                event_type="seed.account.created",
                outcome=AuditOutcome.ALLOWED,
                actor_type="system",
                actor_id="bank-seeder",
                details={"step": 1},
            ),
        )
        e2 = AuditService.record_event(
            session,
            AuditEventCreate(
                event_type="seed.beneficiary.created",
                outcome=AuditOutcome.ALLOWED,
                actor_type="system",
                actor_id="bank-seeder",
                details={"step": 2},
            ),
        )
        before_snapshot = [
            (e1.id, e1.seq, e1.prev_hash, e1.event_hash),
            (e2.id, e2.seq, e2.prev_hash, e2.event_hash),
        ]
        expected_hash = e2.event_hash

    res = client.get(
        "/api/v1/audit-events/verify",
        headers=_auth_header("evaluator_readonly"),
    )
    assert res.status_code == 200
    assert res.json() == {
        "is_valid": True,
        "checked_events": 2,
        "latest_seq": 2,
        "latest_event_hash": expected_hash,
        "error_message": None,
    }

    with session_factory() as session:
        rows = list(
            session.scalars(select(AuditEvent).order_by(AuditEvent.seq.asc())).all()
        )
        after_snapshot = [(r.id, r.seq, r.prev_hash, r.event_hash) for r in rows]
        assert after_snapshot == before_snapshot


def test_audit_verify_detects_tampered_chain(
    audit_verify_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Tampering with stored audit event fields causes verify endpoint to report failure."""
    client, session_factory = audit_verify_env

    with session_factory() as session:
        AuditService.record_event(
            session,
            AuditEventCreate(
                event_type="payment.proposed",
                outcome=AuditOutcome.INFO,
                actor_type="operator",
                actor_id="op-1",
                details={"amount_minor": 1000},
            ),
        )
        AuditService.record_event(
            session,
            AuditEventCreate(
                event_type="gateway.payment.allowed",
                outcome=AuditOutcome.ALLOWED,
                actor_type="system",
                actor_id="bank-gateway",
                details={"verdict": "allow"},
            ),
        )
        # Simulate tampering directly in SQLite (no PG append-only triggers in unit DB).
        session.execute(
            text("UPDATE audit_events SET outcome = 'denied' WHERE seq = 2")
        )
        session.commit()

    res = client.get("/api/v1/audit-events/verify", headers=_auth_header("approver"))
    assert res.status_code == 200
    body = res.json()
    assert body["is_valid"] is False
    assert body["checked_events"] == 1
    assert body["latest_seq"] == 1
    assert body["error_message"] == "Event digest mismatch at seq 2."


def test_audit_verify_database_failure_never_reports_success(
    audit_verify_env: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Database failures map to sanitized HTTP 500 without leaking SQL or returning is_valid=True."""
    client, _ = audit_verify_env
    application = client.app

    class _BrokenSession:
        def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            raise OperationalError("SELECT 1", {}, Exception("secret-pg-conn-failure"))

        def scalars(self, *_args: Any, **_kwargs: Any) -> Any:
            raise OperationalError("SELECT 1", {}, Exception("secret-pg-conn-failure"))

    def _broken_db() -> Generator[Any, None, None]:
        yield _BrokenSession()

    original_override = application.dependency_overrides[get_db]  # type: ignore[attr-defined]
    application.dependency_overrides[get_db] = _broken_db  # type: ignore[attr-defined]
    try:
        res = client.get("/api/v1/audit-events/verify", headers=_auth_header("admin"))
    finally:
        application.dependency_overrides[get_db] = original_override  # type: ignore[attr-defined]

    assert res.status_code == 500
    assert res.json() == {
        "detail": "Database operation failed due to an internal persistence error."
    }
    assert "secret-pg-conn-failure" not in res.text
    assert "is_valid" not in res.text
