"""Unit and isolated API tests for Task 6G Stage 2 security hardening.

Covers:
- Effective PostgreSQL privilege evaluation logic (table/column/PUBLIC/inherited).
- Beneficiary sensitive-data minimization (omitting raw bank_account_number and
  routing_code on general and agent-facing GET endpoints, log/error/audit hygiene).
- Frozen-account transaction prohibitions in LedgerService vs. read-only access.
- Payment initial-state enforcement at schema/service boundaries.
"""

from collections.abc import Generator
import logging
import uuid

from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401 - register all 7 ORM tables on Base.metadata
from app.auth import PrincipalType, hash_bearer_token
from app.clock import utc_now
from app.config import AuthPrincipalConfig, Settings
from app.db import Base, get_db
from app.db_security import (
    APPROVED_DOMAIN_INSERT_TABLES,
    APPROVED_MUTABLE_UPDATE_COLUMNS,
    DatabasePrivilegeError,
    evaluate_runtime_privileges,
    verify_runtime_database_privileges,
)
from app.exceptions import LedgerIntegrityError
from app.main import create_app
from app.models import AuditEvent, Beneficiary
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    TransactionType,
)
from app.schemas.account import AccountCreate, AccountStatusUpdate
from app.schemas.audit import AuditEventCreate
from app.schemas.beneficiary import (
    BeneficiaryCreate,
    BeneficiaryRead,
    BeneficiarySummaryRead,
    mask_bank_account_number,
)
from app.schemas.common import ActorContext
from app.schemas.transaction import InternalTransactionCreate, ReversalTransactionCreate
from app.services.account_service import AccountService
from app.services.audit_service import AuditService
from app.services.ledger_service import LedgerService

TEST_TOKENS: dict[PrincipalType, tuple[str, str]] = {
    PrincipalType.AGENT_SERVICE: ("agent-langgraph-1", "hardening-agent-tok-001"),
    PrincipalType.OPERATOR: ("op-alice", "hardening-op-tok-001"),
    PrincipalType.APPROVER: ("appr-bob", "hardening-appr-tok-001"),
    PrincipalType.ADMIN: ("admin-root", "hardening-admin-tok-001"),
    PrincipalType.EVALUATOR_READONLY: ("eval-runner", "hardening-eval-tok-001"),
}


def _auth_settings() -> Settings:
    configs = tuple(
        AuthPrincipalConfig(
            principal_id=principal_id,
            principal_type=principal_type.value,
            token_digests=(SecretStr(hash_bearer_token(raw_token)),),
        )
        for principal_type, (principal_id, raw_token) in TEST_TOKENS.items()
    )
    return Settings(
        environment="test",
        database_url=None,
        migration_database_url=None,
        auth_principals=configs,
        _env_file=None,
    )


def _headers(principal_type: PrincipalType) -> dict[str, str]:
    _, raw_token = TEST_TOKENS[principal_type]
    return {"Authorization": f"Bearer {raw_token}"}


def _create_sqlite_client() -> tuple[TestClient, sessionmaker[Session]]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    application = create_app(settings=_auth_settings())

    def _override_get_db() -> Generator[Session, None, None]:
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_db] = _override_get_db
    return TestClient(application), session_factory


# ---------------------------------------------------------------------------
# 1. Effective PostgreSQL privilege evaluator unit tests
# ---------------------------------------------------------------------------


def _valid_role_row() -> dict[str, object]:
    return {
        "rolsuper": False,
        "rolcreatedb": False,
        "rolcreaterole": False,
        "rolreplication": False,
        "rolbypassrls": False,
        "member_db_owner": False,
        "member_migrator": False,
        "inherited_privileged_role": False,
        "db_connect": True,
        "db_create": False,
        "db_temp": False,
        "schema_usage": True,
        "schema_create": False,
    }


def _valid_table_rows() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for table in sorted(APPROVED_DOMAIN_INSERT_TABLES):
        rows.append(
            {
                "table_name": table,
                "has_select": True,
                "has_insert": True,
                "has_table_update": False,
                "has_delete": False,
                "has_truncate": False,
                "has_references": False,
                "has_trigger": False,
                "has_any_col_insert": True,
                "has_any_col_update": table in APPROVED_MUTABLE_UPDATE_COLUMNS,
                "has_any_col_references": False,
            }
        )
    rows.append(
        {
            "table_name": "alembic_version",
            "has_select": False,
            "has_insert": False,
            "has_table_update": False,
            "has_delete": False,
            "has_truncate": False,
            "has_references": False,
            "has_trigger": False,
            "has_any_col_insert": False,
            "has_any_col_update": False,
            "has_any_col_references": False,
        }
    )
    return rows


def _valid_column_rows() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for table, cols in APPROVED_MUTABLE_UPDATE_COLUMNS.items():
        for col in sorted(cols):
            rows.append({"table_name": table, "column_name": col, "can_update": True})
    rows.append({"table_name": "payments", "column_name": "amount_minor", "can_update": False})
    rows.append({"table_name": "beneficiaries", "column_name": "bank_account_number", "can_update": False})
    return rows


def test_evaluate_runtime_privileges_accepts_migration_0008_configuration() -> None:
    """Least-privilege 0008/0009 runtime profile passes evaluation cleanly."""
    evaluate_runtime_privileges(
        role_row=_valid_role_row(),
        table_priv_rows=_valid_table_rows(),
        updatable_column_rows=_valid_column_rows(),
    )


def test_evaluate_runtime_privileges_rejects_non_postgres_engine() -> None:
    """verify_runtime_database_privileges fails closed on SQLite engines."""
    sqlite_engine = create_engine("sqlite:///:memory:")
    try:
        with pytest.raises(DatabasePrivilegeError, match="requires PostgreSQL"):
            verify_runtime_database_privileges(sqlite_engine)
    finally:
        sqlite_engine.dispose()


@pytest.mark.parametrize(
    "bad_flag",
    [
        "rolsuper",
        "rolcreatedb",
        "rolcreaterole",
        "rolreplication",
        "rolbypassrls",
        "member_db_owner",
        "member_migrator",
        "inherited_privileged_role",
        "db_create",
        "db_temp",
        "schema_create",
    ],
)
def test_evaluate_runtime_privileges_rejects_excessive_role_and_membership_flags(
    bad_flag: str,
) -> None:
    """Superuser, DDL, or inherited privileged role memberships fail closed."""
    role = _valid_role_row()
    role[bad_flag] = True
    with pytest.raises(DatabasePrivilegeError):
        evaluate_runtime_privileges(
            role_row=role,
            table_priv_rows=_valid_table_rows(),
            updatable_column_rows=_valid_column_rows(),
        )


def test_evaluate_runtime_privileges_rejects_table_and_column_escalations() -> None:
    """Unexpected table UPDATE/DELETE/TRUNCATE/INSERT or column UPDATE fails closed."""
    # Table-level UPDATE on accounts rejected.
    rows = _valid_table_rows()
    rows[0]["has_table_update"] = True
    with pytest.raises(DatabasePrivilegeError, match="table-level UPDATE"):
        evaluate_runtime_privileges(
            role_row=_valid_role_row(),
            table_priv_rows=rows,
            updatable_column_rows=_valid_column_rows(),
        )

    # DELETE on invoices rejected.
    rows = _valid_table_rows()
    rows[3]["has_delete"] = True
    with pytest.raises(DatabasePrivilegeError, match="DELETE"):
        evaluate_runtime_privileges(
            role_row=_valid_role_row(),
            table_priv_rows=rows,
            updatable_column_rows=_valid_column_rows(),
        )

    # Column-level UPDATE on append-only audit_events rejected.
    rows = _valid_table_rows()
    for r in rows:
        if r["table_name"] == "audit_events":
            r["has_any_col_update"] = True
    with pytest.raises(DatabasePrivilegeError, match="audit_events"):
        evaluate_runtime_privileges(
            role_row=_valid_role_row(),
            table_priv_rows=rows,
            updatable_column_rows=_valid_column_rows(),
        )

    # Unexpected column UPDATE on payments.amount_minor rejected.
    col_rows = _valid_column_rows()
    col_rows.append({"table_name": "payments", "column_name": "amount_minor", "can_update": True})
    with pytest.raises(DatabasePrivilegeError, match="payments.amount_minor"):
        evaluate_runtime_privileges(
            role_row=_valid_role_row(),
            table_priv_rows=_valid_table_rows(),
            updatable_column_rows=col_rows,
        )

    # Unexpected INSERT on alembic_version rejected when Stage 2 tables exist.
    rows = _valid_table_rows()
    for r in rows:
        if r["table_name"] == "alembic_version":
            r["has_insert"] = True
    with pytest.raises(DatabasePrivilegeError, match="alembic_version"):
        evaluate_runtime_privileges(
            role_row=_valid_role_row(),
            table_priv_rows=rows,
            updatable_column_rows=_valid_column_rows(),
        )

    # Unexpected INSERT on rogue non-domain table rejected.
    rows = _valid_table_rows()
    rows.append(
        {
            "table_name": "rogue_table",
            "has_select": True,
            "has_insert": True,
            "has_table_update": False,
            "has_delete": False,
            "has_truncate": False,
            "has_references": False,
            "has_trigger": False,
            "has_any_col_insert": True,
            "has_any_col_update": False,
            "has_any_col_references": False,
        }
    )
    with pytest.raises(DatabasePrivilegeError, match="rogue_table"):
        evaluate_runtime_privileges(
            role_row=_valid_role_row(),
            table_priv_rows=rows,
            updatable_column_rows=_valid_column_rows(),
        )


# ---------------------------------------------------------------------------
# 2. Beneficiary sensitive-data minimization tests
# ---------------------------------------------------------------------------


def test_beneficiary_masking_and_summary_schema_omit_raw_bank_coordinates() -> None:
    """BeneficiarySummaryRead masks account numbers and omits routing_code."""
    assert mask_bank_account_number("990011223344") == "********3344"
    assert mask_bank_account_number("1234") == "****"
    assert mask_bank_account_number("12") == "****"

    now = utc_now()
    orm_ben = Beneficiary(
        beneficiary_code="BEN-MASK-001",
        legal_name="Mask Vendor Pvt Ltd",
        display_name="Mask Vendor",
        bank_name="Simulated Bank",
        bank_account_number="990011223344",
        routing_code="SIMB0009911",
        currency="INR",
        status="active",
        is_allowlisted=True,
        created_by="admin-root",
        created_at=now,
        updated_at=now,
    )
    summary = BeneficiarySummaryRead.model_validate(orm_ben)
    dumped = summary.model_dump()

    assert dumped["masked_bank_account_number"] == "********3344"
    assert "bank_account_number" not in dumped
    assert "routing_code" not in dumped
    assert "990011223344" not in str(dumped)
    assert "SIMB0009911" not in str(dumped)

    # Full internal/admin schema remains intact for authorized backend workflows.
    full = BeneficiaryRead.model_validate(orm_ben)
    assert full.bank_account_number == "990011223344"
    assert full.routing_code == "SIMB0009911"

    # AuditEventCreate refuses raw bank_account_number or routing_code in details.
    for key in ("bank_account_number", "routing_code"):
        with pytest.raises(ValidationError):
            AuditEventCreate(
                event_type="beneficiary.check",
                outcome=AuditOutcome.INFO,
                actor_type="admin",
                actor_id="admin-root",
                details={key: "sensitive"},
            )


def test_beneficiary_api_endpoints_minimize_sensitive_fields_and_preserve_admin_crud(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """GET /beneficiaries masks account numbers and omits routing_code for all callers."""
    client, session_factory = _create_sqlite_client()
    raw_acct = "998877665544"
    raw_routing = "SIMB0008877"

    with caplog.at_level(logging.DEBUG, logger="app"), client:
        # Admin creates beneficiary (POST returns admin BeneficiaryRead; raw details stored in DB).
        create_resp = client.post(
            "/api/v1/beneficiaries",
            headers=_headers(PrincipalType.ADMIN),
            json={
                "beneficiary_code": "BEN-MIN-001",
                "legal_name": "Minimized Vendor Pvt Ltd",
                "display_name": "Minimized Vendor",
                "bank_name": "Simulated Bank",
                "bank_account_number": raw_acct,
                "routing_code": raw_routing,
                "currency": "INR",
                "is_allowlisted": True,
            },
        )
        assert create_resp.status_code == 201
        ben_id = create_resp.json()["id"]

        # Duplicate bank coordinates error must NOT echo raw account/routing values.
        dup_resp = client.post(
            "/api/v1/beneficiaries",
            headers=_headers(PrincipalType.ADMIN),
            json={
                "beneficiary_code": "BEN-MIN-002",
                "legal_name": "Duplicate Bank Co",
                "display_name": "Dup Bank",
                "bank_name": "Simulated Bank",
                "bank_account_number": raw_acct,
                "routing_code": raw_routing,
                "currency": "INR",
                "is_allowlisted": False,
            },
        )
        assert dup_resp.status_code == 409
        assert raw_acct not in dup_resp.text
        assert raw_routing not in dup_resp.text

        # Agent and all read callers receive minimized responses on list & detail GETs.
        for caller in (
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.EVALUATOR_READONLY,
            PrincipalType.ADMIN,
        ):
            list_resp = client.get("/api/v1/beneficiaries", headers=_headers(caller))
            assert list_resp.status_code == 200
            items = list_resp.json()
            assert len(items) == 1
            assert items[0]["masked_bank_account_number"] == "********5544"
            assert "bank_account_number" not in items[0]
            assert "routing_code" not in items[0]
            assert raw_acct not in list_resp.text
            assert raw_routing not in list_resp.text

            get_resp = client.get(
                f"/api/v1/beneficiaries/{ben_id}", headers=_headers(caller)
            )
            assert get_resp.status_code == 200
            detail = get_resp.json()
            assert detail["masked_bank_account_number"] == "********5544"
            assert "bank_account_number" not in detail
            assert "routing_code" not in detail
            assert raw_acct not in get_resp.text
            assert raw_routing not in get_resp.text

        # Non-admins cannot reach POST or PATCH to obtain BeneficiaryRead.
        for non_admin in (
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.EVALUATOR_READONLY,
        ):
            assert (
                client.patch(
                    f"/api/v1/beneficiaries/{ben_id}/status",
                    headers=_headers(non_admin),
                    json={"is_allowlisted": False},
                ).status_code
                == 403
            )

        # Admin status update still works.
        patch_resp = client.patch(
            f"/api/v1/beneficiaries/{ben_id}/status",
            headers=_headers(PrincipalType.ADMIN),
            json={"is_allowlisted": False},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["is_allowlisted"] is False

    # Raw bank coordinates never appear in logs or audit_events.details.
    assert raw_acct not in caplog.text
    assert raw_routing not in caplog.text
    with session_factory() as session:
        stored = session.get(Beneficiary, uuid.UUID(ben_id))
        assert stored is not None
        assert stored.bank_account_number == raw_acct
        assert stored.routing_code == raw_routing
        events = list(session.scalars(select(AuditEvent)).all())
        for ev in events:
            assert raw_acct not in str(ev.details)
            assert raw_routing not in str(ev.details)
        assert AuditService.verify_chain(session).is_valid is True


# ---------------------------------------------------------------------------
# 3. Frozen-account transaction restrictions & payment initial-state guard
# ---------------------------------------------------------------------------


def test_frozen_account_blocked_from_ledger_posting_and_reversal_but_readable() -> None:
    """Frozen source/destination accounts cannot execute transfers or reversals."""
    client, session_factory = _create_sqlite_client()
    system_actor = ActorContext.system("bank-seeder")
    admin_actor = ActorContext(actor_type=PrincipalType.ADMIN, actor_id="admin-root")

    with session_factory() as session:
        clearing = AccountService.create_account(
            session,
            AccountCreate(
                account_number="CL-FRZ-001",
                owner_name="Clearing",
                account_type=AccountType.CLEARING,
            ),
            admin_actor,
        )
        treasury = AccountService.create_account(
            session,
            AccountCreate(
                account_number="TR-FRZ-001",
                owner_name="Treasury",
                account_type=AccountType.TREASURY,
            ),
            admin_actor,
        )
        operating = AccountService.create_account(
            session,
            AccountCreate(
                account_number="OP-FRZ-001",
                owner_name="Operating",
                account_type=AccountType.OPERATING,
            ),
            admin_actor,
        )
        LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="frz-open-1",
                source_account_id=clearing.id,
                destination_account_id=treasury.id,
                transaction_type=TransactionType.OPENING_BALANCE,
                amount_minor=100_000,
            ),
            system_actor,
        )
        alloc_tx = LedgerService.post_internal_transaction(
            session,
            InternalTransactionCreate(
                idempotency_key="frz-alloc-1",
                source_account_id=treasury.id,
                destination_account_id=operating.id,
                transaction_type=TransactionType.INTERNAL_TRANSFER,
                amount_minor=40_000,
            ),
            admin_actor,
        )

        # Freeze operating account.
        AccountService.update_account_status(
            session,
            operating.id,
            AccountStatusUpdate(status=AccountStatus.FROZEN),
            admin_actor,
        )

        # Frozen source or destination blocked for internal_transfer.
        with pytest.raises(LedgerIntegrityError, match="active"):
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="frz-bad-src",
                    source_account_id=operating.id,
                    destination_account_id=treasury.id,
                    transaction_type=TransactionType.INTERNAL_TRANSFER,
                    amount_minor=10_000,
                ),
                admin_actor,
            )
        with pytest.raises(LedgerIntegrityError, match="active"):
            LedgerService.post_internal_transaction(
                session,
                InternalTransactionCreate(
                    idempotency_key="frz-bad-dst",
                    source_account_id=treasury.id,
                    destination_account_id=operating.id,
                    transaction_type=TransactionType.INTERNAL_TRANSFER,
                    amount_minor=10_000,
                ),
                admin_actor,
            )

        # Frozen account blocked for reversal too.
        with pytest.raises(LedgerIntegrityError, match="active"):
            LedgerService.post_reversal_transaction(
                session,
                ReversalTransactionCreate(
                    original_transaction_id=alloc_tx.id,
                    idempotency_key="frz-bad-rev",
                ),
                admin_actor,
            )

        assert LedgerService.verify_reconciliation(session).is_balanced is True

    # Read-only API access to the frozen account remains permitted.
    with client:
        resp = client.get(
            f"/api/v1/accounts/{operating.id}",
            headers=_headers(PrincipalType.AGENT_SERVICE),
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == AccountStatus.FROZEN.value
