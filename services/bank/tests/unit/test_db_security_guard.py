"""Unit tests for the Bank Service fail-closed startup privilege guard."""

from contextlib import contextmanager
from typing import Any

from fastapi.testclient import TestClient
from pydantic import SecretStr
import pytest
from sqlalchemy.exc import OperationalError

from app.config import Settings
from app.db_security import DatabasePrivilegeError, verify_runtime_database_privileges
from app.main import create_app


class _FakeResult:
    def __init__(
        self,
        *,
        first_row: dict[str, Any] | None = None,
        all_rows: list[dict[str, Any]] | None = None,
    ) -> None:
        self._first_row = first_row
        self._all_rows = all_rows or []

    def mappings(self) -> "_FakeResult":
        return self

    def first(self) -> dict[str, Any] | None:
        return self._first_row

    def all(self) -> list[dict[str, Any]]:
        return self._all_rows


class _FakeConnection:
    def __init__(
        self,
        *,
        role_row: dict[str, Any] | None,
        table_priv_rows: list[dict[str, Any]] | None = None,
        updatable_column_rows: list[dict[str, Any]] | None = None,
        raise_error: Exception | None = None,
    ) -> None:
        self._role_row = role_row
        self._table_priv_rows = table_priv_rows or []
        self._updatable_column_rows = updatable_column_rows or []
        self._raise_error = raise_error

    def execute(self, statement: Any, _params: dict[str, Any] | None = None) -> _FakeResult:
        if self._raise_error is not None:
            raise self._raise_error
        sql_text = str(statement)
        if "FROM pg_catalog.pg_roles" in sql_text:
            return _FakeResult(first_row=self._role_row)
        if "FROM pg_catalog.pg_tables" in sql_text:
            return _FakeResult(all_rows=self._table_priv_rows)
        if "FROM information_schema.columns" in sql_text:
            return _FakeResult(all_rows=self._updatable_column_rows)
        return _FakeResult(all_rows=[])


class _FakeDialect:
    def __init__(self, name: str = "postgresql") -> None:
        self.name = name


class _FakeEngine:
    def __init__(
        self,
        *,
        dialect_name: str = "postgresql",
        role_row: dict[str, Any] | None = None,
        table_priv_rows: list[dict[str, Any]] | None = None,
        updatable_column_rows: list[dict[str, Any]] | None = None,
        raise_error: Exception | None = None,
    ) -> None:
        self.dialect = _FakeDialect(dialect_name)
        self._role_row = role_row
        self._table_priv_rows = table_priv_rows or []
        self._updatable_column_rows = updatable_column_rows or []
        self._raise_error = raise_error
        self.disposed = False

    @contextmanager
    def connect(self):
        if self._raise_error is not None:
            raise self._raise_error
        yield _FakeConnection(
            role_row=self._role_row,
            table_priv_rows=self._table_priv_rows,
            updatable_column_rows=self._updatable_column_rows,
        )

    def dispose(self) -> None:
        self.disposed = True


def _least_privilege_role_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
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
    row.update(overrides)
    return row


def _table_priv_row(table_name: str, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "table_name": table_name,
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
    row.update(overrides)
    return row


def test_verify_runtime_privileges_accepts_least_privilege_role() -> None:
    """Expected least-privilege PostgreSQL role and grants pass verification."""
    engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[
            _table_priv_row("accounts", has_any_col_update=True),
            _table_priv_row("ledger_entries"),
        ],
        updatable_column_rows=[
            {"table_name": "accounts", "column_name": "balance_minor", "can_update": True},
            {"table_name": "accounts", "column_name": "status", "can_update": True},
            {"table_name": "accounts", "column_name": "updated_at", "can_update": True},
        ],
    )

    verify_runtime_database_privileges(engine)  # type: ignore[arg-type]


def test_verify_runtime_privileges_rejects_superuser() -> None:
    """PostgreSQL superuser must be rejected at startup."""
    engine = _FakeEngine(role_row=_least_privilege_role_row(rolsuper=True))

    with pytest.raises(DatabasePrivilegeError, match="superuser"):
        verify_runtime_database_privileges(engine)  # type: ignore[arg-type]


def test_verify_runtime_privileges_rejects_schema_create_privilege() -> None:
    """Role with CREATE privilege on public schema must be rejected at startup."""
    engine = _FakeEngine(role_row=_least_privilege_role_row(schema_create=True))

    with pytest.raises(DatabasePrivilegeError, match="schema CREATE"):
        verify_runtime_database_privileges(engine)  # type: ignore[arg-type]


def test_verify_runtime_privileges_rejects_forbidden_table_grants() -> None:
    """Forbidden DELETE or append-only UPDATE table grants must fail closed."""
    delete_engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[_table_priv_row("accounts", has_delete=True)],
    )
    with pytest.raises(DatabasePrivilegeError, match="DELETE"):
        verify_runtime_database_privileges(delete_engine)  # type: ignore[arg-type]

    append_only_engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[_table_priv_row("ledger_entries", has_any_col_update=True)],
    )
    with pytest.raises(DatabasePrivilegeError, match="ledger_entries"):
        verify_runtime_database_privileges(append_only_engine)  # type: ignore[arg-type]


def test_verify_runtime_privileges_fails_closed_on_connection_error_without_secret_leak() -> None:
    """Connection/query errors must fail closed without exposing DB URL or password."""
    secret_url = "postgresql+psycopg://runtime:super-secret-pw@localhost:5432/finguard_bank"
    engine = _FakeEngine(
        raise_error=OperationalError(
            "SELECT 1",
            {},
            RuntimeError(f"failed connecting to {secret_url}"),
        )
    )

    with pytest.raises(DatabasePrivilegeError, match="unable to verify") as exc_info:
        verify_runtime_database_privileges(engine)  # type: ignore[arg-type]

    assert "super-secret-pw" not in str(exc_info.value)


def test_app_lifespan_runs_privilege_guard_and_disposes_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FastAPI startup must refuse to boot when runtime privilege verification fails."""
    fake_engine = _FakeEngine(role_row=_least_privilege_role_row(rolsuper=True))
    monkeypatch.setattr("app.main.create_db_engine", lambda _settings: fake_engine)
    monkeypatch.setattr(
        "app.main.create_session_factory",
        lambda _engine: lambda: None,
    )

    settings = Settings(
        database_url=SecretStr(
            "postgresql+psycopg://postgres:secret@localhost:5432/finguard_bank"
        )
    )
    application = create_app(settings=settings)

    with pytest.raises(DatabasePrivilegeError, match="superuser"):
        with TestClient(application):
            pass

    assert fake_engine.disposed is True
    assert application.state.db_engine is None


def test_verify_runtime_privileges_accepts_and_restricts_payment_reservations() -> None:
    """payment_reservations permits SELECT/INSERT and UPDATE(status, released_at) only."""
    valid_engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[
            _table_priv_row("payments", has_any_col_update=True),
            _table_priv_row("payment_reservations", has_any_col_update=True),
        ],
        updatable_column_rows=[
            {"table_name": "payment_reservations", "column_name": "status", "can_update": True},
            {"table_name": "payment_reservations", "column_name": "released_at", "can_update": True},
        ],
    )
    verify_runtime_database_privileges(valid_engine)  # type: ignore[arg-type]

    for immutable_col in ("payment_id", "source_account_id", "amount_minor", "currency", "created_at"):
        bad_col_engine = _FakeEngine(
            role_row=_least_privilege_role_row(),
            table_priv_rows=[
                _table_priv_row("payments", has_any_col_update=True),
                _table_priv_row("payment_reservations", has_any_col_update=True),
            ],
            updatable_column_rows=[
                {
                    "table_name": "payment_reservations",
                    "column_name": immutable_col,
                    "can_update": True,
                }
            ],
        )
        with pytest.raises(DatabasePrivilegeError, match=f"payment_reservations.{immutable_col}"):
            verify_runtime_database_privileges(bad_col_engine)  # type: ignore[arg-type]

    table_update_engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[
            _table_priv_row("payments", has_any_col_update=True),
            _table_priv_row("payment_reservations", has_table_update=True),
        ],
    )
    with pytest.raises(DatabasePrivilegeError, match="table-level UPDATE"):
        verify_runtime_database_privileges(table_update_engine)  # type: ignore[arg-type]

    delete_engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[
            _table_priv_row("payments", has_any_col_update=True),
            _table_priv_row("payment_reservations", has_delete=True),
        ],
    )
    with pytest.raises(DatabasePrivilegeError, match="DELETE"):
        verify_runtime_database_privileges(delete_engine)  # type: ignore[arg-type]


def test_verify_runtime_privileges_accepts_and_restricts_stage4_tables() -> None:
    """Stage 4 tables allow SELECT/INSERT and exact documented column-level UPDATE only."""
    stage4_allowed = {
        "approvals": ("status", "consumed_at", "revoked_at", "revocation_reason", "updated_at"),
        "review_clearances": (
            "status",
            "invalidated_at",
            "invalidation_reason",
            "consumed_at",
            "updated_at",
        ),
        "payment_executions": (
            "status",
            "transaction_id",
            "failure_code",
            "failure_reason",
            "updated_at",
            "completed_at",
            "reconciled_at",
            "reconciled_by",
            "audit_event_id",
        ),
    }
    valid_engine = _FakeEngine(
        role_row=_least_privilege_role_row(),
        table_priv_rows=[
            _table_priv_row("payments", has_any_col_update=True),
            *[
                _table_priv_row(tbl, has_any_col_update=True)
                for tbl in stage4_allowed
            ],
        ],
        updatable_column_rows=[
            {"table_name": tbl, "column_name": col, "can_update": True}
            for tbl, cols in stage4_allowed.items()
            for col in cols
        ],
    )
    verify_runtime_database_privileges(valid_engine)  # type: ignore[arg-type]

    for tbl, bad_col in (
        ("approvals", "payload_hash"),
        ("approvals", "signature"),
        ("approvals", "approver_id"),
        ("review_clearances", "bound_payload_hash"),
        ("review_clearances", "reviewer_id"),
        ("payment_executions", "execution_fingerprint"),
        ("payment_executions", "executor_id"),
        ("transactions", "request_fingerprint"),
    ):
        bad_engine = _FakeEngine(
            role_row=_least_privilege_role_row(),
            table_priv_rows=[
                _table_priv_row("payments", has_any_col_update=True),
                _table_priv_row(tbl, has_any_col_update=True),
            ],
            updatable_column_rows=[
                {"table_name": tbl, "column_name": bad_col, "can_update": True}
            ],
        )
        with pytest.raises(DatabasePrivilegeError, match=f"{tbl}.{bad_col}"):
            verify_runtime_database_privileges(bad_engine)  # type: ignore[arg-type]

    for tbl in stage4_allowed:
        tbl_update_engine = _FakeEngine(
            role_row=_least_privilege_role_row(),
            table_priv_rows=[
                _table_priv_row("payments", has_any_col_update=True),
                _table_priv_row(tbl, has_table_update=True),
            ],
        )
        with pytest.raises(DatabasePrivilegeError, match="table-level UPDATE"):
            verify_runtime_database_privileges(tbl_update_engine)  # type: ignore[arg-type]

        delete_engine = _FakeEngine(
            role_row=_least_privilege_role_row(),
            table_priv_rows=[
                _table_priv_row("payments", has_any_col_update=True),
                _table_priv_row(tbl, has_delete=True),
            ],
        )
        with pytest.raises(DatabasePrivilegeError, match="DELETE"):
            verify_runtime_database_privileges(delete_engine)  # type: ignore[arg-type]
