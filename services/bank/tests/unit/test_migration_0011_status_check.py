"""Focused unit tests for migration 0011 ``_replace_payment_status_check``."""

from __future__ import annotations

from contextlib import contextmanager
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any, Iterator

import pytest
import sqlalchemy as sa

MIGRATION_PATH = (
    Path(__file__).resolve().parents[2]
    / "alembic"
    / "versions"
    / "0011_payment_review_and_reservations.py"
)


class _FormattedName(str):
    """Sentinel matching Alembic ``op.f(...)`` convention-bypassing wrapper."""


def _load_migration_0011() -> Any:
    module_name = "finguard_migration_0011_test"
    spec = importlib.util.spec_from_file_location(module_name, MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


class _FakeOp:
    """Minimal Alembic ``op`` double recording calls, context mode, and ``op.f`` wrapping."""

    def __init__(self, dialect_name: str, *, as_sql: bool = False) -> None:
        self.bind = SimpleNamespace(dialect=SimpleNamespace(name=dialect_name))
        self.context = SimpleNamespace(as_sql=as_sql)
        self.calls: list[tuple[Any, ...]] = []
        self.f_calls: list[str] = []

    def get_bind(self) -> Any:
        return self.bind

    def get_context(self) -> Any:
        return self.context

    def f(self, name: str) -> _FormattedName:
        self.f_calls.append(name)
        return _FormattedName(name)

    def drop_constraint(
        self,
        constraint_name: Any,
        table_name: str,
        *,
        type_: str | None = None,
    ) -> None:
        self.calls.append(("drop_constraint", constraint_name, table_name, type_))

    def create_check_constraint(
        self,
        constraint_name: Any,
        table_name: str,
        condition: str,
    ) -> None:
        self.calls.append(
            ("create_check_constraint", constraint_name, table_name, condition)
        )

    @contextmanager
    def batch_alter_table(self, table_name: str) -> Iterator[Any]:
        batch = _FakeBatchOp(self.calls, table_name)
        self.calls.append(("batch_enter", table_name))
        yield batch
        self.calls.append(("batch_exit", table_name))


class _FakeBatchOp:
    def __init__(self, calls: list[tuple[Any, ...]], table_name: str) -> None:
        self._calls = calls
        self._table_name = table_name

    def drop_constraint(
        self,
        constraint_name: Any,
        *,
        type_: str | None = None,
    ) -> None:
        self._calls.append(
            ("batch_drop_constraint", constraint_name, self._table_name, type_)
        )

    def create_check_constraint(
        self,
        constraint_name: Any,
        condition: str,
    ) -> None:
        self._calls.append(
            ("batch_create_check_constraint", constraint_name, self._table_name, condition)
        )


@pytest.mark.parametrize(
    "existing_status_constraint",
    [
        "ck_payments_status_valid",
        "ck_payments_ck_payments_status_valid",
    ],
)
def test_postgres_replaces_both_canonical_and_legacy_constraint_names(
    monkeypatch: pytest.MonkeyPatch,
    existing_status_constraint: str,
) -> None:
    migration = _load_migration_0011()
    fake_op = _FakeOp("postgresql")
    inspected_tables: list[str] = []

    class _FakeInspector:
        def get_check_constraints(self, table_name: str) -> list[dict[str, Any]]:
            inspected_tables.append(table_name)
            return [
                {"name": "ck_payments_amount_positive", "sqltext": "amount_minor > 0"},
                {"name": None, "sqltext": "currency IS NOT NULL"},
                {"name": existing_status_constraint, "sqltext": "status IN (...)"},
            ]

    monkeypatch.setattr(migration, "op", fake_op)
    monkeypatch.setattr(sa, "inspect", lambda bind: _FakeInspector())

    check_sql = migration._STAGE3_STATUS_CHECK_SQL
    migration._replace_payment_status_check(check_sql)

    assert inspected_tables == ["payments"]
    assert fake_op.f_calls == [existing_status_constraint, "ck_payments_status_valid"]
    assert len(fake_op.calls) == 2

    drop_call, create_call = fake_op.calls
    assert drop_call[0] == "drop_constraint"
    assert isinstance(drop_call[1], _FormattedName)
    assert str(drop_call[1]) == existing_status_constraint
    assert drop_call[2] == "payments"
    assert drop_call[3] == "check"

    assert create_call[0] == "create_check_constraint"
    assert isinstance(create_call[1], _FormattedName)
    assert str(create_call[1]) == "ck_payments_status_valid"
    assert create_call[2] == "payments"
    assert create_call[3] == check_sql


@pytest.mark.parametrize(
    "existing_names",
    [
        [],
        ["ck_payments_amount_positive"],
        ["ck_payments_status_unexpected"],
        ["ck_payments_amount_positive", "ck_payments_legacy_status_check"],
    ],
)
def test_postgres_fails_clearly_when_expected_constraint_is_missing_or_unexpected(
    monkeypatch: pytest.MonkeyPatch,
    existing_names: list[str],
) -> None:
    migration = _load_migration_0011()
    fake_op = _FakeOp("postgresql")

    class _FakeInspector:
        def get_check_constraints(self, table_name: str) -> list[dict[str, Any]]:
            assert table_name == "payments"
            return [{"name": name, "sqltext": "..."} for name in existing_names]

    monkeypatch.setattr(migration, "op", fake_op)
    monkeypatch.setattr(sa, "inspect", lambda bind: _FakeInspector())

    with pytest.raises(RuntimeError, match="found none"):
        migration._replace_payment_status_check(migration._STAGE3_STATUS_CHECK_SQL)

    assert fake_op.calls == []
    assert fake_op.f_calls == []


def test_postgres_fails_clearly_when_both_supported_constraints_exist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    migration = _load_migration_0011()
    fake_op = _FakeOp("postgresql")

    class _FakeInspector:
        def get_check_constraints(self, table_name: str) -> list[dict[str, Any]]:
            assert table_name == "payments"
            return [
                {"name": "ck_payments_status_valid", "sqltext": "..."},
                {"name": "ck_payments_ck_payments_status_valid", "sqltext": "..."},
            ]

    monkeypatch.setattr(migration, "op", fake_op)
    monkeypatch.setattr(sa, "inspect", lambda bind: _FakeInspector())

    with pytest.raises(RuntimeError, match="found multiple"):
        migration._replace_payment_status_check(migration._STAGE3_STATUS_CHECK_SQL)

    assert fake_op.calls == []
    assert fake_op.f_calls == []


def test_sqlite_preserves_batch_alter_table_behavior(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    migration = _load_migration_0011()
    fake_op = _FakeOp("sqlite")

    def _fail_if_inspected(_bind: Any) -> Any:
        raise AssertionError("SQLite path must not call sqlalchemy.inspect.")

    monkeypatch.setattr(migration, "op", fake_op)
    monkeypatch.setattr(sa, "inspect", _fail_if_inspected)

    check_sql = migration._STAGE2_STATUS_CHECK_SQL
    migration._replace_payment_status_check(check_sql)

    assert fake_op.f_calls == ["ck_payments_status_valid", "ck_payments_status_valid"]
    assert len(fake_op.calls) == 4
    assert fake_op.calls[0] == ("batch_enter", "payments")
    assert fake_op.calls[1][0] == "batch_drop_constraint"
    assert isinstance(fake_op.calls[1][1], _FormattedName)
    assert str(fake_op.calls[1][1]) == "ck_payments_status_valid"
    assert fake_op.calls[1][2] == "payments"
    assert fake_op.calls[1][3] == "check"
    assert fake_op.calls[2][0] == "batch_create_check_constraint"
    assert isinstance(fake_op.calls[2][1], _FormattedName)
    assert str(fake_op.calls[2][1]) == "ck_payments_status_valid"
    assert fake_op.calls[2][2] == "payments"
    assert fake_op.calls[2][3] == check_sql
    assert fake_op.calls[3] == ("batch_exit", "payments")


def test_postgres_offline_mode_skips_inspect_and_uses_canonical_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    migration = _load_migration_0011()
    fake_op = _FakeOp("postgresql", as_sql=True)

    def _fail_if_inspected(_bind: Any) -> Any:
        raise AssertionError("Offline PostgreSQL path must not call sqlalchemy.inspect.")

    monkeypatch.setattr(migration, "op", fake_op)
    monkeypatch.setattr(sa, "inspect", _fail_if_inspected)

    check_sql = migration._STAGE3_STATUS_CHECK_SQL
    migration._replace_payment_status_check(check_sql)

    assert fake_op.f_calls == ["ck_payments_status_valid", "ck_payments_status_valid"]
    assert len(fake_op.calls) == 2

    drop_call, create_call = fake_op.calls
    assert drop_call[0] == "drop_constraint"
    assert isinstance(drop_call[1], _FormattedName)
    assert str(drop_call[1]) == "ck_payments_status_valid"
    assert drop_call[2] == "payments"
    assert drop_call[3] == "check"

    assert create_call[0] == "create_check_constraint"
    assert isinstance(create_call[1], _FormattedName)
    assert str(create_call[1]) == "ck_payments_status_valid"
    assert create_call[2] == "payments"
    assert create_call[3] == check_sql
