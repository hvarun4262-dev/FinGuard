"""Unit tests for Alembic configuration, revision discovery, and migration execution.

These tests verify Alembic setup without requiring a live PostgreSQL instance.
"""

import io
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
import pytest
from sqlalchemy import create_engine, text

from app.db import Base

BANK_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI_PATH = BANK_ROOT / "alembic.ini"


def _make_alembic_config(
    *,
    stdout: io.StringIO | None = None,
    output_buffer: io.StringIO | None = None,
) -> Config:
    """Load Bank Service alembic.ini without altering stored config credentials."""
    if stdout is None:
        return Config(str(ALEMBIC_INI_PATH), output_buffer=output_buffer)
    return Config(
        str(ALEMBIC_INI_PATH),
        stdout=stdout,
        output_buffer=output_buffer,
    )


def test_alembic_ini_has_no_hardcoded_credentials_and_resolves_paths() -> None:
    """alembic.ini must leave sqlalchemy.url empty and point to alembic/."""
    config = _make_alembic_config()

    configured_url = config.get_main_option("sqlalchemy.url")
    script_location = config.get_main_option("script_location")

    assert not configured_url
    assert script_location is not None
    assert Path(script_location).resolve() == (BANK_ROOT / "alembic").resolve()


def test_alembic_discovers_single_baseline_revision_and_domain_metadata() -> None:
    """Baseline revision remains the sole head and Base.metadata registers domain tables."""
    import app.models  # noqa: F401 - ensure all domain models attach to Base.metadata

    config = _make_alembic_config()
    scripts = ScriptDirectory.from_config(config)

    heads = scripts.get_heads()
    baseline = scripts.get_revision("0001_baseline")

    assert heads == ["0001_baseline"]
    assert baseline is not None
    assert baseline.down_revision is None
    assert set(Base.metadata.tables.keys()) == {
        "accounts",
        "beneficiaries",
        "invoices",
        "payments",
        "transactions",
        "ledger_entries",
        "audit_events",
    }


def test_alembic_env_imports_domain_models_for_target_metadata() -> None:
    """alembic/env.py should import app.models before exposing Base.metadata."""
    env_source = (BANK_ROOT / "alembic" / "env.py").read_text(encoding="utf-8")

    assert "import app.models" in env_source
    assert "target_metadata = Base.metadata" in env_source


def test_alembic_offline_sql_generation_requires_migration_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Migrations must require FINGUARD_BANK_MIGRATION_DATABASE_URL with no runtime fallback."""
    monkeypatch.delenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", raising=False)
    monkeypatch.setenv(
        "FINGUARD_BANK_DATABASE_URL",
        "postgresql+psycopg://finguard_bank_runtime:secret@localhost:5432/finguard",
    )
    config = _make_alembic_config(output_buffer=io.StringIO())

    with pytest.raises(ValueError, match="FINGUARD_BANK_MIGRATION_DATABASE_URL"):
        command.upgrade(config, "head", sql=True)


def test_alembic_offline_sql_generation_for_postgresql_without_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline mode should emit PostgreSQL version SQL without connecting or leaking secrets."""
    monkeypatch.setenv(
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://finguard_migrator:super-secret-pass@localhost:5432/finguard",
    )
    output = io.StringIO()
    config = _make_alembic_config(output_buffer=output)

    command.upgrade(config, "head", sql=True)
    sql_output = output.getvalue()

    assert "CREATE TABLE alembic_version" in sql_output
    assert "0001_baseline" in sql_output
    assert "super-secret-pass" not in sql_output


def test_alembic_online_upgrade_current_and_downgrade_with_sqlite(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Online migrations should upgrade to baseline, report current, and downgrade cleanly."""
    db_file = tmp_path / "alembic_baseline_test.db"
    sqlite_url = f"sqlite+pysqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("FINGUARD_BANK_MIGRATION_DATABASE_URL", sqlite_url)

    output = io.StringIO()
    config = _make_alembic_config(stdout=output)

    command.upgrade(config, "head")
    command.current(config)
    assert "0001_baseline" in output.getvalue()

    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            revision = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
        assert revision == "0001_baseline"
    finally:
        verify_engine.dispose()

    command.downgrade(config, "base")

    verify_engine = create_engine(sqlite_url)
    try:
        with verify_engine.connect() as conn:
            remaining = conn.execute(
                text("SELECT version_num FROM alembic_version")
            ).fetchall()
        assert remaining == []
    finally:
        verify_engine.dispose()
