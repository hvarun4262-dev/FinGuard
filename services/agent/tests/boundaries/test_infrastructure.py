"""Infrastructure isolation tests for Dockerfile, Compose, Makefile, and .env.example."""

from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[4]


def _extract_compose_service_block(compose_text: str, service_name: str) -> str:
    lines = compose_text.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line == f"  {service_name}:":
            start_idx = idx
            break
    assert start_idx is not None, f"Service {service_name!r} missing from docker-compose.yml"

    block_lines: list[str] = []
    for line in lines[start_idx + 1 :]:
        if line and not line.startswith(" "):
            break
        if re.match(r"^  [A-Za-z0-9_-]+:$", line):
            break
        block_lines.append(line)
    return "\n".join(block_lines)


def test_agent_dockerfile_uses_non_root_user_and_avoids_secret_copies() -> None:
    dockerfile = (REPO_ROOT / "services" / "agent" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "FROM python:3.12-slim" in dockerfile
    assert re.search(r"(?m)^USER\s+(?!root\b)\S+", dockerfile) is not None
    assert "EXPOSE 8001" in dockerfile
    assert "COPY . ." not in dockerfile
    assert ".env" not in dockerfile.replace("# Never copy .env files", "")
    assert "FINGUARD_BANK_DATABASE_URL" not in dockerfile
    assert "APPROVAL_SIGNING" not in dockerfile
    assert "BANK_API_TOKEN" not in dockerfile


def test_docker_compose_isolates_agent_and_preserves_postgres() -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    postgres_block = _extract_compose_service_block(compose, "postgres")
    agent_block = _extract_compose_service_block(compose, "agent")

    # Existing postgres service remains intact.
    assert "postgres:16-alpine" in postgres_block
    assert "finguard-bank-postgres" in postgres_block
    assert "FINGUARD_BANK_RUNTIME_PASSWORD" in postgres_block

    # Agent service has zero DB credentials, zero signing keys, and no DB dependency.
    for forbidden in (
        "FINGUARD_DB_",
        "FINGUARD_BANK_DATABASE_URL",
        "FINGUARD_BANK_MIGRATION_DATABASE_URL",
        "FINGUARD_BANK_RUNTIME_PASSWORD",
        "FINGUARD_MIGRATOR_PASSWORD",
        "FINGUARD_BANK_APPROVAL_SIGNING",
        "POSTGRES_PASSWORD",
        "finguard_postgres_data",
        "depends_on:",
    ):
        assert forbidden not in agent_block, f"Forbidden token {forbidden!r} in agent service"

    assert "BANK_API_TOKEN" in agent_block
    assert "AGENT_BANK_API_BASE_URL" in agent_block
    assert "agent_net" in agent_block
    assert "127.0.0.1:${AGENT_PORT:-8001}:8001" in agent_block


def test_makefile_preserves_existing_targets_and_adds_stage_5a_targets() -> None:
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    for target in (
        "db-up:",
        "db-down:",
        "db-status:",
        "db-logs:",
        "db-init-roles:",
        "test-bank:",
        "test-bank-postgres:",
        "gen-contracts:",
        "agent-test:",
        "agent-run:",
    ):
        assert target in makefile


def test_env_example_documents_agent_vars_with_placeholders_only() -> None:
    env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "AGENT_BANK_API_BASE_URL=" in env_example
    assert "BANK_API_TOKEN=CHANGE_ME_AGENT_BANK_API_TOKEN" in env_example
    assert "AGENT_BANK_CONNECT_TIMEOUT_SECONDS=" in env_example
    assert "AGENT_BANK_REQUEST_TIMEOUT_SECONDS=" in env_example
    assert "GEMINI_API_KEY" not in env_example


def test_agent_pyproject_excludes_db_and_future_llm_dependencies() -> None:
    pyproject = (REPO_ROOT / "services" / "agent" / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    for forbidden_dep in (
        "sqlalchemy",
        "psycopg",
        "alembic",
        "langgraph",
        "langchain",
        "google-genai",
        "google-generativeai",
    ):
        assert forbidden_dep not in pyproject.lower()
