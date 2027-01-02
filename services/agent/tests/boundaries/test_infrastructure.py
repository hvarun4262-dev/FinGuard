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
    assert "/var/lib/finguard-agent" in dockerfile
    assert "chmod 0700 /var/lib/finguard-agent" in dockerfile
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
    assert "finguard_agent_data:/var/lib/finguard-agent" in agent_block
    assert "read_only: true" in agent_block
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
    assert "AGENT_DATA_DIR=" in env_example
    assert "AGENT_CHECKPOINT_RETENTION_HOURS=" in env_example
    assert "AGENT_TRACE_RETENTION_HOURS=" in env_example
    assert "AGENT_CALLER_AUTH_PRINCIPALS=" in env_example
    # Stage 5E optional Gemini placeholders (key MUST remain empty, never a real key).
    assert "AGENT_LLM_PROVIDER=mock" in env_example
    assert re.search(r"(?m)^AGENT_GEMINI_API_KEY=\s*$", env_example) is not None
    assert "AGENT_GEMINI_MODEL=" in env_example
    assert "AGENT_GEMINI_TIMEOUT_SECONDS=" in env_example
    assert "AGENT_GEMINI_MAX_RETRIES=" in env_example
    assert 'AGENT_SERVICE_NAME="FinGuard Agent Service"' in env_example
    assert "AGENT_LLM_MAX_TOKENS_PER_REQUEST=8192" in env_example
    assert "AGENT_LLM_MAX_TOKENS_PER_WORKFLOW=32768" in env_example
    # Bank Service auth, policy, and approval-signing placeholders documented cleanly.
    assert "FINGUARD_BANK_AUTH_PRINCIPALS='[]'" in env_example
    assert "FINGUARD_BANK_POLICY_CONFIG_VERSION=" in env_example
    assert "FINGUARD_BANK_APPROVAL_SIGNING_ACTIVE_KEY_ID=" in env_example
    assert "FINGUARD_BANK_APPROVAL_SIGNING_KEYS=" in env_example
    for policy_key in (
        "FINGUARD_BANK_POLICY_CURRENCY=",
        "FINGUARD_BANK_POLICY_OVERDUE_INVOICE_VERDICT=",
        "FINGUARD_BANK_POLICY_BENEFICIARY_COOLING_OFF_SECONDS=",
        "FINGUARD_BANK_POLICY_COOLING_OFF_VIOLATION_VERDICT=",
        "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_LIMIT_MINOR=",
        "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_ENABLED=",
        "FINGUARD_BANK_POLICY_SINGLE_PAYMENT_REVIEW_THRESHOLD_MINOR=",
        "FINGUARD_BANK_POLICY_PERIOD_SPEND_LIMIT_MINOR=",
        "FINGUARD_BANK_POLICY_SPEND_WINDOW_SECONDS=",
        "FINGUARD_BANK_POLICY_MIN_ACCOUNT_BALANCE_MINOR=",
        "FINGUARD_BANK_POLICY_VELOCITY_MAX_COUNT=",
        "FINGUARD_BANK_POLICY_VELOCITY_WINDOW_SECONDS=",
        "FINGUARD_BANK_POLICY_VELOCITY_VIOLATION_VERDICT=",
        "FINGUARD_BANK_POLICY_CROSS_INVOICE_DUPLICATE_CHECK_ENABLED=",
        "FINGUARD_BANK_POLICY_DUPLICATE_HEURISTIC_WINDOW_SECONDS=",
    ):
        assert policy_key in env_example
    # Policy verdicts must never be documented as pending_review.
    assert re.search(r"(?m)^#?\s*FINGUARD_BANK_POLICY_[A-Z_]*VERDICT=pending_review\b", env_example) is None
    assert ("AI" + "za") not in env_example


def test_docker_compose_passes_stage_5e_gemini_vars_without_weakening_isolation() -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    agent_block = _extract_compose_service_block(compose, "agent")
    assert "AGENT_LLM_PROVIDER: ${AGENT_LLM_PROVIDER:-mock}" in agent_block
    assert "AGENT_GEMINI_API_KEY: ${AGENT_GEMINI_API_KEY:-}" in agent_block
    assert "AGENT_GEMINI_MODEL:" in agent_block
    assert "AGENT_GEMINI_TIMEOUT_SECONDS:" in agent_block
    assert "AGENT_GEMINI_MAX_RETRIES:" in agent_block
    # Stage 5F router, cache, and budget env passthrough with hardening intact.
    assert "AGENT_LLM_ROUTING_ENABLED:" in agent_block
    assert "AGENT_LLM_PRIMARY_PROVIDER:" in agent_block
    assert "AGENT_LLM_FALLBACK_ENABLED: ${AGENT_LLM_FALLBACK_ENABLED:-false}" in agent_block
    assert "AGENT_LLM_CACHE_ENABLED:" in agent_block
    assert "AGENT_LLM_CACHE_TTL_SECONDS:" in agent_block
    assert "AGENT_LLM_CACHE_MAX_ENTRIES:" in agent_block
    assert "AGENT_LLM_CACHE_SCHEMA_VERSION:" in agent_block
    assert "AGENT_LLM_MAX_TOKENS_PER_REQUEST:" in agent_block
    assert "AGENT_LLM_MAX_TOKENS_PER_WORKFLOW:" in agent_block
    assert "AGENT_LLM_MAX_CALLS_PER_WORKFLOW:" in agent_block
    assert "AGENT_LLM_TOKEN_ESTIMATE_MULTIPLIER:" in agent_block
    assert "read_only: true" in agent_block
    assert "no-new-privileges:true" in agent_block
    assert "ALL" in agent_block
    assert "agent_net" in agent_block
    assert "finguard_agent_data:/var/lib/finguard-agent" in agent_block


def test_agent_pyproject_declares_bounded_google_genai_and_excludes_forbidden_dependencies() -> None:
    pyproject = (REPO_ROOT / "services" / "agent" / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    lowered = pyproject.lower()
    assert "langgraph>=" in lowered
    assert "langgraph-checkpoint-sqlite>=" in lowered
    assert re.search(r'"google-genai>=[^"]*,<[^"]*"', lowered) is not None
    for forbidden_dep in (
        "sqlalchemy",
        "psycopg",
        "alembic",
        "langchain",
        "google-generativeai",
        "redis",
        "torch",
        "transformers",
        "ollama",
    ):
        assert forbidden_dep not in lowered
