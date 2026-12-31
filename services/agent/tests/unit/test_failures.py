"""Unit tests for structured Agent Service failure taxonomy and redaction."""

from __future__ import annotations

from app.failures import (
    BankAuthenticationError,
    ProposalOutcomeUncertainError,
    parse_retry_after_seconds,
    redact_secret,
)


def test_redact_secret_strips_token_newlines_and_bounds_length() -> None:
    token = "very-secret-bearer-token-value"
    raw = f"Upstream error\r\nreflected={token} " + ("x" * 400)

    cleaned = redact_secret(raw, token)

    assert token not in cleaned
    assert "[REDACTED]" in cleaned
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert len(cleaned) <= 300


def test_parse_retry_after_seconds_handles_valid_and_invalid_values() -> None:
    assert parse_retry_after_seconds("10") == 10
    assert parse_retry_after_seconds(" 0 ") == 0
    assert parse_retry_after_seconds(None) is None
    assert parse_retry_after_seconds("-5") is None
    assert parse_retry_after_seconds("Wed, 21 Oct 2026 07:28:00 GMT") is None
    assert parse_retry_after_seconds("12.5") is None


def test_definite_vs_uncertain_failure_serialization_never_leaks_secret() -> None:
    token = "secret-token-never-expose"
    auth_err = BankAuthenticationError(
        f"Auth failed with {token}",
        status_code=401,
        secret_to_redact=token,
    )
    assert auth_err.is_outcome_uncertain is False
    assert auth_err.retryable is False
    assert token not in str(auth_err)
    assert auth_err.to_dict()["outcome_certainty"] == "definite"

    uncertain = ProposalOutcomeUncertainError(
        f"Timeout after sending {token}",
        idempotency_key="idem-xyz",
        cause_code="REQUEST_TIMEOUT",
        secret_to_redact=token,
    )
    assert uncertain.is_outcome_uncertain is True
    assert uncertain.retryable is False
    assert uncertain.idempotency_key == "idem-xyz"
    assert token not in str(uncertain)
    data = uncertain.to_dict()
    assert data["outcome_certainty"] == "uncertain"
    assert data["cause_code"] == "REQUEST_TIMEOUT"
    assert data["idempotency_key"] == "idem-xyz"
