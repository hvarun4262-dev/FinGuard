"""Unit tests for ToolExecutor validation, dispatch, redaction, and error mapping."""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
import logging
from typing import Any
import uuid

from pydantic import Field, SecretStr, ValidationError
import pytest

from app.failures import (
    BankAuthenticationError,
    BankAuthorizationError,
    BankInvalidResponseError,
    BankRateLimitError,
    BankServiceUnavailableError,
    BankTimeoutError,
    ProposalOutcomeUncertainError,
)
from app.tools.definitions import ToolArgumentsModel, ToolDefinition, ToolMetadata
from app.tools.executor import ToolExecutionResult, ToolExecutor
from app.tools.registry import ToolRegistry


class _SampleMode(str, Enum):
    FAST = "fast"
    SAFE = "safe"


class _EchoArgs(ToolArgumentsModel):
    label: str = Field(min_length=1, max_length=32)
    count: int = Field(ge=1, le=10)
    mode: _SampleMode = _SampleMode.SAFE


class _OptionalArgs(ToolArgumentsModel):
    note: str | None = None


def _build_registry(
    *,
    calls: list[str],
    echo_handler: Any | None = None,
    raw_validator: Any | None = None,
    proposal_handler: Any | None = None,
) -> ToolRegistry:
    def _default_echo(args: _EchoArgs) -> dict[str, Any]:
        calls.append("echo")
        assert isinstance(args, _EchoArgs)
        return {"label": args.label, "count": args.count, "mode": args.mode.value}

    def _optional_handler(args: _OptionalArgs) -> list[str]:
        calls.append("optional")
        return [] if args.note is None else [args.note]

    def _default_proposal(args: _EchoArgs) -> dict[str, Any]:
        calls.append("proposal")
        return {"submitted": args.label}

    registry = ToolRegistry(
        [
            ToolDefinition(
                name="echo_tool",
                description="Echo validated synthetic arguments.",
                args_schema=_EchoArgs,
                handler=echo_handler or _default_echo,
                metadata=ToolMetadata(category="testing", read_only=True),
                raw_validator=raw_validator,
            ),
            ToolDefinition(
                name="optional_tool",
                description="Tool with optional arguments only.",
                args_schema=_OptionalArgs,
                handler=_optional_handler,
                metadata=ToolMetadata(category="testing", read_only=True),
            ),
            ToolDefinition(
                name="proposal_tool",
                description="Synthetic financial proposal tool.",
                args_schema=_EchoArgs,
                handler=proposal_handler or _default_proposal,
                metadata=ToolMetadata(
                    category="testing",
                    read_only=False,
                    produces_financial_proposal=True,
                ),
            ),
        ]
    )
    registry.seal()
    return registry


def test_execute_valid_tool_and_none_arguments() -> None:
    calls: list[str] = []
    executor = ToolExecutor(_build_registry(calls=calls))

    res = executor.execute("echo_tool", {"label": "ok", "count": 3, "mode": "fast"})
    assert res.success is True
    assert res.tool_name == "echo_tool"
    assert res.data == {"label": "ok", "count": 3, "mode": "fast"}
    assert res.error is None
    assert res.error_code is None
    assert res.error_detail is None

    opt_res = executor.execute("optional_tool", None)
    assert opt_res.success is True
    assert opt_res.data == []

    # Only intended handlers ran.
    assert calls == ["echo", "optional"]


def test_execute_rejects_unknown_missing_extra_malformed_and_enum_errors() -> None:
    calls: list[str] = []
    secret = SecretStr("top-secret-executor-token-123")
    executor = ToolExecutor(
        _build_registry(calls=calls),
        redacted_secrets=(secret,),
    )

    unknown = executor.execute(f"missing_{secret.get_secret_value()}")
    assert unknown.success is False
    assert unknown.error_code == "UNKNOWN_TOOL"
    assert secret.get_secret_value() not in unknown.tool_name
    assert secret.get_secret_value() not in (unknown.error or "")

    non_str_unknown = executor.execute(12345)
    assert non_str_unknown.success is False
    assert non_str_unknown.tool_name == "<invalid>"
    assert non_str_unknown.error_code == "UNKNOWN_TOOL"

    missing = executor.execute("echo_tool", {"label": "only-label"})
    assert missing.success is False
    assert missing.error_code == "MISSING_TOOL_ARGUMENTS"
    assert missing.error_detail is not None
    assert any(issue.field == "count" and issue.type == "missing" for issue in missing.error_detail.details)

    missing_none = executor.execute("echo_tool", None)
    assert missing_none.success is False
    assert missing_none.error_code == "MISSING_TOOL_ARGUMENTS"

    extra = executor.execute(
        "echo_tool",
        {"label": "ok", "count": 2, "unexpected": secret.get_secret_value()},
    )
    assert extra.success is False
    assert extra.error_code == "INVALID_TOOL_ARGUMENTS"
    assert extra.error_detail is not None
    assert any(issue.type == "extra_forbidden" for issue in extra.error_detail.details)
    assert secret.get_secret_value() not in extra.model_dump_json()

    bad_enum = executor.execute("echo_tool", {"label": "ok", "count": 2, "mode": "turbo"})
    assert bad_enum.success is False
    assert bad_enum.error_code == "INVALID_TOOL_ARGUMENTS"

    for bad_args in (
        ["not", "a", "dict"],
        "not-a-dict",
        {1: "non-str-key"},
        {"label": b"bytes", "count": 1},
        {"label": "ok", "count": float("nan")},
        {"label": "ok", "count": float("inf")},
        {"label": "ok", "count": 1, "deep": _build_nested(18)},
    ):
        res = executor.execute("echo_tool", bad_args)  # type: ignore[arg-type]
        assert res.success is False
        assert res.error_code == "INVALID_TOOL_ARGUMENTS"

    assert calls == []


def _build_nested(depth: int) -> dict[str, Any]:
    node: dict[str, Any] = {"leaf": 1}
    for _ in range(depth):
        node = {"next": node}
    return node


def test_raw_validator_empty_error_message_falls_back_safely() -> None:
    calls: list[str] = []

    def _reject_empty(_raw: Mapping[str, Any]) -> None:
        raise ValueError("")

    executor = ToolExecutor(_build_registry(calls=calls, raw_validator=_reject_empty))
    res = executor.execute("echo_tool", {"label": "ok", "count": 1})
    assert res.success is False
    assert res.error_code == "INVALID_TOOL_ARGUMENTS"
    assert res.error == "Invalid tool arguments."
    assert calls == []


def test_handler_exception_redacts_secrets_and_preserves_proposal_uncertainty(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[str] = []
    token = "super-secret-bearer-token-xyz"

    def _exploding_read(_args: _EchoArgs) -> dict[str, Any]:
        calls.append("read_boom")
        raise RuntimeError(f"DB postgresql://user:pw@host/db Authorization: Bearer {token}")

    def _exploding_proposal(_args: _EchoArgs) -> dict[str, Any]:
        calls.append("proposal_boom")
        raise RuntimeError(f"Unexpected crash token={token}")

    executor = ToolExecutor(
        _build_registry(
            calls=calls,
            echo_handler=_exploding_read,
            proposal_handler=_exploding_proposal,
        ),
        redacted_secrets=(SecretStr(token),),
    )

    caplog.set_level(logging.ERROR)
    read_res = executor.execute("echo_tool", {"label": "ok", "count": 1})
    assert read_res.success is False
    assert read_res.error_code == "TOOL_EXECUTION_ERROR"
    assert read_res.error_detail is not None
    assert read_res.error_detail.outcome_certainty == "definite"
    assert "Traceback" not in read_res.model_dump_json()
    assert token not in read_res.model_dump_json()
    assert "pw@host" not in read_res.model_dump_json()
    assert token not in caplog.text

    prop_res = executor.execute("proposal_tool", {"label": "ok", "count": 1})
    assert prop_res.success is False
    assert prop_res.error_code == "TOOL_EXECUTION_ERROR"
    assert prop_res.error_detail is not None
    assert prop_res.error_detail.outcome_certainty == "uncertain"
    assert prop_res.error_detail.retryable is False
    assert token not in prop_res.model_dump_json()


def test_non_json_handler_output_returns_execution_error() -> None:
    calls: list[str] = []

    def _bad_output(_args: _EchoArgs) -> dict[str, Any]:
        return {"bad": float("nan"), "uid": uuid.UUID("11111111-1111-4111-8111-111111111111")}

    executor = ToolExecutor(_build_registry(calls=calls, echo_handler=_bad_output))
    res = executor.execute("echo_tool", {"label": "ok", "count": 1})
    assert res.success is False
    assert res.error_code == "TOOL_EXECUTION_ERROR"


@pytest.mark.parametrize(
    ("exc", "expected_code", "expected_certainty", "expected_retry_after"),
    [
        (BankAuthenticationError("Auth failed", status_code=401), "BANK_AUTH_FAILED", "definite", None),
        (BankAuthorizationError("Denied", status_code=403), "BANK_ACCESS_DENIED", "definite", None),
        (
            BankRateLimitError("Rate limited", status_code=429, retry_after_seconds=12),
            "BANK_RATE_LIMITED",
            "definite",
            12,
        ),
        (BankTimeoutError("Timed out"), "BANK_REQUEST_TIMEOUT", "definite", None),
        (
            BankServiceUnavailableError("Unavailable", status_code=503),
            "BANK_SERVICE_UNAVAILABLE",
            "definite",
            None,
        ),
        (
            BankInvalidResponseError("Malformed response", status_code=200),
            "BANK_INVALID_RESPONSE",
            "definite",
            None,
        ),
        (
            ProposalOutcomeUncertainError(
                "Outcome unknown",
                idempotency_key="idem-777",
                cause_code="REQUEST_TIMEOUT",
            ),
            "PROPOSAL_OUTCOME_UNCERTAIN",
            "uncertain",
            None,
        ),
    ],
)
def test_bank_client_error_taxonomy_is_preserved(
    exc: Exception,
    expected_code: str,
    expected_certainty: str,
    expected_retry_after: int | None,
) -> None:
    calls: list[str] = []

    def _raise_bank(_args: _EchoArgs) -> dict[str, Any]:
        raise exc

    executor = ToolExecutor(_build_registry(calls=calls, proposal_handler=_raise_bank))
    res = executor.execute("proposal_tool", {"label": "ok", "count": 1})
    assert res.success is False
    assert res.error_code == expected_code
    assert res.error_detail is not None
    assert res.error_detail.code == expected_code
    assert res.error_detail.outcome_certainty == expected_certainty
    assert res.error_detail.retry_after_seconds == expected_retry_after
    if isinstance(exc, ProposalOutcomeUncertainError):
        assert res.error_detail.idempotency_key == "idem-777"
        assert res.error_detail.cause_code == "REQUEST_TIMEOUT"
        assert res.error_detail.retryable is False


def test_tool_execution_result_enforces_consistency() -> None:
    with pytest.raises(ValidationError):
        ToolExecutionResult(success=True, tool_name="t", error="oops", error_code="ERR")
    with pytest.raises(ValidationError):
        ToolExecutionResult(success=False, tool_name="t", data={"x": 1}, error="oops", error_code="ERR")
    with pytest.raises(ValidationError):
        ToolExecutionResult(success=False, tool_name="t")
