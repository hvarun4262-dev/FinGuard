"""Typed input, finding, decision, and domain-error models for the Policy Engine.

The Policy Engine evaluates proposed financial actions against deterministic rules
and returns structured evaluation results. It never authorizes execution,
mutates banking state, or replaces the downstream Stage 3E Security Gateway.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Literal
import uuid

from pydantic import BeforeValidator, ConfigDict, Field, field_validator

from app.exceptions import ValidationDomainError
from app.policy.reason_codes import PolicyReasonCode
from app.schemas.common import (
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    PositiveMinorUnit,
    Sha256HexStr,
    StrictInputModel,
    SupportedCurrency,
    normalize_json_value,
)


def validate_aware_utc_datetime(value: object) -> datetime:
    """Validate a timezone-aware datetime (rejecting naive/non-datetime values) and normalize to UTC."""
    if isinstance(value, str):
        raw = value.strip()
        if raw.endswith("Z"):
            raw = f"{raw[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError("Timestamp must be a valid timezone-aware ISO datetime.") from exc
        value = parsed

    if not isinstance(value, datetime):
        raise ValueError("Timestamp must be a timezone-aware datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware (naive datetimes are rejected).")
    return value.astimezone(timezone.utc)


def validate_exact_non_negative_int(value: object) -> int:
    """Validate an exact int >= 0, rejecting bool/float/str/Decimal."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Value must be an exact integer (no bool/float/str).")
    if value < 0:
        raise ValueError("Value must be greater than or equal to zero.")
    return value


def validate_exact_positive_int(value: object) -> int:
    """Validate an exact int > 0, rejecting bool/float/str/Decimal."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Value must be an exact integer (no bool/float/str).")
    if value <= 0:
        raise ValueError("Value must be greater than zero.")
    return value


StrictAwareDatetime = Annotated[datetime, BeforeValidator(validate_aware_utc_datetime)]
ExactNonNegativeInt = Annotated[int, BeforeValidator(validate_exact_non_negative_int)]
ExactPositiveInt = Annotated[int, BeforeValidator(validate_exact_positive_int)]


class PolicyEngineError(ValidationDomainError):
    """Base domain error for Policy Engine structural/configuration failures."""


class PolicyInputError(PolicyEngineError):
    """Raised when a proposed financial action fails structural validation."""


class PolicyConfigurationError(PolicyEngineError):
    """Raised when policy configuration is missing, invalid, or incomplete."""


class PolicyContextError(PolicyEngineError):
    """Raised when required evaluation context is missing or inconsistent."""


class PolicyRuleId(str, Enum):
    """Canonical deterministic policy rule identifiers from ``POLICY_RULES.md``."""

    POL_001 = "POL-001"
    POL_002 = "POL-002"
    POL_003 = "POL-003"
    POL_004 = "POL-004"
    POL_005 = "POL-005"
    POL_006 = "POL-006"
    POL_007 = "POL-007"


class PolicyActionType(str, Enum):
    """Supported financial action types evaluated by the Policy Engine."""

    PAYMENT_PROPOSAL = "payment_proposal"


class PolicyVerdict(str, Enum):
    """Gateway-compatible three-way deterministic verdict (ADR 0008)."""

    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"


class RuleFindingStatus(str, Enum):
    """Detailed rule-level execution and evaluation classification."""

    PASSED = "passed"
    VIOLATION = "violation"
    REVIEW_REQUIRED = "review_required"
    CONFIGURATION_UNAVAILABLE = "configuration_unavailable"
    DATA_UNAVAILABLE = "data_unavailable"
    EXECUTION_ERROR = "execution_error"


class PolicyEvaluationOutcome(str, Enum):
    """Detailed aggregate outcome distinguishing passes, violations, and faults."""

    PASSED = "passed"
    POLICY_VIOLATION = "policy_violation"
    MANUAL_REVIEW_REQUIRED = "manual_review_required"
    CONFIGURATION_UNAVAILABLE = "configuration_unavailable"
    DATA_UNAVAILABLE = "data_unavailable"
    INVALID_ACTION = "invalid_action"
    EVALUATION_ERROR = "evaluation_error"


class ProposedFinancialAction(StrictInputModel):
    """Validated, immutable proposed financial action submitted for policy evaluation.

    All required identifiers, integer minor-unit amount, currency, action type,
    and UTC timestamp must be explicitly supplied with no unsafe defaults.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    action_id: uuid.UUID
    action_type: PolicyActionType
    payment_id: uuid.UUID | None = None
    idempotency_key: OptionalTrimmedStr = Field(default=None, max_length=128)
    source_account_id: uuid.UUID
    beneficiary_id: uuid.UUID
    invoice_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency
    proposed_at: StrictAwareDatetime


class PolicyRuleFinding(StrictInputModel):
    """Immutable deterministic evaluation finding for a single policy rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: PolicyRuleId
    rule_name: NonEmptyTrimmedStr
    status: RuleFindingStatus
    verdict: PolicyVerdict
    reason_code: PolicyReasonCode
    message: NonEmptyTrimmedStr = Field(max_length=500)
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence")
    @classmethod
    def _sanitize_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Ensure evidence contains only JSON-safe, non-float, non-sensitive values."""
        normalized = normalize_json_value(value)
        if not isinstance(normalized, dict):
            raise ValueError("Evidence must be a mapping.")
        return normalized


class PolicyEvaluationResult(StrictInputModel):
    """Structured, audit-ready policy evaluation output.

    ``authorizes_execution`` is permanently ``False`` because the Policy Engine
    only evaluates policy rules; the downstream Security Gateway and Stage 4
    human approvals govern authorization and execution.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    evaluation_id: uuid.UUID
    action_id: uuid.UUID | None
    action_type: PolicyActionType | None
    config_version: str | None
    config_hash: Sha256HexStr | None = None
    evaluated_at: StrictAwareDatetime | None
    evaluated_rule_ids: tuple[PolicyRuleId, ...]
    outcome: PolicyEvaluationOutcome
    gateway_verdict: PolicyVerdict
    findings: tuple[PolicyRuleFinding, ...]
    reason_codes: tuple[PolicyReasonCode, ...]
    authorizes_execution: Literal[False] = False

    @property
    def is_fail_closed(self) -> bool:
        """Return True when configuration, context, input, or execution failed safely."""
        return self.outcome in {
            PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE,
            PolicyEvaluationOutcome.DATA_UNAVAILABLE,
            PolicyEvaluationOutcome.INVALID_ACTION,
            PolicyEvaluationOutcome.EVALUATION_ERROR,
        }

    def to_audit_details(self) -> dict[str, Any]:
        """Return sanitized, JSON-safe metadata suitable for AuditService.append_event."""
        payload = {
            "evaluation_id": self.evaluation_id,
            "action_id": self.action_id,
            "action_type": self.action_type,
            "config_version": self.config_version,
            "config_hash": self.config_hash,
            "evaluated_at": self.evaluated_at,
            "evaluated_rule_ids": [rule_id.value for rule_id in self.evaluated_rule_ids],
            "outcome": self.outcome.value,
            "gateway_verdict": self.gateway_verdict.value,
            "reason_codes": [code.value for code in self.reason_codes],
            "authorizes_execution": self.authorizes_execution,
            "findings": [
                {
                    "rule_id": finding.rule_id.value,
                    "status": finding.status.value,
                    "verdict": finding.verdict.value,
                    "reason_code": finding.reason_code.value,
                    "evidence": finding.evidence,
                }
                for finding in self.findings
            ],
        }
        return normalize_json_value(payload)
