"""Structured decision and audit-metadata models for the FinGuard Security Gateway."""

from enum import Enum
from typing import Any, Literal
import uuid

from pydantic import ConfigDict, Field, field_validator

from app.models.enums import AuditOutcome
from app.policy.models import StrictAwareDatetime
from app.policy.reason_codes import PolicyReasonCode
from app.schemas.common import (
    NonEmptyTrimmedStr,
    OptionalTrimmedStr,
    Sha256HexStr,
    StrictInputModel,
    normalize_json_value,
)
from app.security.reason_codes import GatewayReasonCode


class GatewayDecisionStatus(str, Enum):
    """Authoritative Security Gateway outcome statuses."""

    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"
    ERROR = "error"


class ReservationDirective(str, Enum):
    """Non-executing persistence intent passed onward to Stage 3F."""

    CREATE_ACTIVE_HOLD = "create_active_hold"
    NONE = "none"


class SecurityCheckName(str, Enum):
    """Canonical ordered security check groups evaluated by SecurityGateway."""

    REQUEST_INTEGRITY = "request_integrity"
    PRINCIPAL_AND_ACCOUNT_AUTH = "principal_and_account_auth"
    ACCOUNT_SECURITY = "account_security"
    BENEFICIARY_SECURITY = "beneficiary_security"
    PAYMENT_LIFECYCLE = "payment_lifecycle"
    RESERVATION_AND_ACCOUNTING = "reservation_and_accounting"
    POLICY_ENGINE = "policy_engine"


_ALLOWED_CHECK_EVIDENCE_KEYS: frozenset[str] = frozenset(
    {
        "account_active_reserved_minor",
        "account_currency",
        "account_status",
        "account_type",
        "action_id",
        "action_type",
        "allowlisted_at_utc",
        "available_balance_minor",
        "beneficiary_currency",
        "beneficiary_id",
        "beneficiary_status",
        "config_version",
        "current_status",
        "error_type",
        "evaluated_at_utc",
        "evaluated_rule_count",
        "existing_reservation_id",
        "existing_reservation_status",
        "has_approval_id",
        "has_gateway_decision_audit_id",
        "has_transaction_id",
        "invoice_id",
        "is_allowlisted",
        "ledger_balance_minor",
        "mismatch_fields",
        "missing_contexts",
        "payment_id",
        "policy_config_hash",
        "policy_evaluation_id",
        "policy_gateway_verdict",
        "policy_outcome",
        "principal_id",
        "principal_type",
        "projected_remaining_minor",
        "proposed_amount_minor",
        "proposed_currency",
        "request_id",
        "source_account_id",
        "total_usage_minor",
    }
)


def sanitize_check_evidence(raw_evidence: dict[str, Any]) -> dict[str, Any]:
    """Keep only allowlisted, JSON-safe, non-sensitive check evidence fields."""
    filtered = {
        key: value
        for key, value in raw_evidence.items()
        if key in _ALLOWED_CHECK_EVIDENCE_KEYS
    }
    normalized = normalize_json_value(filtered)
    if not isinstance(normalized, dict):
        raise ValueError("Sanitized check evidence must be a dictionary.")
    return normalized


class SecurityCheckResult(StrictInputModel):
    """Deterministic result for a single Security Gateway check group."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    check_name: SecurityCheckName
    status: GatewayDecisionStatus
    reason_codes: tuple[GatewayReasonCode, ...] = Field(min_length=1)
    message: NonEmptyTrimmedStr = Field(max_length=500)
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence")
    @classmethod
    def _sanitize_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        return sanitize_check_evidence(value)


class SecurityDecision(StrictInputModel):
    """Authoritative, immutable, audit-ready Security Gateway decision.

    ``authorizes_execution`` is permanently ``False`` because Stage 3E is a
    pure deterministic decision boundary; Stage 3F handles atomic persistence
    and Stage 4 handles cryptographic human approval and execution.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_id: uuid.UUID
    request_id: uuid.UUID | None
    action_id: uuid.UUID | None
    idempotency_key: str | None
    principal_id: str | None
    principal_type: str | None
    policy_evaluation_id: uuid.UUID | None
    policy_config_version: str | None
    policy_config_hash: Sha256HexStr | None = None
    status: GatewayDecisionStatus
    recommended_audit_outcome: AuditOutcome
    reservation_directive: ReservationDirective
    authorizes_execution: Literal[False] = False
    checks: tuple[SecurityCheckResult, ...]
    reason_codes: tuple[GatewayReasonCode, ...] = Field(min_length=1)
    deny_reason_codes: tuple[GatewayReasonCode, ...] = ()
    policy_reason_codes: tuple[PolicyReasonCode, ...] = ()
    evaluated_at: StrictAwareDatetime | None
    correlation_id: OptionalTrimmedStr = Field(default=None, max_length=64)

    def to_audit_details(self) -> dict[str, Any]:
        """Return allowlisted, sanitized, JSON-safe metadata for Stage 3F audit logs."""
        payload = {
            "decision_id": self.decision_id,
            "request_id": self.request_id,
            "action_id": self.action_id,
            "idempotency_key": self.idempotency_key,
            "principal_id": self.principal_id,
            "principal_type": self.principal_type,
            "policy_evaluation_id": self.policy_evaluation_id,
            "policy_config_version": self.policy_config_version,
            "policy_config_hash": self.policy_config_hash,
            "status": self.status.value,
            "recommended_audit_outcome": self.recommended_audit_outcome.value,
            "reservation_directive": self.reservation_directive.value,
            "authorizes_execution": self.authorizes_execution,
            "evaluated_at": self.evaluated_at,
            "correlation_id": self.correlation_id,
            "reason_codes": [code.value for code in self.reason_codes],
            "deny_reason_codes": [code.value for code in self.deny_reason_codes],
            "policy_reason_codes": [code.value for code in self.policy_reason_codes],
            "checks": [
                {
                    "check_name": check.check_name.value,
                    "status": check.status.value,
                    "reason_codes": [code.value for code in check.reason_codes],
                    "evidence": sanitize_check_evidence(check.evidence),
                }
                for check in self.checks
            ],
        }
        normalized = normalize_json_value(payload)
        if not isinstance(normalized, dict):
            raise ValueError("Audit details payload must serialize to a JSON object.")
        return normalized
