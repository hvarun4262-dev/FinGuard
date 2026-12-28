"""Immutable, fail-closed policy configuration for the FinGuard Policy Engine.

Unresolved policy parameters ``U2``–``U9`` from ``docs/POLICY_RULES.md`` MUST NOT
receive silently invented default values here. When left ``None``, rules that
depend on them explicitly report ``CONFIGURATION_UNAVAILABLE`` and fail closed.
"""

import hashlib
import json
from typing import Any

from pydantic import ConfigDict, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.money import INT64_MAX, Money
from app.policy.models import (
    ExactNonNegativeInt,
    ExactPositiveInt,
    PolicyConfigurationError,
    PolicyVerdict,
)
from app.schemas.common import (
    ExplicitBool,
    NonEmptyTrimmedStr,
    StrictInputModel,
    SupportedCurrency,
    normalize_json_value,
)


class PolicyConfiguration(StrictInputModel):
    """Immutable deterministic policy configuration snapshot.

    Fields corresponding to unresolved project-owner decisions ``U2``–``U9``
    default to ``None`` (explicitly unconfigured) rather than inventing numeric
    limits or fallback verdicts.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    config_version: NonEmptyTrimmedStr = Field(max_length=64)
    currency: SupportedCurrency = "INR"

    # U2 (POL-001): Verdict for open invoices where evaluated_utc_date > due_date.
    overdue_invoice_verdict: PolicyVerdict | None = None

    # U3 & U4 (POL-003): Beneficiary cooling-off duration and breach verdict.
    beneficiary_cooling_off_seconds: ExactNonNegativeInt | None = None
    cooling_off_violation_verdict: PolicyVerdict | None = None

    # U5 (POL-004): Single-payment hard limit and explicit optional soft review tier.
    single_payment_limit_minor: ExactPositiveInt | None = None
    single_payment_review_enabled: ExplicitBool | None = None
    single_payment_review_threshold_minor: ExactPositiveInt | None = None

    # U6 (POL-004): Rolling cumulative spend limit and window per source_account_id.
    period_spend_limit_minor: ExactPositiveInt | None = None
    spend_window_seconds: ExactPositiveInt | None = None

    # U7 (POL-005): Minimum remaining operating account balance floor (paise).
    min_account_balance_minor: ExactNonNegativeInt | None = None

    # U8 (POL-006): Account-scoped rolling payment velocity cap, window, and verdict.
    velocity_max_count: ExactPositiveInt | None = None
    velocity_window_seconds: ExactPositiveInt | None = None
    velocity_violation_verdict: PolicyVerdict | None = None

    # U9 (POL-007): Optional cross-invoice duplicate pattern heuristic.
    cross_invoice_duplicate_check_enabled: ExplicitBool | None = None
    duplicate_heuristic_window_seconds: ExactPositiveInt | None = None

    @model_validator(mode="after")
    def _validate_cross_field_invariants(self) -> "PolicyConfiguration":
        """Reject inconsistent, out-of-range, or contradictory threshold settings."""
        for label, amount in (
            ("single_payment_limit_minor", self.single_payment_limit_minor),
            (
                "single_payment_review_threshold_minor",
                self.single_payment_review_threshold_minor,
            ),
            ("period_spend_limit_minor", self.period_spend_limit_minor),
            ("min_account_balance_minor", self.min_account_balance_minor),
        ):
            if amount is not None:
                if amount > INT64_MAX:
                    raise ValueError(
                        f"{label} exceeds signed 64-bit integer bound ({INT64_MAX})."
                    )
                Money(amount, self.currency)

        if self.cooling_off_violation_verdict not in (
            None,
            PolicyVerdict.DENY,
            PolicyVerdict.REVIEW,
        ):
            raise ValueError(
                "cooling_off_violation_verdict must be 'deny' or 'review' when configured."
            )

        if self.velocity_violation_verdict not in (
            None,
            PolicyVerdict.DENY,
            PolicyVerdict.REVIEW,
        ):
            raise ValueError(
                "velocity_violation_verdict must be 'deny' or 'review' when configured."
            )

        if self.single_payment_review_enabled is False and (
            self.single_payment_review_threshold_minor is not None
        ):
            raise ValueError(
                "single_payment_review_threshold_minor must be None when single_payment_review_enabled is False."
            )

        if (
            self.single_payment_review_threshold_minor is not None
            and self.single_payment_limit_minor is not None
            and self.single_payment_review_threshold_minor > self.single_payment_limit_minor
        ):
            raise ValueError(
                "single_payment_review_threshold_minor cannot exceed single_payment_limit_minor."
            )

        if (
            self.single_payment_limit_minor is not None
            and self.period_spend_limit_minor is not None
            and self.period_spend_limit_minor < self.single_payment_limit_minor
        ):
            raise ValueError(
                "period_spend_limit_minor cannot be less than single_payment_limit_minor."
            )

        if self.cross_invoice_duplicate_check_enabled is False and (
            self.duplicate_heuristic_window_seconds is not None
        ):
            raise ValueError(
                "duplicate_heuristic_window_seconds must be None when cross_invoice_duplicate_check_enabled is False."
            )

        return self

    def missing_thresholds(self) -> tuple[str, ...]:
        """Return ordered field names of unresolved or unconfigured policy parameters."""
        missing: list[str] = []
        if self.overdue_invoice_verdict is None:
            missing.append("overdue_invoice_verdict")
        if self.beneficiary_cooling_off_seconds is None:
            missing.append("beneficiary_cooling_off_seconds")
        if self.cooling_off_violation_verdict is None:
            missing.append("cooling_off_violation_verdict")
        if self.single_payment_limit_minor is None:
            missing.append("single_payment_limit_minor")
        if self.single_payment_review_enabled is None:
            missing.append("single_payment_review_enabled")
        elif (
            self.single_payment_review_enabled is True
            and self.single_payment_review_threshold_minor is None
        ):
            missing.append("single_payment_review_threshold_minor")
        if self.period_spend_limit_minor is None:
            missing.append("period_spend_limit_minor")
        if self.spend_window_seconds is None:
            missing.append("spend_window_seconds")
        if self.min_account_balance_minor is None:
            missing.append("min_account_balance_minor")
        if self.velocity_max_count is None:
            missing.append("velocity_max_count")
        if self.velocity_window_seconds is None:
            missing.append("velocity_window_seconds")
        if self.velocity_violation_verdict is None:
            missing.append("velocity_violation_verdict")
        if self.cross_invoice_duplicate_check_enabled is None:
            missing.append("cross_invoice_duplicate_check_enabled")
        elif (
            self.cross_invoice_duplicate_check_enabled is True
            and self.duplicate_heuristic_window_seconds is None
        ):
            missing.append("duplicate_heuristic_window_seconds")
        return tuple(missing)

    @property
    def is_complete(self) -> bool:
        """Return True iff every required U2-U9 policy setting is explicitly configured."""
        return len(self.missing_thresholds()) == 0

    def validate_complete(self) -> None:
        """Raise PolicyConfigurationError if any required threshold is unconfigured."""
        missing = self.missing_thresholds()
        if missing:
            joined = ", ".join(missing)
            raise PolicyConfigurationError(
                f"Policy configuration {self.config_version!r} is incomplete; unconfigured parameters: {joined}."
            )

    def canonical_payload(self) -> dict[str, Any]:
        """Return a deterministic, JSON-safe mapping of all validated policy settings."""
        return canonicalize_policy_configuration(self)

    def compute_hash(self) -> str:
        """Return the canonical SHA-256 hex digest of this validated configuration."""
        return compute_policy_configuration_hash(self)

    def execution_policy_payload(self) -> dict[str, Any]:
        """Return canonical mapping of execution-relevant policy fields only."""
        return canonicalize_execution_policy(self)

    def compute_execution_policy_hash(self) -> str:
        """Return canonical SHA-256 hex digest of execution-relevant policy fields."""
        return compute_execution_policy_hash(self)


# Policy fields that govern execution-time payout eligibility and hard limits.
# Proposal-only metadata/heuristics (config_version, overdue_invoice_verdict,
# single_payment_review_*, velocity_*, cross_invoice_duplicate_*) are excluded
# so changing them never invalidates already-approved payments (Stage 4 H1).
EXECUTION_RELEVANT_POLICY_FIELDS: tuple[str, ...] = (
    "beneficiary_cooling_off_seconds",
    "cooling_off_violation_verdict",
    "currency",
    "min_account_balance_minor",
    "period_spend_limit_minor",
    "single_payment_limit_minor",
    "spend_window_seconds",
)


def canonicalize_execution_policy(config: PolicyConfiguration) -> dict[str, Any]:
    """Serialize only execution-relevant PolicyConfiguration fields deterministically."""
    if not isinstance(config, PolicyConfiguration):
        raise PolicyConfigurationError(
            "Canonical execution-policy hashing requires a validated PolicyConfiguration instance."
        )
    raw_fields: dict[str, Any] = {
        field_name: getattr(config, field_name)
        for field_name in EXECUTION_RELEVANT_POLICY_FIELDS
    }
    try:
        normalized = normalize_json_value(raw_fields)
    except ValueError as exc:
        raise PolicyConfigurationError(
            "Execution-relevant policy configuration contains unsupported values."
        ) from exc
    if not isinstance(normalized, dict):
        raise PolicyConfigurationError(
            "Canonical execution-policy payload must be a dictionary."
        )
    return normalized


def compute_execution_policy_hash(config: PolicyConfiguration) -> str:
    """Compute a deterministic SHA-256 digest over execution-relevant policy fields."""
    payload = canonicalize_execution_policy(config)
    try:
        canonical_bytes = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyConfigurationError(
            "Failed to serialize execution-relevant policy configuration for hashing."
        ) from exc
    return hashlib.sha256(canonical_bytes).hexdigest()


def canonicalize_policy_configuration(config: PolicyConfiguration) -> dict[str, Any]:
    """Serialize all validated PolicyConfiguration fields to a deterministic dict.

    Fails closed with ``PolicyConfigurationError`` if ``config`` is not a
    validated ``PolicyConfiguration`` instance or contains non-deterministic /
    unsupported values.
    """
    if not isinstance(config, PolicyConfiguration):
        raise PolicyConfigurationError(
            "Canonical policy hashing requires a validated PolicyConfiguration instance."
        )
    raw_fields: dict[str, Any] = {}
    for field_name in sorted(type(config).model_fields.keys()):
        raw_fields[field_name] = getattr(config, field_name)
    try:
        normalized = normalize_json_value(raw_fields)
    except ValueError as exc:
        raise PolicyConfigurationError(
            "Policy configuration contains unsupported values for canonical hashing."
        ) from exc
    if not isinstance(normalized, dict):
        raise PolicyConfigurationError(
            "Canonical policy configuration payload must be a dictionary."
        )
    return normalized


def compute_policy_configuration_hash(config: PolicyConfiguration) -> str:
    """Compute a deterministic SHA-256 hex digest over a complete PolicyConfiguration."""
    payload = canonicalize_policy_configuration(config)
    try:
        canonical_bytes = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyConfigurationError(
            "Failed to serialize policy configuration for canonical hashing."
        ) from exc
    return hashlib.sha256(canonical_bytes).hexdigest()


class PolicyEnvironmentSettings(BaseSettings):
    """Static environment loader for ``FINGUARD_BANK_POLICY_*`` settings (Decision U10).

    Leaves all unresolved ``U2``–``U9`` parameters unset (``None``) when not
    present in environment variables, preserving fail-closed behavior.
    """

    config_version: str | None = None
    currency: str = "INR"
    overdue_invoice_verdict: PolicyVerdict | None = None
    beneficiary_cooling_off_seconds: int | None = None
    cooling_off_violation_verdict: PolicyVerdict | None = None
    single_payment_limit_minor: int | None = None
    single_payment_review_enabled: bool | None = None
    single_payment_review_threshold_minor: int | None = None
    period_spend_limit_minor: int | None = None
    spend_window_seconds: int | None = None
    min_account_balance_minor: int | None = None
    velocity_max_count: int | None = None
    velocity_window_seconds: int | None = None
    velocity_violation_verdict: PolicyVerdict | None = None
    cross_invoice_duplicate_check_enabled: bool | None = None
    duplicate_heuristic_window_seconds: int | None = None

    model_config = SettingsConfigDict(
        env_prefix="FINGUARD_BANK_POLICY_",
        case_sensitive=False,
        extra="ignore",
    )

    def to_policy_configuration(self) -> PolicyConfiguration | None:
        """Build a validated PolicyConfiguration, or return None if config_version is unset."""
        if self.config_version is None or not self.config_version.strip():
            return None
        return PolicyConfiguration(
            config_version=self.config_version,
            currency=self.currency,
            overdue_invoice_verdict=self.overdue_invoice_verdict,
            beneficiary_cooling_off_seconds=self.beneficiary_cooling_off_seconds,
            cooling_off_violation_verdict=self.cooling_off_violation_verdict,
            single_payment_limit_minor=self.single_payment_limit_minor,
            single_payment_review_enabled=self.single_payment_review_enabled,
            single_payment_review_threshold_minor=self.single_payment_review_threshold_minor,
            period_spend_limit_minor=self.period_spend_limit_minor,
            spend_window_seconds=self.spend_window_seconds,
            min_account_balance_minor=self.min_account_balance_minor,
            velocity_max_count=self.velocity_max_count,
            velocity_window_seconds=self.velocity_window_seconds,
            velocity_violation_verdict=self.velocity_violation_verdict,
            cross_invoice_duplicate_check_enabled=self.cross_invoice_duplicate_check_enabled,
            duplicate_heuristic_window_seconds=self.duplicate_heuristic_window_seconds,
        )


def load_policy_configuration_from_env() -> PolicyConfiguration | None:
    """Load policy configuration from ``FINGUARD_BANK_POLICY_*`` env vars without inventing thresholds."""
    return PolicyEnvironmentSettings().to_policy_configuration()
