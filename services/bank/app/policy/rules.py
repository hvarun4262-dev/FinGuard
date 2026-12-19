"""Pure deterministic policy rule evaluators (POL-001 through POL-007).

Each rule evaluator is side-effect-free, makes zero database or network calls,
never consults an LLM or untrusted text (such as ``raw_source_text``), and
returns an immutable ``PolicyRuleFinding`` with a documented ``PolicyReasonCode``.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from types import MappingProxyType
from typing import Any

from app.models.enums import AccountStatus, AccountType, BeneficiaryStatus, InvoiceStatus
from app.money import INT64_MAX, INT64_MIN, Money, MoneyOverflowError
from app.policy.configuration import PolicyConfiguration
from app.policy.context import PolicyEvaluationContext
from app.policy.models import (
    PolicyRuleFinding,
    PolicyRuleId,
    PolicyVerdict,
    ProposedFinancialAction,
    RuleFindingStatus,
)
from app.policy.reason_codes import PolicyReasonCode

RuleEvaluator = Callable[
    [ProposedFinancialAction, PolicyEvaluationContext, PolicyConfiguration],
    PolicyRuleFinding,
]


@dataclass(frozen=True, slots=True)
class PolicyRuleDefinition:
    """Metadata and evaluator binding for a canonical FinGuard policy rule."""

    rule_id: PolicyRuleId
    rule_name: str
    description: str
    evaluator: RuleEvaluator


def _build_finding(
    *,
    rule_id: PolicyRuleId,
    rule_name: str,
    status: RuleFindingStatus,
    verdict: PolicyVerdict,
    reason_code: PolicyReasonCode,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> PolicyRuleFinding:
    return PolicyRuleFinding(
        rule_id=rule_id,
        rule_name=rule_name,
        status=status,
        verdict=verdict,
        reason_code=reason_code,
        message=message,
        evidence=evidence or {},
    )


def _passed(
    rule_id: PolicyRuleId,
    rule_name: str,
    reason_code: PolicyReasonCode,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> PolicyRuleFinding:
    return _build_finding(
        rule_id=rule_id,
        rule_name=rule_name,
        status=RuleFindingStatus.PASSED,
        verdict=PolicyVerdict.ALLOW,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
    )


def _violation(
    rule_id: PolicyRuleId,
    rule_name: str,
    reason_code: PolicyReasonCode,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> PolicyRuleFinding:
    return _build_finding(
        rule_id=rule_id,
        rule_name=rule_name,
        status=RuleFindingStatus.VIOLATION,
        verdict=PolicyVerdict.DENY,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
    )


def _review(
    rule_id: PolicyRuleId,
    rule_name: str,
    reason_code: PolicyReasonCode,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> PolicyRuleFinding:
    return _build_finding(
        rule_id=rule_id,
        rule_name=rule_name,
        status=RuleFindingStatus.REVIEW_REQUIRED,
        verdict=PolicyVerdict.REVIEW,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
    )


def _config_unavailable(
    rule_id: PolicyRuleId,
    rule_name: str,
    reason_code: PolicyReasonCode,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> PolicyRuleFinding:
    return _build_finding(
        rule_id=rule_id,
        rule_name=rule_name,
        status=RuleFindingStatus.CONFIGURATION_UNAVAILABLE,
        verdict=PolicyVerdict.DENY,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
    )


def _data_unavailable(
    rule_id: PolicyRuleId,
    rule_name: str,
    reason_code: PolicyReasonCode,
    message: str,
    evidence: dict[str, Any] | None = None,
) -> PolicyRuleFinding:
    return _build_finding(
        rule_id=rule_id,
        rule_name=rule_name,
        status=RuleFindingStatus.DATA_UNAVAILABLE,
        verdict=PolicyVerdict.DENY,
        reason_code=reason_code,
        message=message,
        evidence=evidence,
    )


def evaluate_pol_001_invoice_binding(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-001: Verify authoritative invoice status, payee, currency, amount, and due date."""
    rule_id = PolicyRuleId.POL_001
    rule_name = "Authoritative Invoice-to-Payment Binding"

    if config.overdue_invoice_verdict is None:
        return _config_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_CONFIG_INVALID,
            "Overdue invoice policy verdict (U2) is not configured.",
            {"missing_config": ["overdue_invoice_verdict"]},
        )

    invoice = context.invoice
    if invoice is None or invoice.invoice_id != action.invoice_id:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_MISSING,
            "Authoritative invoice context is unavailable or mismatched.",
            {
                "proposed_invoice_id": action.invoice_id,
                "context_invoice_id": invoice.invoice_id if invoice is not None else None,
            },
        )

    evaluated_utc_date = context.evaluated_at.date()
    is_overdue = evaluated_utc_date > invoice.due_date
    evidence = {
        "invoice_id": invoice.invoice_id,
        "invoice_number": invoice.invoice_number,
        "invoice_status": invoice.status.value,
        "invoice_beneficiary_id": invoice.beneficiary_id,
        "proposed_beneficiary_id": action.beneficiary_id,
        "invoice_amount_minor": invoice.amount_minor,
        "proposed_amount_minor": action.amount_minor,
        "invoice_currency": invoice.currency,
        "proposed_currency": action.currency,
        "due_date": invoice.due_date,
        "evaluated_utc_date": evaluated_utc_date,
        "is_overdue": is_overdue,
    }

    if invoice.status != InvoiceStatus.OPEN:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_NOT_OPEN,
            f"Invoice status {invoice.status.value!r} is not open.",
            evidence,
        )

    if action.beneficiary_id != invoice.beneficiary_id:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_BENEFICIARY_MISMATCH,
            "Proposed beneficiary does not match the authoritative invoice beneficiary.",
            evidence,
        )

    if action.currency != invoice.currency:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_CURRENCY_MISMATCH,
            "Proposed currency does not match the authoritative invoice currency.",
            evidence,
        )

    if Money(action.amount_minor, action.currency) != Money(
        invoice.amount_minor, invoice.currency
    ):
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_AMOUNT_MISMATCH,
            "Proposed amount does not match the authoritative invoice amount.",
            evidence,
        )

    if is_overdue:
        if config.overdue_invoice_verdict == PolicyVerdict.REVIEW:
            return _review(
                rule_id,
                rule_name,
                PolicyReasonCode.INVOICE_OVERDUE_REVIEW,
                "Open invoice is past its UTC due date and requires manual review.",
                evidence,
            )
        if config.overdue_invoice_verdict == PolicyVerdict.DENY:
            return _violation(
                rule_id,
                rule_name,
                PolicyReasonCode.INVOICE_OVERDUE_DENIED,
                "Open invoice is past its UTC due date and is denied by policy configuration.",
                evidence,
            )
        return _passed(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_BOUND,
            "Proposed payment matches authoritative open invoice terms (overdue permitted by configuration).",
            evidence,
        )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.INVOICE_BOUND,
        "Proposed payment matches authoritative open invoice terms.",
        evidence,
    )


def evaluate_pol_002_beneficiary_verification(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    _config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-002: Verify beneficiary active status, explicit allowlist flag, and currency."""
    rule_id = PolicyRuleId.POL_002
    rule_name = "Beneficiary Operational Status & Allowlist Verification"

    beneficiary = context.beneficiary
    if beneficiary is None or beneficiary.beneficiary_id != action.beneficiary_id:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_MISSING,
            "Authoritative beneficiary context is unavailable or mismatched.",
            {
                "proposed_beneficiary_id": action.beneficiary_id,
                "context_beneficiary_id": (
                    beneficiary.beneficiary_id if beneficiary is not None else None
                ),
            },
        )

    evidence = {
        "beneficiary_id": beneficiary.beneficiary_id,
        "beneficiary_code": beneficiary.beneficiary_code,
        "beneficiary_status": beneficiary.status.value,
        "is_allowlisted": beneficiary.is_allowlisted,
        "beneficiary_currency": beneficiary.currency,
        "proposed_currency": action.currency,
    }

    if beneficiary.status != BeneficiaryStatus.ACTIVE:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_NOT_ACTIVE,
            f"Beneficiary status {beneficiary.status.value!r} is not active.",
            evidence,
        )

    if beneficiary.is_allowlisted is not True:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_NOT_ALLOWLISTED,
            "Beneficiary is not explicitly allowlisted.",
            evidence,
        )

    if beneficiary.currency != action.currency:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_CURRENCY_MISMATCH,
            "Beneficiary currency does not match proposed payment currency.",
            evidence,
        )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.BENEFICIARY_VERIFIED,
        "Beneficiary is active, allowlisted, and currency-matched.",
        evidence,
    )


def evaluate_pol_003_beneficiary_cooling_off(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-003: Enforce cooling-off duration since ``Beneficiary.allowlisted_at``."""
    rule_id = PolicyRuleId.POL_003
    rule_name = "Newly Allowlisted Beneficiary Cooling-Off Enforcement"

    if (
        config.beneficiary_cooling_off_seconds is None
        or config.cooling_off_violation_verdict is None
    ):
        missing_cfg: list[str] = []
        if config.beneficiary_cooling_off_seconds is None:
            missing_cfg.append("beneficiary_cooling_off_seconds")
        if config.cooling_off_violation_verdict is None:
            missing_cfg.append("cooling_off_violation_verdict")
        return _config_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.COOLING_OFF_CONFIG_INVALID,
            "Beneficiary cooling-off policy configuration (U3/U4) is not configured.",
            {"missing_config": missing_cfg},
        )

    beneficiary = context.beneficiary
    if beneficiary is None or beneficiary.beneficiary_id != action.beneficiary_id:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_MISSING,
            "Authoritative beneficiary context is unavailable or mismatched.",
            {
                "proposed_beneficiary_id": action.beneficiary_id,
                "context_beneficiary_id": (
                    beneficiary.beneficiary_id if beneficiary is not None else None
                ),
            },
        )

    if beneficiary.is_allowlisted is not True:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_NOT_ALLOWLISTED,
            "Beneficiary is not allowlisted and cannot satisfy cooling-off.",
            {
                "beneficiary_id": beneficiary.beneficiary_id,
                "is_allowlisted": beneficiary.is_allowlisted,
                "allowlisted_at_utc": beneficiary.allowlisted_at,
                "evaluated_at_utc": context.evaluated_at,
                "required_cooling_off_seconds": config.beneficiary_cooling_off_seconds,
            },
        )

    if beneficiary.allowlisted_at is None:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_ALLOWLISTED_AT_MISSING,
            "Allowlisted beneficiary is missing required allowlisted_at UTC timestamp.",
            {
                "beneficiary_id": beneficiary.beneficiary_id,
                "is_allowlisted": beneficiary.is_allowlisted,
                "allowlisted_at_utc": None,
                "evaluated_at_utc": context.evaluated_at,
                "required_cooling_off_seconds": config.beneficiary_cooling_off_seconds,
            },
        )

    if beneficiary.allowlisted_at > context.evaluated_at:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.COOLING_OFF_CLOCK_ANOMALY,
            "Beneficiary allowlisted_at timestamp is in the future relative to evaluation time.",
            {
                "beneficiary_id": beneficiary.beneficiary_id,
                "allowlisted_at_utc": beneficiary.allowlisted_at,
                "evaluated_at_utc": context.evaluated_at,
                "required_cooling_off_seconds": config.beneficiary_cooling_off_seconds,
            },
        )

    elapsed_delta = context.evaluated_at - beneficiary.allowlisted_at
    required_delta = timedelta(seconds=config.beneficiary_cooling_off_seconds)
    elapsed_seconds_floor = (elapsed_delta.days * 86400) + elapsed_delta.seconds
    evidence = {
        "beneficiary_id": beneficiary.beneficiary_id,
        "allowlisted_at_utc": beneficiary.allowlisted_at,
        "evaluated_at_utc": context.evaluated_at,
        "elapsed_seconds": elapsed_seconds_floor,
        "required_cooling_off_seconds": config.beneficiary_cooling_off_seconds,
    }

    if elapsed_delta < required_delta:
        if config.cooling_off_violation_verdict == PolicyVerdict.REVIEW:
            return _review(
                rule_id,
                rule_name,
                PolicyReasonCode.BENEFICIARY_COOLING_OFF_ACTIVE,
                "Beneficiary is within the mandatory cooling-off window and requires review.",
                evidence,
            )
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.BENEFICIARY_COOLING_OFF_ACTIVE,
            "Beneficiary has not completed the mandatory allowlisting cooling-off period.",
            evidence,
        )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.BENEFICIARY_COOLING_OFF_SATISFIED,
        "Beneficiary allowlisting cooling-off period is satisfied.",
        evidence,
    )


def evaluate_pol_004_spend_limits(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-004: Enforce single-payment and rolling-window cumulative spend limits."""
    rule_id = PolicyRuleId.POL_004
    rule_name = "Per-Transaction & Cumulative Rolling Spend-Limit Enforcement"

    missing_cfg: list[str] = []
    if config.single_payment_limit_minor is None:
        missing_cfg.append("single_payment_limit_minor")
    if config.single_payment_review_enabled is None:
        missing_cfg.append("single_payment_review_enabled")
    elif (
        config.single_payment_review_enabled is True
        and config.single_payment_review_threshold_minor is None
    ):
        missing_cfg.append("single_payment_review_threshold_minor")
    if config.period_spend_limit_minor is None:
        missing_cfg.append("period_spend_limit_minor")
    if config.spend_window_seconds is None:
        missing_cfg.append("spend_window_seconds")

    if missing_cfg or config.currency != action.currency:
        return _config_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_LIMIT_CONFIG_INVALID,
            "Spend-limit policy configuration (U5/U6) is incomplete or currency-mismatched.",
            {
                "missing_config": missing_cfg,
                "config_currency": config.currency,
                "proposed_currency": action.currency,
            },
        )

    assert config.single_payment_limit_minor is not None
    assert config.period_spend_limit_minor is not None
    assert config.spend_window_seconds is not None

    usage = context.spend_usage
    if usage is None:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_USAGE_MISSING,
            "Rolling-window account spend usage summary is unavailable.",
            {"source_account_id": action.source_account_id},
        )

    expected_window = timedelta(seconds=config.spend_window_seconds)
    try:
        recomputed_total = (
            Money(usage.executed_minor, usage.currency)
            + Money(usage.reversed_minor, usage.currency)
            + Money(usage.active_reserved_minor, usage.currency)
        )
    except MoneyOverflowError:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_USAGE_INVALID,
            "Spend usage summary exceeds 64-bit integer monetary bounds.",
            {"source_account_id": action.source_account_id},
        )

    if (
        usage.source_account_id != action.source_account_id
        or usage.currency != action.currency
        or usage.window_end != context.evaluated_at
        or (usage.window_end - usage.window_start) != expected_window
        or recomputed_total.amount_minor != usage.total_usage_minor
    ):
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_USAGE_INVALID,
            "Spend usage summary failed account, currency, window, or accounting integrity checks.",
            {
                "proposed_source_account_id": action.source_account_id,
                "usage_source_account_id": usage.source_account_id,
                "proposed_currency": action.currency,
                "usage_currency": usage.currency,
                "evaluated_at_utc": context.evaluated_at,
                "window_start_utc": usage.window_start,
                "window_end_utc": usage.window_end,
                "expected_window_seconds": config.spend_window_seconds,
                "reported_total_usage_minor": usage.total_usage_minor,
                "recomputed_total_usage_minor": recomputed_total.amount_minor,
            },
        )

    proposed_money = Money(action.amount_minor, action.currency)
    single_limit_money = Money(config.single_payment_limit_minor, config.currency)
    period_limit_money = Money(config.period_spend_limit_minor, config.currency)
    existing_spend_money = Money(usage.total_usage_minor, usage.currency)

    projected_raw_minor = existing_spend_money.amount_minor + proposed_money.amount_minor
    projected_within_int64 = INT64_MIN <= projected_raw_minor <= INT64_MAX
    projected_evidence_value: int | str = (
        projected_raw_minor if projected_within_int64 else str(projected_raw_minor)
    )

    evidence = {
        "proposed_amount_minor": proposed_money.amount_minor,
        "single_payment_limit_minor": single_limit_money.amount_minor,
        "single_payment_review_threshold_minor": config.single_payment_review_threshold_minor,
        "existing_period_spend_minor": existing_spend_money.amount_minor,
        "executed_minor": usage.executed_minor,
        "reversed_minor": usage.reversed_minor,
        "active_reserved_minor": usage.active_reserved_minor,
        "projected_period_spend_minor": projected_evidence_value,
        "period_spend_limit_minor": period_limit_money.amount_minor,
        "window_start_utc": usage.window_start,
        "window_end_utc": usage.window_end,
        "scope": "source_account_id",
    }

    if proposed_money > single_limit_money:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_LIMIT_SINGLE_EXCEEDED,
            "Proposed payment amount exceeds the configured single-payment limit.",
            evidence,
        )

    if not projected_within_int64 or (
        existing_spend_money + proposed_money
    ) > period_limit_money:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_LIMIT_PERIOD_EXCEEDED,
            "Projected rolling-window spend exceeds the configured period spend limit.",
            evidence,
        )

    if (
        config.single_payment_review_enabled is True
        and config.single_payment_review_threshold_minor is not None
        and proposed_money
        > Money(config.single_payment_review_threshold_minor, config.currency)
    ):
        return _review(
            rule_id,
            rule_name,
            PolicyReasonCode.SPEND_LIMIT_REVIEW_REQUIRED,
            "Proposed payment amount exceeds the soft review threshold and requires manual review.",
            evidence,
        )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.SPEND_LIMIT_WITHIN_BOUNDS,
        "Proposed payment is within single-payment and rolling-period spend limits.",
        evidence,
    )


def evaluate_pol_005_minimum_balance(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-005: Verify operating account status and minimum available balance after reservations."""
    rule_id = PolicyRuleId.POL_005
    rule_name = "Source Account Operational Status & Minimum Available Balance Enforcement"

    if config.min_account_balance_minor is None or config.currency != action.currency:
        return _config_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.MIN_BALANCE_CONFIG_INVALID,
            "Minimum account balance configuration (U7) is missing or currency-mismatched.",
            {
                "missing_config": (
                    ["min_account_balance_minor"]
                    if config.min_account_balance_minor is None
                    else []
                ),
                "config_currency": config.currency,
                "proposed_currency": action.currency,
            },
        )

    account = context.account
    if account is None or account.account_id != action.source_account_id:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.SOURCE_ACCOUNT_MISSING,
            "Authoritative source account context is unavailable or mismatched.",
            {
                "proposed_source_account_id": action.source_account_id,
                "context_account_id": (
                    account.account_id if account is not None else None
                ),
            },
        )

    base_evidence = {
        "source_account_id": account.account_id,
        "account_type": account.account_type.value,
        "account_status": account.status.value,
        "account_currency": account.currency,
        "proposed_currency": action.currency,
        "ledger_balance_minor": account.balance_minor,
        "active_reserved_minor": account.active_reserved_minor,
        "proposed_amount_minor": action.amount_minor,
        "min_account_balance_minor": config.min_account_balance_minor,
    }

    if account.account_type != AccountType.OPERATING:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.SOURCE_ACCOUNT_INVALID_TYPE,
            f"Source account type {account.account_type.value!r} is not 'operating'.",
            base_evidence,
        )

    if account.status != AccountStatus.ACTIVE:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.SOURCE_ACCOUNT_NOT_ACTIVE,
            f"Source account status {account.status.value!r} is not active.",
            base_evidence,
        )

    if account.currency != action.currency:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.SOURCE_ACCOUNT_CURRENCY_MISMATCH,
            "Source account currency does not match proposed payment currency.",
            base_evidence,
        )

    if account.active_reserved_minor is None:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.ACTIVE_RESERVED_MISSING,
            "Active reservation total for the source account is unavailable.",
            base_evidence,
        )

    available_raw = account.balance_minor - account.active_reserved_minor
    projected_raw = available_raw - action.amount_minor

    # Validate arithmetic with Money when values stay within signed 64-bit bounds.
    if INT64_MIN <= available_raw <= INT64_MAX:
        available_money = Money(account.balance_minor, account.currency) - Money(
            account.active_reserved_minor, account.currency
        )
        available_evidence: int | str = available_money.amount_minor
    else:
        available_evidence = str(available_raw)

    if INT64_MIN <= projected_raw <= INT64_MAX:
        projected_evidence: int | str = projected_raw
    else:
        projected_evidence = str(projected_raw)

    evidence = {
        **base_evidence,
        "available_balance_minor": available_evidence,
        "projected_remaining_minor": projected_evidence,
    }

    if projected_raw < 0:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INSUFFICIENT_AVAILABLE_BALANCE,
            "Available operating account balance after active reservations is insufficient.",
            evidence,
        )

    min_floor = Money(config.min_account_balance_minor, config.currency)
    if Money(projected_raw, account.currency) < min_floor:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.MINIMUM_BALANCE_VIOLATION,
            "Projected remaining balance falls below the configured minimum balance floor.",
            evidence,
        )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.BALANCE_SUFFICIENT,
        "Source account is active and retains sufficient balance above the minimum floor.",
        evidence,
    )


def evaluate_pol_006_payment_velocity(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-006: Enforce account-scoped rolling-window payment velocity limit."""
    rule_id = PolicyRuleId.POL_006
    rule_name = "Account-Scoped Payment Velocity Limit"

    missing_cfg: list[str] = []
    if config.velocity_max_count is None:
        missing_cfg.append("velocity_max_count")
    if config.velocity_window_seconds is None:
        missing_cfg.append("velocity_window_seconds")
    if config.velocity_violation_verdict is None:
        missing_cfg.append("velocity_violation_verdict")

    if missing_cfg:
        return _config_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.VELOCITY_CONFIG_INVALID,
            "Payment velocity policy configuration (U8) is incomplete.",
            {"missing_config": missing_cfg},
        )

    assert config.velocity_max_count is not None
    assert config.velocity_window_seconds is not None

    velocity = context.velocity
    if velocity is None:
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.VELOCITY_DATA_MISSING,
            "Account velocity window count is unavailable.",
            {"source_account_id": action.source_account_id},
        )

    expected_window = timedelta(seconds=config.velocity_window_seconds)
    if (
        velocity.source_account_id != action.source_account_id
        or velocity.window_end != context.evaluated_at
        or (velocity.window_end - velocity.window_start) != expected_window
    ):
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.VELOCITY_DATA_INVALID,
            "Velocity context failed account or rolling-window consistency checks.",
            {
                "proposed_source_account_id": action.source_account_id,
                "velocity_source_account_id": velocity.source_account_id,
                "evaluated_at_utc": context.evaluated_at,
                "window_start_utc": velocity.window_start,
                "window_end_utc": velocity.window_end,
                "expected_window_seconds": config.velocity_window_seconds,
            },
        )

    evidence = {
        "source_account_id": action.source_account_id,
        "observed_count_in_window": velocity.qualifying_payment_count,
        "velocity_max_count": config.velocity_max_count,
        "velocity_window_seconds": config.velocity_window_seconds,
        "window_start_utc": velocity.window_start,
        "window_end_utc": velocity.window_end,
        "grouping_scope": "source_account_id",
    }

    if velocity.qualifying_payment_count >= config.velocity_max_count:
        if config.velocity_violation_verdict == PolicyVerdict.REVIEW:
            return _review(
                rule_id,
                rule_name,
                PolicyReasonCode.VELOCITY_LIMIT_EXCEEDED,
                "Source account payment velocity cap reached and requires manual review.",
                evidence,
            )
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.VELOCITY_LIMIT_EXCEEDED,
            "Source account payment velocity limit exceeded within rolling window.",
            evidence,
        )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.VELOCITY_WITHIN_LIMIT,
        "Source account payment velocity is within the configured window limit.",
        evidence,
    )


def evaluate_pol_007_duplicate_payment(
    action: ProposedFinancialAction,
    context: PolicyEvaluationContext,
    config: PolicyConfiguration,
) -> PolicyRuleFinding:
    """POL-007: Detect duplicate invoice payments and optional cross-invoice duplicates."""
    rule_id = PolicyRuleId.POL_007
    rule_name = "Duplicate Invoice-Payment & Optional Cross-Invoice Duplicate Detection"

    missing_cfg: list[str] = []
    if config.cross_invoice_duplicate_check_enabled is None:
        missing_cfg.append("cross_invoice_duplicate_check_enabled")
    elif (
        config.cross_invoice_duplicate_check_enabled is True
        and config.duplicate_heuristic_window_seconds is None
    ):
        missing_cfg.append("duplicate_heuristic_window_seconds")

    if missing_cfg:
        return _config_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.DUPLICATE_CONFIG_INVALID,
            "Duplicate payment detection configuration (U9) is incomplete.",
            {"missing_config": missing_cfg},
        )

    invoice = context.invoice
    duplicate = context.duplicate
    if (
        invoice is None
        or invoice.invoice_id != action.invoice_id
        or duplicate is None
        or duplicate.invoice_id != action.invoice_id
    ):
        return _data_unavailable(
            rule_id,
            rule_name,
            PolicyReasonCode.DUPLICATE_DATA_MISSING,
            "Duplicate detection context (invoice or conflicting payment snapshot) is unavailable.",
            {
                "proposed_invoice_id": action.invoice_id,
                "context_invoice_id": invoice.invoice_id if invoice is not None else None,
                "duplicate_invoice_id": (
                    duplicate.invoice_id if duplicate is not None else None
                ),
            },
        )

    conflicting_ids = tuple(
        pid for pid in duplicate.conflicting_active_payment_ids if pid != action.payment_id
    )
    cross_ids: tuple[Any, ...] = (
        tuple(
            pid
            for pid in duplicate.cross_invoice_match_payment_ids
            if pid != action.payment_id
        )
        if duplicate.cross_invoice_match_payment_ids is not None
        else ()
    )

    evidence = {
        "payment_id": action.payment_id,
        "invoice_id": action.invoice_id,
        "invoice_status": invoice.status.value,
        "conflicting_payment_ids": list(conflicting_ids),
        "cross_invoice_match_ids": list(cross_ids),
        "idempotency_key": action.idempotency_key,
    }

    if invoice.status == InvoiceStatus.PAID:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_ALREADY_PAID,
            "Target invoice has already been paid.",
            evidence,
        )

    if invoice.status != InvoiceStatus.OPEN:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.INVOICE_NOT_OPEN,
            f"Target invoice status {invoice.status.value!r} is not open.",
            evidence,
        )

    if conflicting_ids:
        return _violation(
            rule_id,
            rule_name,
            PolicyReasonCode.DUPLICATE_ACTIVE_INVOICE_PAYMENT,
            "Another active or executed payment already exists for this invoice.",
            evidence,
        )

    if config.cross_invoice_duplicate_check_enabled is True:
        assert config.duplicate_heuristic_window_seconds is not None
        if (
            duplicate.cross_invoice_match_payment_ids is None
            or duplicate.cross_invoice_window_start is None
            or duplicate.cross_invoice_window_end is None
        ):
            return _data_unavailable(
                rule_id,
                rule_name,
                PolicyReasonCode.DUPLICATE_DATA_MISSING,
                "Cross-invoice duplicate heuristic context is unavailable while U9 check is enabled.",
                evidence,
            )
        expected_window = timedelta(seconds=config.duplicate_heuristic_window_seconds)
        if (
            duplicate.cross_invoice_window_end != context.evaluated_at
            or (
                duplicate.cross_invoice_window_end
                - duplicate.cross_invoice_window_start
            )
            != expected_window
        ):
            return _data_unavailable(
                rule_id,
                rule_name,
                PolicyReasonCode.DUPLICATE_DATA_INVALID,
                "Cross-invoice duplicate window failed consistency checks.",
                {
                    **evidence,
                    "evaluated_at_utc": context.evaluated_at,
                    "cross_invoice_window_start_utc": duplicate.cross_invoice_window_start,
                    "cross_invoice_window_end_utc": duplicate.cross_invoice_window_end,
                    "expected_window_seconds": config.duplicate_heuristic_window_seconds,
                },
            )
        if cross_ids:
            return _review(
                rule_id,
                rule_name,
                PolicyReasonCode.POSSIBLE_DUPLICATE_INVOICE_PATTERN,
                "Matching beneficiary, amount, and currency found on another recent invoice.",
                evidence,
            )

    return _passed(
        rule_id,
        rule_name,
        PolicyReasonCode.NO_DUPLICATE_DETECTED,
        "No duplicate invoice payment or conflicting pattern detected.",
        evidence,
    )


REQUIRED_POLICY_RULE_ORDER: tuple[PolicyRuleId, ...] = (
    PolicyRuleId.POL_001,
    PolicyRuleId.POL_002,
    PolicyRuleId.POL_003,
    PolicyRuleId.POL_004,
    PolicyRuleId.POL_005,
    PolicyRuleId.POL_006,
    PolicyRuleId.POL_007,
)

DEFAULT_POLICY_RULES: Mapping[PolicyRuleId, PolicyRuleDefinition] = MappingProxyType(
    {
        PolicyRuleId.POL_001: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_001,
            rule_name="Authoritative Invoice-to-Payment Binding",
            description=(
                "Verify invoice is open and payment beneficiary, currency, amount, "
                "and UTC due date match authoritative invoice terms."
            ),
            evaluator=evaluate_pol_001_invoice_binding,
        ),
        PolicyRuleId.POL_002: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_002,
            rule_name="Beneficiary Operational Status & Allowlist Verification",
            description=(
                "Verify beneficiary exists, is active, is explicitly allowlisted, "
                "and matches payment currency."
            ),
            evaluator=evaluate_pol_002_beneficiary_verification,
        ),
        PolicyRuleId.POL_003: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_003,
            rule_name="Newly Allowlisted Beneficiary Cooling-Off Enforcement",
            description=(
                "Verify elapsed UTC duration since Beneficiary.allowlisted_at meets "
                "configured cooling-off threshold."
            ),
            evaluator=evaluate_pol_003_beneficiary_cooling_off,
        ),
        PolicyRuleId.POL_004: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_004,
            rule_name="Per-Transaction & Cumulative Rolling Spend-Limit Enforcement",
            description=(
                "Enforce single-payment and rolling-window cumulative account spend "
                "limits using exact integer minor units without double-counting."
            ),
            evaluator=evaluate_pol_004_spend_limits,
        ),
        PolicyRuleId.POL_005: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_005,
            rule_name="Source Account Operational Status & Minimum Available Balance Enforcement",
            description=(
                "Verify operating account is active and available balance net of "
                "active reservations meets minimum floor after payment."
            ),
            evaluator=evaluate_pol_005_minimum_balance,
        ),
        PolicyRuleId.POL_006: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_006,
            rule_name="Account-Scoped Payment Velocity Limit",
            description=(
                "Enforce rolling-window qualifying payment count cap per source account."
            ),
            evaluator=evaluate_pol_006_payment_velocity,
        ),
        PolicyRuleId.POL_007: PolicyRuleDefinition(
            rule_id=PolicyRuleId.POL_007,
            rule_name="Duplicate Invoice-Payment & Optional Cross-Invoice Duplicate Detection",
            description=(
                "Block already-paid or active-payment invoices and optionally flag "
                "cross-invoice duplicate patterns for review."
            ),
            evaluator=evaluate_pol_007_duplicate_payment,
        ),
    }
)
