"""Unit tests for individual deterministic rules POL-001 through POL-007."""

from datetime import date, datetime, timedelta, timezone
import uuid

import pytest

from app.models.enums import AccountStatus, AccountType, BeneficiaryStatus, InvoiceStatus
from app.policy import (
    AccountContext,
    BeneficiaryContext,
    DuplicateContext,
    InvoiceContext,
    PolicyActionType,
    PolicyConfiguration,
    PolicyEvaluationContext,
    PolicyReasonCode,
    PolicyRuleId,
    PolicyVerdict,
    ProposedFinancialAction,
    RuleFindingStatus,
    SpendUsageContext,
    VelocityContext,
    evaluate_pol_001_invoice_binding,
    evaluate_pol_002_beneficiary_verification,
    evaluate_pol_003_beneficiary_cooling_off,
    evaluate_pol_004_spend_limits,
    evaluate_pol_005_minimum_balance,
    evaluate_pol_006_payment_velocity,
    evaluate_pol_007_duplicate_payment,
)
from app.schemas.reservation import AccountSpendUsageSummary


def _make_baseline(
    *,
    now: datetime | None = None,
) -> tuple[ProposedFinancialAction, PolicyEvaluationContext, PolicyConfiguration]:
    evaluated_at = now or datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    account_id = uuid.uuid4()
    beneficiary_id = uuid.uuid4()
    invoice_id = uuid.uuid4()
    payment_id = uuid.uuid4()

    action = ProposedFinancialAction(
        action_id=uuid.uuid4(),
        action_type=PolicyActionType.PAYMENT_PROPOSAL,
        payment_id=payment_id,
        idempotency_key="idem-baseline-001",
        source_account_id=account_id,
        beneficiary_id=beneficiary_id,
        invoice_id=invoice_id,
        amount_minor=1_500_000,
        currency="INR",
        proposed_at=evaluated_at,
    )
    config = PolicyConfiguration(
        config_version="test-v1",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=86_400,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_000,
        single_payment_review_enabled=True,
        single_payment_review_threshold_minor=5_000_000,
        period_spend_limit_minor=20_000_000,
        spend_window_seconds=86_400,
        min_account_balance_minor=1_000_000,
        velocity_max_count=5,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=True,
        duplicate_heuristic_window_seconds=86_400,
    )
    context = PolicyEvaluationContext(
        evaluated_at=evaluated_at,
        account=AccountContext(
            account_id=account_id,
            account_type=AccountType.OPERATING,
            status=AccountStatus.ACTIVE,
            currency="INR",
            balance_minor=25_000_000,
            active_reserved_minor=0,
        ),
        beneficiary=BeneficiaryContext(
            beneficiary_id=beneficiary_id,
            beneficiary_code="BEN-CLOUD-001",
            status=BeneficiaryStatus.ACTIVE,
            is_allowlisted=True,
            allowlisted_at=evaluated_at - timedelta(hours=48),
            currency="INR",
        ),
        invoice=InvoiceContext(
            invoice_id=invoice_id,
            invoice_number="INV-2026-001",
            beneficiary_id=beneficiary_id,
            amount_minor=1_500_000,
            currency="INR",
            status=InvoiceStatus.OPEN,
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 31),
        ),
        spend_usage=SpendUsageContext(
            source_account_id=account_id,
            currency="INR",
            window_start=evaluated_at - timedelta(seconds=86_400),
            window_end=evaluated_at,
            executed_minor=0,
            reversed_minor=0,
            active_reserved_minor=0,
            total_usage_minor=0,
        ),
        velocity=VelocityContext(
            source_account_id=account_id,
            window_start=evaluated_at - timedelta(seconds=3_600),
            window_end=evaluated_at,
            qualifying_payment_count=0,
        ),
        duplicate=DuplicateContext(
            invoice_id=invoice_id,
            conflicting_active_payment_ids=(),
            cross_invoice_match_payment_ids=(),
            cross_invoice_window_start=evaluated_at - timedelta(seconds=86_400),
            cross_invoice_window_end=evaluated_at,
        ),
    )
    return action, context, config


# ---------------------------------------------------------------------------
# POL-001: Invoice Binding
# ---------------------------------------------------------------------------


def test_pol_001_on_time_and_due_date_boundary_pass() -> None:
    """Exact match on or before due_date passes with INVOICE_BOUND."""
    action, context, config = _make_baseline()
    assert context.invoice is not None
    due_today_ctx = context.model_copy(
        update={
            "invoice": context.invoice.model_copy(
                update={"due_date": context.evaluated_at.date()}
            )
        }
    )

    finding = evaluate_pol_001_invoice_binding(action, due_today_ctx, config)
    assert finding.rule_id == PolicyRuleId.POL_001
    assert finding.status == RuleFindingStatus.PASSED
    assert finding.verdict == PolicyVerdict.ALLOW
    assert finding.reason_code == PolicyReasonCode.INVOICE_BOUND
    assert finding.evidence["is_overdue"] is False


@pytest.mark.parametrize(
    ("configured_verdict", "expected_status", "expected_code"),
    [
        (
            PolicyVerdict.REVIEW,
            RuleFindingStatus.REVIEW_REQUIRED,
            PolicyReasonCode.INVOICE_OVERDUE_REVIEW,
        ),
        (
            PolicyVerdict.ALLOW,
            RuleFindingStatus.PASSED,
            PolicyReasonCode.INVOICE_BOUND,
        ),
        (
            PolicyVerdict.DENY,
            RuleFindingStatus.VIOLATION,
            PolicyReasonCode.INVOICE_OVERDUE_DENIED,
        ),
    ],
)
def test_pol_001_overdue_invoice_respects_configured_u2_verdict(
    configured_verdict: PolicyVerdict,
    expected_status: RuleFindingStatus,
    expected_code: PolicyReasonCode,
) -> None:
    """Overdue open invoices follow explicit U2 configuration without silent defaults."""
    action, context, config = _make_baseline()
    assert context.invoice is not None
    overdue_ctx = context.model_copy(
        update={
            "invoice": context.invoice.model_copy(
                update={"due_date": context.evaluated_at.date() - timedelta(days=1)}
            )
        }
    )
    cfg = config.model_copy(update={"overdue_invoice_verdict": configured_verdict})

    finding = evaluate_pol_001_invoice_binding(action, overdue_ctx, cfg)
    assert finding.status == expected_status
    assert finding.verdict == configured_verdict
    assert finding.reason_code == expected_code
    assert finding.evidence["is_overdue"] is True


def test_pol_001_violations_and_missing_data_or_config() -> None:
    """POL-001 detects status/beneficiary/amount mismatches and fails closed on missing data/config."""
    action, context, config = _make_baseline()
    assert context.invoice is not None

    # Disputed / cancelled / paid invoice -> INVOICE_NOT_OPEN
    for bad_status in (
        InvoiceStatus.DISPUTED,
        InvoiceStatus.CANCELLED,
        InvoiceStatus.PAID,
    ):
        bad_ctx = context.model_copy(
            update={"invoice": context.invoice.model_copy(update={"status": bad_status})}
        )
        finding = evaluate_pol_001_invoice_binding(action, bad_ctx, config)
        assert finding.status == RuleFindingStatus.VIOLATION
        assert finding.verdict == PolicyVerdict.DENY
        assert finding.reason_code == PolicyReasonCode.INVOICE_NOT_OPEN

    # Beneficiary mismatch
    wrong_ben_ctx = context.model_copy(
        update={
            "invoice": context.invoice.model_copy(
                update={"beneficiary_id": uuid.uuid4()}
            )
        }
    )
    finding_ben = evaluate_pol_001_invoice_binding(action, wrong_ben_ctx, config)
    assert finding_ben.verdict == PolicyVerdict.DENY
    assert finding_ben.reason_code == PolicyReasonCode.INVOICE_BENEFICIARY_MISMATCH

    # Overpayment & underpayment by 1 paisa
    for delta in (-1, 1):
        wrong_amt_action = action.model_copy(
            update={"amount_minor": action.amount_minor + delta}
        )
        finding_amt = evaluate_pol_001_invoice_binding(wrong_amt_action, context, config)
        assert finding_amt.verdict == PolicyVerdict.DENY
        assert finding_amt.reason_code == PolicyReasonCode.INVOICE_AMOUNT_MISMATCH

    # Missing invoice context
    finding_missing = evaluate_pol_001_invoice_binding(
        action, context.model_copy(update={"invoice": None}), config
    )
    assert finding_missing.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert finding_missing.verdict == PolicyVerdict.DENY
    assert finding_missing.reason_code == PolicyReasonCode.INVOICE_MISSING

    # Unconfigured U2
    finding_unconfigured = evaluate_pol_001_invoice_binding(
        action, context, config.model_copy(update={"overdue_invoice_verdict": None})
    )
    assert finding_unconfigured.status == RuleFindingStatus.CONFIGURATION_UNAVAILABLE
    assert finding_unconfigured.verdict == PolicyVerdict.DENY
    assert finding_unconfigured.reason_code == PolicyReasonCode.INVOICE_CONFIG_INVALID


# ---------------------------------------------------------------------------
# POL-002: Beneficiary Verification
# ---------------------------------------------------------------------------


def test_pol_002_beneficiary_verification_cases() -> None:
    """POL-002 verifies active + allowlisted beneficiary and fails closed otherwise."""
    action, context, config = _make_baseline()
    assert context.beneficiary is not None

    passed = evaluate_pol_002_beneficiary_verification(action, context, config)
    assert passed.status == RuleFindingStatus.PASSED
    assert passed.verdict == PolicyVerdict.ALLOW
    assert passed.reason_code == PolicyReasonCode.BENEFICIARY_VERIFIED
    assert "bank_account_number" not in passed.evidence
    assert "routing_code" not in passed.evidence

    # Suspended / archived -> BENEFICIARY_NOT_ACTIVE
    for bad_status in (BeneficiaryStatus.SUSPENDED, BeneficiaryStatus.ARCHIVED):
        ctx = context.model_copy(
            update={
                "beneficiary": context.beneficiary.model_copy(
                    update={"status": bad_status}
                )
            }
        )
        res = evaluate_pol_002_beneficiary_verification(action, ctx, config)
        assert res.status == RuleFindingStatus.VIOLATION
        assert res.verdict == PolicyVerdict.DENY
        assert res.reason_code == PolicyReasonCode.BENEFICIARY_NOT_ACTIVE

    # Unallowlisted -> BENEFICIARY_NOT_ALLOWLISTED
    unallowlisted_ctx = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(
                update={"is_allowlisted": False, "allowlisted_at": None}
            )
        }
    )
    res_unallow = evaluate_pol_002_beneficiary_verification(
        action, unallowlisted_ctx, config
    )
    assert res_unallow.status == RuleFindingStatus.VIOLATION
    assert res_unallow.verdict == PolicyVerdict.DENY
    assert res_unallow.reason_code == PolicyReasonCode.BENEFICIARY_NOT_ALLOWLISTED

    # Missing beneficiary context -> DATA_UNAVAILABLE
    res_missing = evaluate_pol_002_beneficiary_verification(
        action, context.model_copy(update={"beneficiary": None}), config
    )
    assert res_missing.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_missing.verdict == PolicyVerdict.DENY
    assert res_missing.reason_code == PolicyReasonCode.BENEFICIARY_MISSING


# ---------------------------------------------------------------------------
# POL-003: Beneficiary Cooling-Off Period
# ---------------------------------------------------------------------------


def test_pol_003_cooling_off_boundary_and_failure_modes() -> None:
    """POL-003 enforces exact cooling-off elapsed time, U3/U4 config, and clock anomalies."""
    action, context, config = _make_baseline()
    assert context.beneficiary is not None

    # Exact boundary (86400s == 86400s) -> ALLOW
    exact_ctx = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(
                update={"allowlisted_at": context.evaluated_at - timedelta(seconds=86_400)}
            )
        }
    )
    res_exact = evaluate_pol_003_beneficiary_cooling_off(action, exact_ctx, config)
    assert res_exact.status == RuleFindingStatus.PASSED
    assert res_exact.verdict == PolicyVerdict.ALLOW
    assert res_exact.reason_code == PolicyReasonCode.BENEFICIARY_COOLING_OFF_SATISFIED

    # Inside window by 1 second -> DENY (U4=DENY) or REVIEW (U4=REVIEW)
    inside_ctx = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(
                update={"allowlisted_at": context.evaluated_at - timedelta(seconds=86_399)}
            )
        }
    )
    res_deny = evaluate_pol_003_beneficiary_cooling_off(action, inside_ctx, config)
    assert res_deny.status == RuleFindingStatus.VIOLATION
    assert res_deny.verdict == PolicyVerdict.DENY
    assert res_deny.reason_code == PolicyReasonCode.BENEFICIARY_COOLING_OFF_ACTIVE

    res_review = evaluate_pol_003_beneficiary_cooling_off(
        action,
        inside_ctx,
        config.model_copy(update={"cooling_off_violation_verdict": PolicyVerdict.REVIEW}),
    )
    assert res_review.status == RuleFindingStatus.REVIEW_REQUIRED
    assert res_review.verdict == PolicyVerdict.REVIEW
    assert res_review.reason_code == PolicyReasonCode.BENEFICIARY_COOLING_OFF_ACTIVE

    # Sub-second fractional shortfall must NOT pass by integer truncation
    subsecond_ctx = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(
                update={
                    "allowlisted_at": context.evaluated_at
                    - timedelta(seconds=86_399, microseconds=500_000)
                }
            )
        }
    )
    res_subsecond = evaluate_pol_003_beneficiary_cooling_off(action, subsecond_ctx, config)
    assert res_subsecond.verdict == PolicyVerdict.DENY
    assert res_subsecond.reason_code == PolicyReasonCode.BENEFICIARY_COOLING_OFF_ACTIVE

    # Missing allowlisted_at on allowlisted beneficiary -> DATA_UNAVAILABLE
    missing_ts_ctx = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(update={"allowlisted_at": None})
        }
    )
    res_missing_ts = evaluate_pol_003_beneficiary_cooling_off(action, missing_ts_ctx, config)
    assert res_missing_ts.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_missing_ts.verdict == PolicyVerdict.DENY
    assert res_missing_ts.reason_code == PolicyReasonCode.BENEFICIARY_ALLOWLISTED_AT_MISSING

    # Clock anomaly (allowlisted_at > evaluated_at) -> DATA_UNAVAILABLE
    future_ts_ctx = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(
                update={"allowlisted_at": context.evaluated_at + timedelta(seconds=1)}
            )
        }
    )
    res_clock = evaluate_pol_003_beneficiary_cooling_off(action, future_ts_ctx, config)
    assert res_clock.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_clock.verdict == PolicyVerdict.DENY
    assert res_clock.reason_code == PolicyReasonCode.COOLING_OFF_CLOCK_ANOMALY

    # Unconfigured U3 -> CONFIGURATION_UNAVAILABLE
    res_cfg = evaluate_pol_003_beneficiary_cooling_off(
        action,
        context,
        config.model_copy(update={"beneficiary_cooling_off_seconds": None}),
    )
    assert res_cfg.status == RuleFindingStatus.CONFIGURATION_UNAVAILABLE
    assert res_cfg.verdict == PolicyVerdict.DENY
    assert res_cfg.reason_code == PolicyReasonCode.COOLING_OFF_CONFIG_INVALID


# ---------------------------------------------------------------------------
# POL-004: Spend Limits & Stage 3C Accounting Semantics (10.4)
# ---------------------------------------------------------------------------


def test_pol_004_single_and_period_boundaries_and_soft_review() -> None:
    """POL-004 enforces single hard limit, optional soft review tier, and cumulative limit."""
    action, context, config = _make_baseline()
    assert context.spend_usage is not None

    # At soft review threshold (5,000,000 <= 5,000,000) -> ALLOW
    at_review_action = action.model_copy(update={"amount_minor": 5_000_000})
    res_at_review = evaluate_pol_004_spend_limits(at_review_action, context, config)
    assert res_at_review.status == RuleFindingStatus.PASSED
    assert res_at_review.verdict == PolicyVerdict.ALLOW
    assert res_at_review.reason_code == PolicyReasonCode.SPEND_LIMIT_WITHIN_BOUNDS

    # Above soft review threshold (5,000,001) and <= single limit (10,000,000) -> REVIEW
    over_review_action = action.model_copy(update={"amount_minor": 5_000_001})
    res_over_review = evaluate_pol_004_spend_limits(over_review_action, context, config)
    assert res_over_review.status == RuleFindingStatus.REVIEW_REQUIRED
    assert res_over_review.verdict == PolicyVerdict.REVIEW
    assert res_over_review.reason_code == PolicyReasonCode.SPEND_LIMIT_REVIEW_REQUIRED

    # Exactly at single hard limit (10,000,000) with soft review disabled -> ALLOW
    no_soft_cfg = config.model_copy(
        update={
            "single_payment_review_enabled": False,
            "single_payment_review_threshold_minor": None,
        }
    )
    at_single_action = action.model_copy(update={"amount_minor": 10_000_000})
    res_at_single = evaluate_pol_004_spend_limits(at_single_action, context, no_soft_cfg)
    assert res_at_single.status == RuleFindingStatus.PASSED
    assert res_at_single.verdict == PolicyVerdict.ALLOW

    # 1 paisa above single hard limit -> DENY
    over_single_action = action.model_copy(update={"amount_minor": 10_000_001})
    res_over_single = evaluate_pol_004_spend_limits(over_single_action, context, no_soft_cfg)
    assert res_over_single.status == RuleFindingStatus.VIOLATION
    assert res_over_single.verdict == PolicyVerdict.DENY
    assert res_over_single.reason_code == PolicyReasonCode.SPEND_LIMIT_SINGLE_EXCEEDED


def test_pol_004_accounting_executed_reversed_and_pre_window_active_reservations() -> None:
    """POL-004 counts executed + reversed + active reservations (including pre-window) once."""
    action, context, config = _make_baseline()
    evaluated_at = context.evaluated_at
    window_start = evaluated_at - timedelta(seconds=86_400)

    # Simulate Stage 3C AccountSpendUsageSummary adapter:
    # - executed_minor: 8,000,000 (consumed reservation excluded from active_reserved)
    # - reversed_minor: 5,000,000 (still counts in cumulative gross usage)
    # - active_reserved_minor: 4,000,000 (e.g., includes pre-window active hold; released excluded)
    # Total existing usage = 17,000,000; period limit = 20,000,000 -> remaining = 3,000,000.
    summary = AccountSpendUsageSummary(
        source_account_id=action.source_account_id,
        currency="INR",
        window_start=window_start,
        window_end=evaluated_at,
        executed_minor=8_000_000,
        reversed_minor=5_000_000,
        active_reserved_minor=4_000_000,
        total_usage_minor=17_000_000,
    )
    usage_ctx = SpendUsageContext.from_usage_summary(summary)
    ctx = context.model_copy(update={"spend_usage": usage_ctx})

    # Exact period boundary (17,000,000 + 3,000,000 == 20,000,000) -> ALLOW
    at_period_action = action.model_copy(update={"amount_minor": 3_000_000})
    res_at = evaluate_pol_004_spend_limits(at_period_action, ctx, config)
    assert res_at.status == RuleFindingStatus.PASSED
    assert res_at.verdict == PolicyVerdict.ALLOW
    assert res_at.evidence["projected_period_spend_minor"] == 20_000_000

    # 1 paisa over period limit (even though <= single_payment_review_threshold) -> DENY
    over_period_action = action.model_copy(update={"amount_minor": 3_000_001})
    res_over = evaluate_pol_004_spend_limits(over_period_action, ctx, config)
    assert res_over.status == RuleFindingStatus.VIOLATION
    assert res_over.verdict == PolicyVerdict.DENY
    assert res_over.reason_code == PolicyReasonCode.SPEND_LIMIT_PERIOD_EXCEEDED

    # Soft review amount (6,000,000) that also breaches period limit (17M + 6M > 20M) -> DENY
    soft_plus_period_action = action.model_copy(update={"amount_minor": 6_000_000})
    res_both = evaluate_pol_004_spend_limits(soft_plus_period_action, ctx, config)
    assert res_both.verdict == PolicyVerdict.DENY
    assert res_both.reason_code == PolicyReasonCode.SPEND_LIMIT_PERIOD_EXCEEDED


def test_pol_004_missing_or_corrupted_usage_summary_fails_closed() -> None:
    """Missing, stale-window, or inconsistent usage totals fail closed as DATA_UNAVAILABLE."""
    action, context, config = _make_baseline()
    assert context.spend_usage is not None

    # Missing usage summary never assumes zero usage
    res_missing = evaluate_pol_004_spend_limits(
        action, context.model_copy(update={"spend_usage": None}), config
    )
    assert res_missing.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_missing.verdict == PolicyVerdict.DENY
    assert res_missing.reason_code == PolicyReasonCode.SPEND_USAGE_MISSING

    # Inconsistent total_usage_minor (possible tampering/double-count bug)
    tampered_usage = context.spend_usage.model_copy(
        update={"executed_minor": 1_000_000, "total_usage_minor": 500_000}
    )
    res_tampered = evaluate_pol_004_spend_limits(
        action, context.model_copy(update={"spend_usage": tampered_usage}), config
    )
    assert res_tampered.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_tampered.verdict == PolicyVerdict.DENY
    assert res_tampered.reason_code == PolicyReasonCode.SPEND_USAGE_INVALID

    # Wrong rolling-window length
    stale_usage = context.spend_usage.model_copy(
        update={"window_start": context.evaluated_at - timedelta(hours=1)}
    )
    res_stale = evaluate_pol_004_spend_limits(
        action, context.model_copy(update={"spend_usage": stale_usage}), config
    )
    assert res_stale.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_stale.reason_code == PolicyReasonCode.SPEND_USAGE_INVALID

    # Unconfigured U5/U6
    res_cfg = evaluate_pol_004_spend_limits(
        action,
        context,
        config.model_copy(update={"period_spend_limit_minor": None}),
    )
    assert res_cfg.status == RuleFindingStatus.CONFIGURATION_UNAVAILABLE
    assert res_cfg.reason_code == PolicyReasonCode.SPEND_LIMIT_CONFIG_INVALID


# ---------------------------------------------------------------------------
# POL-005: Minimum Account Balance
# ---------------------------------------------------------------------------


def test_pol_005_minimum_balance_boundaries_and_account_checks() -> None:
    """POL-005 validates operating/active account, reservations, floor, and overdraft."""
    action, context, config = _make_baseline()
    assert context.account is not None

    # Balance 25M, reserved 22.5M, payment 1.5M -> remaining 1.0M == floor 1.0M -> ALLOW
    at_floor_ctx = context.model_copy(
        update={
            "account": context.account.model_copy(update={"active_reserved_minor": 22_500_000})
        }
    )
    res_floor = evaluate_pol_005_minimum_balance(action, at_floor_ctx, config)
    assert res_floor.status == RuleFindingStatus.PASSED
    assert res_floor.verdict == PolicyVerdict.ALLOW
    assert res_floor.reason_code == PolicyReasonCode.BALANCE_SUFFICIENT

    # 1 paisa below minimum balance floor (remaining 999,999 < 1,000,000)
    below_floor_ctx = context.model_copy(
        update={
            "account": context.account.model_copy(update={"active_reserved_minor": 22_500_001})
        }
    )
    res_below = evaluate_pol_005_minimum_balance(action, below_floor_ctx, config)
    assert res_below.status == RuleFindingStatus.VIOLATION
    assert res_below.verdict == PolicyVerdict.DENY
    assert res_below.reason_code == PolicyReasonCode.MINIMUM_BALANCE_VIOLATION

    # Negative available balance after reservations -> INSUFFICIENT_AVAILABLE_BALANCE
    insufficient_ctx = context.model_copy(
        update={
            "account": context.account.model_copy(update={"active_reserved_minor": 24_000_000})
        }
    )
    res_insuff = evaluate_pol_005_minimum_balance(action, insufficient_ctx, config)
    assert res_insuff.verdict == PolicyVerdict.DENY
    assert res_insuff.reason_code == PolicyReasonCode.INSUFFICIENT_AVAILABLE_BALANCE

    # Frozen / closed / non-operating account
    for bad_status in (AccountStatus.FROZEN, AccountStatus.CLOSED):
        frozen_ctx = context.model_copy(
            update={"account": context.account.model_copy(update={"status": bad_status})}
        )
        res_frozen = evaluate_pol_005_minimum_balance(action, frozen_ctx, config)
        assert res_frozen.reason_code == PolicyReasonCode.SOURCE_ACCOUNT_NOT_ACTIVE

    treasury_ctx = context.model_copy(
        update={
            "account": context.account.model_copy(
                update={"account_type": AccountType.TREASURY},
            )
        }
    )
    res_type = evaluate_pol_005_minimum_balance(action, treasury_ctx, config)
    assert res_type.reason_code == PolicyReasonCode.SOURCE_ACCOUNT_INVALID_TYPE

    # Zero minimum balance floor allows exact zero remaining balance
    zero_floor_cfg = config.model_copy(update={"min_account_balance_minor": 0})
    zero_rem_ctx = context.model_copy(
        update={
            "account": context.account.model_copy(update={"active_reserved_minor": 23_500_000})
        }
    )
    res_zero_floor = evaluate_pol_005_minimum_balance(action, zero_rem_ctx, zero_floor_cfg)
    assert res_zero_floor.status == RuleFindingStatus.PASSED
    assert res_zero_floor.verdict == PolicyVerdict.ALLOW
    assert res_zero_floor.evidence["projected_remaining_minor"] == 0

    # Missing active_reserved_minor -> DATA_UNAVAILABLE
    no_res_ctx = context.model_copy(
        update={"account": context.account.model_copy(update={"active_reserved_minor": None})}
    )
    res_no_res = evaluate_pol_005_minimum_balance(action, no_res_ctx, config)
    assert res_no_res.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_no_res.reason_code == PolicyReasonCode.ACTIVE_RESERVED_MISSING


# ---------------------------------------------------------------------------
# POL-006: Payment Velocity
# ---------------------------------------------------------------------------


def test_pol_006_velocity_boundaries_and_failure_modes() -> None:
    """POL-006 allows < max_count, blocks/reviews >= max_count, and fails closed if missing."""
    action, context, config = _make_baseline()
    assert context.velocity is not None

    # count == 4 (< 5) -> ALLOW
    ok_ctx = context.model_copy(
        update={"velocity": context.velocity.model_copy(update={"qualifying_payment_count": 4})}
    )
    res_ok = evaluate_pol_006_payment_velocity(action, ok_ctx, config)
    assert res_ok.status == RuleFindingStatus.PASSED
    assert res_ok.verdict == PolicyVerdict.ALLOW
    assert res_ok.reason_code == PolicyReasonCode.VELOCITY_WITHIN_LIMIT

    # count == 5 (>= 5) -> DENY (or REVIEW if configured)
    at_cap_ctx = context.model_copy(
        update={"velocity": context.velocity.model_copy(update={"qualifying_payment_count": 5})}
    )
    res_deny = evaluate_pol_006_payment_velocity(action, at_cap_ctx, config)
    assert res_deny.status == RuleFindingStatus.VIOLATION
    assert res_deny.verdict == PolicyVerdict.DENY
    assert res_deny.reason_code == PolicyReasonCode.VELOCITY_LIMIT_EXCEEDED

    res_review = evaluate_pol_006_payment_velocity(
        action,
        at_cap_ctx,
        config.model_copy(update={"velocity_violation_verdict": PolicyVerdict.REVIEW}),
    )
    assert res_review.status == RuleFindingStatus.REVIEW_REQUIRED
    assert res_review.verdict == PolicyVerdict.REVIEW
    assert res_review.reason_code == PolicyReasonCode.VELOCITY_LIMIT_EXCEEDED

    # Missing data / unconfigured U8
    res_missing = evaluate_pol_006_payment_velocity(
        action, context.model_copy(update={"velocity": None}), config
    )
    assert res_missing.status == RuleFindingStatus.DATA_UNAVAILABLE
    assert res_missing.reason_code == PolicyReasonCode.VELOCITY_DATA_MISSING

    res_cfg = evaluate_pol_006_payment_velocity(
        action, context, config.model_copy(update={"velocity_max_count": None})
    )
    assert res_cfg.status == RuleFindingStatus.CONFIGURATION_UNAVAILABLE
    assert res_cfg.reason_code == PolicyReasonCode.VELOCITY_CONFIG_INVALID


# ---------------------------------------------------------------------------
# POL-007: Duplicate Payment Detection
# ---------------------------------------------------------------------------


def test_pol_007_duplicate_detection_cases() -> None:
    """POL-007 excludes self payment_id, blocks active/paid invoices, and flags cross-invoice matches."""
    action, context, config = _make_baseline()
    assert context.invoice is not None
    assert context.duplicate is not None

    # Self payment_id in conflicting list is ignored -> ALLOW
    self_only_ctx = context.model_copy(
        update={
            "duplicate": context.duplicate.model_copy(
                update={"conflicting_active_payment_ids": (action.payment_id,)}
            )
        }
    )
    res_self = evaluate_pol_007_duplicate_payment(action, self_only_ctx, config)
    assert res_self.status == RuleFindingStatus.PASSED
    assert res_self.verdict == PolicyVerdict.ALLOW
    assert res_self.reason_code == PolicyReasonCode.NO_DUPLICATE_DETECTED

    # Another active payment on same invoice -> DENY
    other_active_ctx = context.model_copy(
        update={
            "duplicate": context.duplicate.model_copy(
                update={"conflicting_active_payment_ids": (uuid.uuid4(),)}
            )
        }
    )
    res_dup = evaluate_pol_007_duplicate_payment(action, other_active_ctx, config)
    assert res_dup.status == RuleFindingStatus.VIOLATION
    assert res_dup.verdict == PolicyVerdict.DENY
    assert res_dup.reason_code == PolicyReasonCode.DUPLICATE_ACTIVE_INVOICE_PAYMENT

    # Paid invoice -> INVOICE_ALREADY_PAID
    paid_ctx = context.model_copy(
        update={"invoice": context.invoice.model_copy(update={"status": InvoiceStatus.PAID})}
    )
    res_paid = evaluate_pol_007_duplicate_payment(action, paid_ctx, config)
    assert res_paid.reason_code == PolicyReasonCode.INVOICE_ALREADY_PAID

    # Cross-invoice duplicate pattern when U9 enabled -> REVIEW
    cross_ctx = context.model_copy(
        update={
            "duplicate": context.duplicate.model_copy(
                update={"cross_invoice_match_payment_ids": (uuid.uuid4(),)}
            )
        }
    )
    res_cross = evaluate_pol_007_duplicate_payment(action, cross_ctx, config)
    assert res_cross.status == RuleFindingStatus.REVIEW_REQUIRED
    assert res_cross.verdict == PolicyVerdict.REVIEW
    assert res_cross.reason_code == PolicyReasonCode.POSSIBLE_DUPLICATE_INVOICE_PATTERN

    # When U9 explicitly disabled, cross_invoice_match_payment_ids=None still passes
    u9_disabled_cfg = config.model_copy(
        update={
            "cross_invoice_duplicate_check_enabled": False,
            "duplicate_heuristic_window_seconds": None,
        }
    )
    u9_disabled_ctx = context.model_copy(
        update={
            "duplicate": DuplicateContext(
                invoice_id=action.invoice_id,
                conflicting_active_payment_ids=(),
                cross_invoice_match_payment_ids=None,
            )
        }
    )
    res_u9_off = evaluate_pol_007_duplicate_payment(
        action, u9_disabled_ctx, u9_disabled_cfg
    )
    assert res_u9_off.status == RuleFindingStatus.PASSED
    assert res_u9_off.verdict == PolicyVerdict.ALLOW

    # Unconfigured U9 -> CONFIGURATION_UNAVAILABLE
    res_u9_unset = evaluate_pol_007_duplicate_payment(
        action,
        context,
        config.model_copy(update={"cross_invoice_duplicate_check_enabled": None}),
    )
    assert res_u9_unset.status == RuleFindingStatus.CONFIGURATION_UNAVAILABLE
    assert res_u9_unset.reason_code == PolicyReasonCode.DUPLICATE_CONFIG_INVALID
