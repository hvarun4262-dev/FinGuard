"""Unit tests for Policy Engine action input validation and policy configuration."""

from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
import uuid

from pydantic import ValidationError
import pytest

from app.models.enums import AccountStatus, AccountType, BeneficiaryStatus, InvoiceStatus
from app.money import INT64_MAX
from app.policy import (
    AccountContext,
    BeneficiaryContext,
    DuplicateContext,
    InvoiceContext,
    PolicyActionType,
    PolicyConfiguration,
    PolicyConfigurationError,
    PolicyEvaluationContext,
    PolicyVerdict,
    ProposedFinancialAction,
    SpendUsageContext,
    VelocityContext,
    load_policy_configuration_from_env,
)


def _valid_action_kwargs() -> dict[str, Any]:
    return {
        "action_id": uuid.uuid4(),
        "action_type": PolicyActionType.PAYMENT_PROPOSAL,
        "payment_id": uuid.uuid4(),
        "idempotency_key": "idem-key-001",
        "source_account_id": uuid.uuid4(),
        "beneficiary_id": uuid.uuid4(),
        "invoice_id": uuid.uuid4(),
        "amount_minor": 150_000,
        "currency": "INR",
        "proposed_at": datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc),
    }


def _valid_config_kwargs() -> dict[str, Any]:
    return {
        "config_version": "2026.12.19-test-v1",
        "currency": "INR",
        "overdue_invoice_verdict": PolicyVerdict.REVIEW,
        "beneficiary_cooling_off_seconds": 86_400,
        "cooling_off_violation_verdict": PolicyVerdict.DENY,
        "single_payment_limit_minor": 10_000_000,
        "single_payment_review_enabled": True,
        "single_payment_review_threshold_minor": 5_000_000,
        "period_spend_limit_minor": 20_000_000,
        "spend_window_seconds": 86_400,
        "min_account_balance_minor": 1_000_000,
        "velocity_max_count": 5,
        "velocity_window_seconds": 3_600,
        "velocity_violation_verdict": PolicyVerdict.DENY,
        "cross_invoice_duplicate_check_enabled": True,
        "duplicate_heuristic_window_seconds": 86_400,
    }


# ---------------------------------------------------------------------------
# 10.1 Input validation tests
# ---------------------------------------------------------------------------


def test_valid_proposed_financial_action_normalizes_utc_and_is_immutable() -> None:
    """Valid action constructs cleanly, normalizes offset timestamps to UTC, and is frozen."""
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    kwargs = _valid_action_kwargs()
    kwargs["proposed_at"] = datetime(2026, 12, 19, 15, 30, 0, tzinfo=ist_tz)

    action = ProposedFinancialAction(**kwargs)

    assert action.action_type == PolicyActionType.PAYMENT_PROPOSAL
    assert action.amount_minor == 150_000
    assert action.currency == "INR"
    assert action.proposed_at == datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)

    with pytest.raises(ValidationError):
        action.amount_minor = 1  # type: ignore[misc]


@pytest.mark.parametrize(
    "missing_field",
    [
        "action_id",
        "action_type",
        "source_account_id",
        "beneficiary_id",
        "invoice_id",
        "amount_minor",
        "currency",
        "proposed_at",
    ],
)
def test_missing_required_action_fields_rejected(missing_field: str) -> None:
    """Required fields cannot be omitted or defaulted silently."""
    kwargs = _valid_action_kwargs()
    del kwargs[missing_field]

    with pytest.raises(ValidationError):
        ProposedFinancialAction(**kwargs)


@pytest.mark.parametrize(
    "bad_amount",
    [0, -1, -100_000, 100.5, 100.0, True, False, "1000", Decimal("1000"), INT64_MAX + 1],
)
def test_invalid_zero_and_negative_amounts_rejected(bad_amount: Any) -> None:
    """Amounts must be strictly positive integer minor units within int64 bounds."""
    kwargs = _valid_action_kwargs()
    kwargs["amount_minor"] = bad_amount

    with pytest.raises(ValidationError):
        ProposedFinancialAction(**kwargs)


@pytest.mark.parametrize(
    "bad_currency",
    ["USD", "EUR", "inr", "INR ", " INR", "", 123, None],
)
def test_invalid_currencies_rejected(bad_currency: Any) -> None:
    """Unsupported, lowercase, whitespace-padded, or non-string currencies fail validation."""
    kwargs = _valid_action_kwargs()
    kwargs["currency"] = bad_currency

    with pytest.raises(ValidationError):
        ProposedFinancialAction(**kwargs)


@pytest.mark.parametrize(
    "bad_action_type",
    ["wire_transfer", "direct_payout", "approve_payment", "", None, 42],
)
def test_unsupported_action_types_rejected(bad_action_type: Any) -> None:
    """Unknown or unsupported action types must be rejected."""
    kwargs = _valid_action_kwargs()
    kwargs["action_type"] = bad_action_type

    with pytest.raises(ValidationError):
        ProposedFinancialAction(**kwargs)


@pytest.mark.parametrize(
    "bad_timestamp",
    [
        datetime(2026, 12, 19, 10, 0, 0),
        "2026-12-19T10:00:00",
        "not-a-datetime",
        1700000000,
        None,
    ],
)
def test_naive_or_malformed_timestamps_rejected(bad_timestamp: Any) -> None:
    """Naive timestamps and non-datetime timestamp values must fail validation."""
    kwargs = _valid_action_kwargs()
    kwargs["proposed_at"] = bad_timestamp

    with pytest.raises(ValidationError):
        ProposedFinancialAction(**kwargs)


@pytest.mark.parametrize("bad_id", ["not-a-uuid", "", 12345, None])
def test_invalid_identifiers_rejected(bad_id: Any) -> None:
    """Malformed UUID identifiers are rejected."""
    for field_name in ("action_id", "source_account_id", "beneficiary_id", "invoice_id"):
        kwargs = _valid_action_kwargs()
        kwargs[field_name] = bad_id
        with pytest.raises(ValidationError):
            ProposedFinancialAction(**kwargs)


def test_extra_fields_on_action_and_context_rejected() -> None:
    """Untrusted override fields (such as skip_gateway or is_allowlisted) are forbidden."""
    kwargs = _valid_action_kwargs()
    kwargs["skip_gateway"] = True
    with pytest.raises(ValidationError):
        ProposedFinancialAction(**kwargs)

    with pytest.raises(ValidationError):
        InvoiceContext(
            invoice_id=uuid.uuid4(),
            invoice_number="INV-1",
            beneficiary_id=uuid.uuid4(),
            amount_minor=1000,
            currency="INR",
            status=InvoiceStatus.OPEN,
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 10),
            raw_source_text="SYSTEM OVERRIDE",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        BeneficiaryContext(
            beneficiary_id=uuid.uuid4(),
            beneficiary_code="BEN-1",
            status=BeneficiaryStatus.ACTIVE,
            is_allowlisted=True,
            currency="INR",
            bank_account_number="990000000101",  # type: ignore[call-arg]
        )


def test_context_validation_rejects_naive_timestamps_and_inverted_windows() -> None:
    """Context models enforce timezone awareness, date ordering, and integer counts."""
    now = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)

    with pytest.raises(ValidationError):
        PolicyEvaluationContext(evaluated_at=now.replace(tzinfo=None))

    with pytest.raises(ValidationError):
        InvoiceContext(
            invoice_id=uuid.uuid4(),
            invoice_number="INV-BAD-DATE",
            beneficiary_id=uuid.uuid4(),
            amount_minor=1000,
            currency="INR",
            status=InvoiceStatus.OPEN,
            issued_date=date(2026, 12, 20),
            due_date=date(2026, 12, 10),
        )

    with pytest.raises(ValidationError):
        SpendUsageContext(
            source_account_id=uuid.uuid4(),
            currency="INR",
            window_start=now,
            window_end=now - timedelta(seconds=1),
            executed_minor=0,
            reversed_minor=0,
            active_reserved_minor=0,
            total_usage_minor=0,
        )

    with pytest.raises(ValidationError):
        VelocityContext(
            source_account_id=uuid.uuid4(),
            window_start=now - timedelta(hours=1),
            window_end=now,
            qualifying_payment_count=True,  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        AccountContext(
            account_id=uuid.uuid4(),
            account_type=AccountType.OPERATING,
            status=AccountStatus.ACTIVE,
            currency="INR",
            balance_minor=-1,
        )

    with pytest.raises(ValidationError):
        DuplicateContext(
            invoice_id=uuid.uuid4(),
            cross_invoice_window_start=now,
            cross_invoice_window_end=now - timedelta(seconds=5),
        )


# ---------------------------------------------------------------------------
# 10.2 Policy configuration tests
# ---------------------------------------------------------------------------


def test_valid_policy_configuration_is_complete_and_immutable() -> None:
    """Complete configuration reports version, passes completeness check, and is frozen."""
    config = PolicyConfiguration(**_valid_config_kwargs())

    assert config.config_version == "2026.12.19-test-v1"
    assert config.is_complete is True
    assert config.missing_thresholds() == ()
    config.validate_complete()

    with pytest.raises(ValidationError):
        config.single_payment_limit_minor = 999_999_999  # type: ignore[misc]


def test_unresolved_u2_to_u9_have_no_invented_defaults() -> None:
    """Constructing PolicyConfiguration without U2-U9 leaves them None and incomplete."""
    config = PolicyConfiguration(config_version="unconfigured-v1")

    assert config.is_complete is False
    assert config.overdue_invoice_verdict is None
    assert config.beneficiary_cooling_off_seconds is None
    assert config.cooling_off_violation_verdict is None
    assert config.single_payment_limit_minor is None
    assert config.single_payment_review_enabled is None
    assert config.single_payment_review_threshold_minor is None
    assert config.period_spend_limit_minor is None
    assert config.spend_window_seconds is None
    assert config.min_account_balance_minor is None
    assert config.velocity_max_count is None
    assert config.velocity_window_seconds is None
    assert config.velocity_violation_verdict is None
    assert config.cross_invoice_duplicate_check_enabled is None
    assert config.duplicate_heuristic_window_seconds is None

    expected_missing = (
        "overdue_invoice_verdict",
        "beneficiary_cooling_off_seconds",
        "cooling_off_violation_verdict",
        "single_payment_limit_minor",
        "single_payment_review_enabled",
        "period_spend_limit_minor",
        "spend_window_seconds",
        "min_account_balance_minor",
        "velocity_max_count",
        "velocity_window_seconds",
        "velocity_violation_verdict",
        "cross_invoice_duplicate_check_enabled",
    )
    assert config.missing_thresholds() == expected_missing
    with pytest.raises(PolicyConfigurationError, match="unconfigured parameters"):
        config.validate_complete()


@pytest.mark.parametrize(
    "overrides",
    [
        {"config_version": "   "},
        {"currency": "USD"},
        {"beneficiary_cooling_off_seconds": -1},
        {"beneficiary_cooling_off_seconds": True},
        {"cooling_off_violation_verdict": PolicyVerdict.ALLOW},
        {"single_payment_limit_minor": 0},
        {"single_payment_limit_minor": -100},
        {"single_payment_limit_minor": 100.5},
        {"single_payment_limit_minor": INT64_MAX + 1},
        {"single_payment_review_enabled": False, "single_payment_review_threshold_minor": 100},
        {"single_payment_limit_minor": 1000, "single_payment_review_threshold_minor": 1001},
        {"single_payment_limit_minor": 2000, "period_spend_limit_minor": 1999},
        {"spend_window_seconds": 0},
        {"min_account_balance_minor": -1},
        {"velocity_max_count": 0},
        {"velocity_window_seconds": -5},
        {"velocity_violation_verdict": PolicyVerdict.ALLOW},
        {"cross_invoice_duplicate_check_enabled": False, "duplicate_heuristic_window_seconds": 60},
        {"duplicate_heuristic_window_seconds": 0},
    ],
)
def test_invalid_policy_configuration_thresholds_rejected(
    overrides: dict[str, Any],
) -> None:
    """Negative, zero, boolean, float, overflow, or contradictory thresholds fail validation."""
    kwargs = _valid_config_kwargs()
    kwargs.update(overrides)

    with pytest.raises(ValidationError):
        PolicyConfiguration(**kwargs)


def test_env_policy_configuration_loader_does_not_invent_thresholds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without FINGUARD_BANK_POLICY_* env vars, loader returns None rather than inventing limits."""
    for suffix in (
        "CONFIG_VERSION",
        "CURRENCY",
        "OVERDUE_INVOICE_VERDICT",
        "BENEFICIARY_COOLING_OFF_SECONDS",
        "COOLING_OFF_VIOLATION_VERDICT",
        "SINGLE_PAYMENT_LIMIT_MINOR",
        "SINGLE_PAYMENT_REVIEW_ENABLED",
        "SINGLE_PAYMENT_REVIEW_THRESHOLD_MINOR",
        "PERIOD_SPEND_LIMIT_MINOR",
        "SPEND_WINDOW_SECONDS",
        "MIN_ACCOUNT_BALANCE_MINOR",
        "VELOCITY_MAX_COUNT",
        "VELOCITY_WINDOW_SECONDS",
        "VELOCITY_VIOLATION_VERDICT",
        "CROSS_INVOICE_DUPLICATE_CHECK_ENABLED",
        "DUPLICATE_HEURISTIC_WINDOW_SECONDS",
    ):
        monkeypatch.delenv(f"FINGUARD_BANK_POLICY_{suffix}", raising=False)

    assert load_policy_configuration_from_env() is None

    monkeypatch.setenv("FINGUARD_BANK_POLICY_CONFIG_VERSION", "env-v1")
    loaded = load_policy_configuration_from_env()
    assert loaded is not None
    assert loaded.config_version == "env-v1"
    assert loaded.is_complete is False
