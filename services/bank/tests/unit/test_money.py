"""Unit and property-style tests for the immutable ``Money`` value type."""

from dataclasses import FrozenInstanceError
from decimal import Decimal
import random
from typing import Any

import pytest

from app.models import enums as model_enums
from app.money import (
    INT64_MAX,
    INT64_MIN,
    CurrencyMismatchError,
    Money,
    MoneyOverflowError,
    UnsupportedCurrencyError,
)


def test_valid_inr_construction() -> None:
    """Valid INR minor-unit amounts construct cleanly with exact attributes."""
    amount = Money(10050, "INR")
    large = Money(amount_minor=125000, currency="INR")
    small = Money(5, "INR")

    assert amount.amount_minor == 10050
    assert amount.currency == "INR"
    assert large.amount_minor == 125000
    assert small.amount_minor == 5


@pytest.mark.parametrize("amount_minor", [0, -1, -5, -10050, -125000])
def test_zero_and_negative_money_values_allowed(amount_minor: int) -> None:
    """Money is a value object and permits zero and negative minor-unit values."""
    money = Money(amount_minor, "INR")

    assert money.amount_minor == amount_minor
    assert money.currency == "INR"


@pytest.mark.parametrize(
    "invalid_amount",
    [
        "10050",
        "100.50",
        Decimal("100.50"),
        Decimal("100"),
        None,
        [100],
        {"amount": 100},
        complex(100, 0),
    ],
)
def test_invalid_amount_types_rejected(invalid_amount: Any) -> None:
    """Non-integer amount inputs must raise TypeError without silent conversion."""
    with pytest.raises(TypeError):
        Money(invalid_amount, "INR")


@pytest.mark.parametrize("bool_value", [True, False])
def test_boolean_amount_rejected(bool_value: bool) -> None:
    """Booleans must be rejected even though bool subclasses int in Python."""
    with pytest.raises(TypeError):
        Money(bool_value, "INR")


@pytest.mark.parametrize(
    "float_value",
    [0.0, 100.0, 100.50, -5.25, float("nan"), float("inf"), float("-inf")],
)
def test_float_amount_rejected(float_value: float) -> None:
    """Floating-point values must always be rejected."""
    with pytest.raises(TypeError):
        Money(float_value, "INR")


@pytest.mark.parametrize(
    ("bad_currency", "expected_exc"),
    [
        ("USD", UnsupportedCurrencyError),
        ("EUR", UnsupportedCurrencyError),
        ("GBP", UnsupportedCurrencyError),
        ("inr", UnsupportedCurrencyError),
        ("Inr", UnsupportedCurrencyError),
        ("INR ", UnsupportedCurrencyError),
        (" INR", UnsupportedCurrencyError),
        ("", UnsupportedCurrencyError),
        ("₹", UnsupportedCurrencyError),
        ("IN", UnsupportedCurrencyError),
        (None, TypeError),
        (123, TypeError),
        (b"INR", TypeError),
        (["INR"], TypeError),
    ],
)
def test_unsupported_and_malformed_currencies_rejected(
    bad_currency: Any,
    expected_exc: type[Exception],
) -> None:
    """Unsupported, lowercase, whitespace-padded, or non-str currencies must fail."""
    with pytest.raises(expected_exc):
        Money(1000, bad_currency)


def test_int64_boundaries_and_overflow_rejection() -> None:
    """Signed 64-bit limits are accepted, and out-of-range values fail closed."""
    min_money = Money(INT64_MIN, "INR")
    max_money = Money(INT64_MAX, "INR")

    assert min_money.amount_minor == -9223372036854775808
    assert max_money.amount_minor == 9223372036854775807

    with pytest.raises(MoneyOverflowError):
        Money(INT64_MIN - 1, "INR")
    with pytest.raises(MoneyOverflowError):
        Money(INT64_MAX + 1, "INR")

    with pytest.raises(MoneyOverflowError):
        _ = max_money + Money(1, "INR")
    with pytest.raises(MoneyOverflowError):
        _ = min_money - Money(1, "INR")
    with pytest.raises(MoneyOverflowError):
        _ = max_money * 2
    with pytest.raises(MoneyOverflowError):
        _ = min_money * -1


def test_immutability_and_hashability() -> None:
    """Money instances cannot be mutated and remain hashable value objects."""
    money = Money(10050, "INR")

    with pytest.raises((FrozenInstanceError, AttributeError)):
        money.amount_minor = 20000  # type: ignore[misc]
    with pytest.raises((FrozenInstanceError, AttributeError)):
        money.currency = "USD"  # type: ignore[misc]
    with pytest.raises((FrozenInstanceError, AttributeError, TypeError)):
        money.extra_field = 1  # type: ignore[attr-defined]

    mapping = {Money(10050, "INR"): "invoice-total"}
    assert mapping[Money(10050, "INR")] == "invoice-total"
    assert len({Money(500, "INR"), Money(500, "INR"), Money(1000, "INR")}) == 2


def test_addition_and_subtraction() -> None:
    """Same-currency addition and subtraction compute exact integer results."""
    a = Money(10050, "INR")
    b = Money(2550, "INR")

    assert a + b == Money(12600, "INR")
    assert a - b == Money(7500, "INR")
    assert b - a == Money(-7500, "INR")
    assert a - a == Money(0, "INR")

    with pytest.raises(TypeError):
        _ = a + 100  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = a - 100  # type: ignore[operator]


def test_cross_currency_arithmetic_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adding or subtracting Money across differing currencies raises CurrencyMismatchError."""
    monkeypatch.setitem(model_enums.CURRENCY_MINOR_UNITS, "USD", 2)
    inr = Money(1000, "INR")
    usd = Money(1000, "USD")

    with pytest.raises(CurrencyMismatchError):
        _ = inr + usd
    with pytest.raises(CurrencyMismatchError):
        _ = usd - inr


@pytest.mark.parametrize(
    ("amount_minor", "factor", "expected"),
    [
        (10050, 3, 30150),
        (10050, 0, 0),
        (10050, -2, -20100),
        (-250, -4, 1000),
        (INT64_MIN, 0, 0),
    ],
)
def test_integer_multiplication_both_orders(
    amount_minor: int,
    factor: int,
    expected: int,
) -> None:
    """Money * int and int * Money produce identical exact scaled Money values."""
    base = Money(amount_minor, "INR")

    assert base * factor == Money(expected, "INR")
    assert factor * base == Money(expected, "INR")


@pytest.mark.parametrize(
    "bad_factor",
    [True, False, 1.5, 0.0, Decimal("2"), "2", None, Money(2, "INR")],
)
def test_invalid_multiplication_factors_and_division_rejected(bad_factor: Any) -> None:
    """Scaling rejects bool/float/non-int factors, and division is unsupported."""
    base = Money(1000, "INR")

    with pytest.raises(TypeError):
        _ = base * bad_factor
    with pytest.raises(TypeError):
        _ = bad_factor * base
    with pytest.raises(TypeError):
        _ = base / 2  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = base // 2  # type: ignore[operator]


def test_same_currency_and_type_comparisons() -> None:
    """Equality and ordering comparisons behave accurately for INR Money."""
    low = Money(-500, "INR")
    zero = Money(0, "INR")
    high = Money(10050, "INR")
    high_copy = Money(10050, "INR")

    assert high == high_copy
    assert low != high
    assert (high == 10050) is False
    assert (high != 10050) is True

    assert low < zero < high
    assert low <= zero <= high <= high_copy
    assert high > zero > low
    assert high >= high_copy >= zero >= low
    assert not (high < high_copy)
    assert not (high > high_copy)

    with pytest.raises(TypeError):
        _ = high < 10050  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = high <= 10050  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = high > 10050  # type: ignore[operator]
    with pytest.raises(TypeError):
        _ = high >= 10050  # type: ignore[operator]


def test_cross_currency_comparisons_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cross-currency ordering raises CurrencyMismatchError; equality returns False."""
    monkeypatch.setitem(model_enums.CURRENCY_MINOR_UNITS, "USD", 2)
    inr = Money(1000, "INR")
    usd_same_int = Money(1000, "USD")
    usd_higher_int = Money(2000, "USD")

    assert (inr == usd_same_int) is False
    assert (inr != usd_same_int) is True

    for other in (usd_same_int, usd_higher_int):
        with pytest.raises(CurrencyMismatchError):
            _ = inr < other
        with pytest.raises(CurrencyMismatchError):
            _ = inr <= other
        with pytest.raises(CurrencyMismatchError):
            _ = inr > other
        with pytest.raises(CurrencyMismatchError):
            _ = inr >= other


@pytest.mark.parametrize(
    ("amount_minor", "expected"),
    [
        (0, "₹0.00"),
        (5, "₹0.05"),
        (50, "₹0.50"),
        (10050, "₹100.50"),
        (125000, "₹1,250.00"),
        (100000000, "₹1,000,000.00"),
        (-5, "-₹0.05"),
        (-10050, "-₹100.50"),
        (-125000, "-₹1,250.00"),
        (INT64_MAX, "₹92,233,720,368,547,758.07"),
        (INT64_MIN, "-₹92,233,720,368,547,758.08"),
    ],
)
def test_inr_formatting_without_floats(amount_minor: int, expected: str) -> None:
    """INR formatting renders exact two-decimal display strings including edge cases."""
    money = Money(amount_minor, "INR")

    assert money.format() == expected
    assert str(money) == expected


def test_property_arithmetic_algebraic_invariants() -> None:
    """Property-style test verifying arithmetic identities across 200 seeded samples."""
    rng = random.Random(20261209)
    zero = Money(0, "INR")

    for _ in range(200):
        # Keep samples well inside int64 bounds so additions/multiplications stay valid.
        a = Money(rng.randint(-10_000_000_000, 10_000_000_000), "INR")
        b = Money(rng.randint(-10_000_000_000, 10_000_000_000), "INR")
        c = Money(rng.randint(-10_000_000_000, 10_000_000_000), "INR")
        k1 = rng.randint(-1000, 1000)
        k2 = rng.randint(-1000, 1000)

        # Additive commutativity, associativity, identity, and inverse.
        assert a + b == b + a
        assert (a + b) + c == a + (b + c)
        assert a + zero == a
        assert a - zero == a
        assert (a + b) - b == a
        assert a - a == zero

        # Scalar multiplication commutativity, identity, zero, negation, and distributivity.
        assert a * k1 == k1 * a
        assert a * 1 == a
        assert a * 0 == zero
        assert a * -1 == zero - a
        assert (a + b) * k1 == (a * k1) + (b * k1)
        assert a * (k1 + k2) == (a * k1) + (a * k2)


def test_property_ordering_and_formatting_invariants() -> None:
    """Property-style test verifying total-order laws and exact decimal formatting."""
    rng = random.Random(20261210)

    for _ in range(200):
        x = Money(rng.randint(-1_000_000_000_000, 1_000_000_000_000), "INR")
        y = Money(rng.randint(-1_000_000_000_000, 1_000_000_000_000), "INR")
        z = Money(rng.randint(-1_000_000_000_000, 1_000_000_000_000), "INR")

        # Reflexivity & antisymmetry.
        assert x <= x
        assert x >= x
        assert not (x < x)
        assert not (x > x)
        if x <= y and y <= x:
            assert x == y

        # Strict trichotomy & transitivity on sorted triples.
        ordered = sorted([x, y, z])
        assert ordered[0] <= ordered[1] <= ordered[2]
        if ordered[0] < ordered[1] and ordered[1] < ordered[2]:
            assert ordered[0] < ordered[2]

        # Formatting invariants: exact minor digits and sign symmetry.
        formatted = x.format()
        assert formatted.endswith(f".{abs(x.amount_minor) % 100:02d}")
        if x.amount_minor < 0:
            positive_peer = Money(-x.amount_minor, "INR")
            assert formatted == f"-{positive_peer.format()}"
        else:
            assert formatted.startswith("₹")
