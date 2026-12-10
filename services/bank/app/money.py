"""Immutable integer-minor-unit Money value type for the FinGuard Bank Service.

All monetary values are represented as exact signed 64-bit integer minor units
(paise for INR, where 1 INR = 100 paise) paired with an explicit ISO-4217
currency code. Floating-point values and cross-currency operations are strictly
rejected.

String parsing is intentionally omitted until an exact input contract is
approved in the domain specification.
"""

from dataclasses import dataclass

from app.models import enums as model_enums

INT64_MIN: int = -(1 << 63)
INT64_MAX: int = (1 << 63) - 1

_CURRENCY_SYMBOLS: dict[str, str] = {
    "INR": "₹",
}


class MoneyError(ValueError):
    """Base error for invalid monetary construction or operations."""


class UnsupportedCurrencyError(MoneyError):
    """Raised when a currency code is unsupported, malformed, or lowercase."""


class CurrencyMismatchError(MoneyError):
    """Raised when arithmetic or ordering compares differing currencies."""


class MoneyOverflowError(MoneyError, OverflowError):
    """Raised when minor-unit amounts exceed the PostgreSQL BIGINT (int64) range."""


def _validate_exact_int(value: object, *, label: str) -> int:
    """Validate that ``value`` is an exact ``int`` (excluding ``bool``) in int64 bounds."""
    # Check bool first because bool subclasses int in Python (isinstance(True, int) is True).
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an exact int, got {type(value).__name__}.")
    if value < INT64_MIN or value > INT64_MAX:
        raise MoneyOverflowError(
            f"{label} {value} is outside signed 64-bit integer range [{INT64_MIN}, {INT64_MAX}]."
        )
    return value


def _validate_currency(currency: object) -> str:
    """Validate that ``currency`` is an exact supported uppercase currency code."""
    if not isinstance(currency, str):
        raise TypeError(
            f"currency must be a str, got {type(currency).__name__}."
        )
    if currency not in model_enums.CURRENCY_MINOR_UNITS:
        supported = ", ".join(sorted(model_enums.CURRENCY_MINOR_UNITS.keys()))
        raise UnsupportedCurrencyError(
            f"Unsupported currency {currency!r}; supported currencies: {supported}."
        )
    return currency


@dataclass(frozen=True, slots=True)
class Money:
    """Immutable value object representing exact minor-unit money.

    ``Money`` models pure monetary quantities and arithmetic without business
    sign rules (such as requiring positive invoice amounts or non-negative
    account balances), which belong to domain entities and gateway checks.

    Comparison & Exception Semantics:
        - Ordering comparisons (``<``, ``<=``, ``>``, ``>=``) between different
          currencies raise ``CurrencyMismatchError`` (a ``ValueError`` subclass).
        - Ordering or arithmetic with non-``Money`` types (or non-``int`` /
          ``bool`` multipliers) returns ``NotImplemented``, causing Python to
          raise ``TypeError``.
        - Equality (``==``) with another ``Money`` returns ``True`` only when
          both ``currency`` and ``amount_minor`` match (returning ``False`` for
          differing currencies to preserve Python hash/container invariants),
          and returns ``NotImplemented`` for non-``Money`` objects.
    """

    amount_minor: int
    currency: str

    def __post_init__(self) -> None:
        validated_amount = _validate_exact_int(self.amount_minor, label="amount_minor")
        validated_currency = _validate_currency(self.currency)
        # Rebind validated values on the frozen dataclass before returning.
        object.__setattr__(self, "amount_minor", validated_amount)
        object.__setattr__(self, "currency", validated_currency)

    def _require_same_currency(self, other: "Money") -> None:
        if self.currency != other.currency:
            raise CurrencyMismatchError(
                f"Cannot operate across different currencies: {self.currency!r} vs {other.currency!r}."
            )

    def __add__(self, other: object) -> "Money":
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return Money(self.amount_minor + other.amount_minor, self.currency)

    def __sub__(self, other: object) -> "Money":
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return Money(self.amount_minor - other.amount_minor, self.currency)

    def __mul__(self, factor: object) -> "Money":
        if isinstance(factor, bool) or not isinstance(factor, int):
            return NotImplemented
        return Money(self.amount_minor * factor, self.currency)

    def __rmul__(self, factor: object) -> "Money":
        return self.__mul__(factor)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount_minor < other.amount_minor

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount_minor <= other.amount_minor

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount_minor > other.amount_minor

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._require_same_currency(other)
        return self.amount_minor >= other.amount_minor

    def format(self) -> str:
        """Render an exact human-readable display string without float conversion."""
        minor_digits = model_enums.CURRENCY_MINOR_UNITS[self.currency]
        scale = 10**minor_digits
        sign = "-" if self.amount_minor < 0 else ""
        # Use Python arbitrary-precision abs() so INT64_MIN never overflows.
        major, minor = divmod(abs(self.amount_minor), scale)
        symbol = _CURRENCY_SYMBOLS.get(self.currency)
        prefix = symbol if symbol is not None else f"{self.currency} "
        return f"{sign}{prefix}{major:,}.{minor:0{minor_digits}d}"

    def __str__(self) -> str:
        return self.format()
