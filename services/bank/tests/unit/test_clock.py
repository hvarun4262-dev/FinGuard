"""Unit tests for the centralized UTC clock helper."""

from datetime import datetime, timedelta, timezone

from app.clock import utc_now


def test_utc_now_returns_timezone_aware_utc_datetime() -> None:
    """utc_now() must return a timezone-aware datetime locked to UTC."""
    current = utc_now()

    assert isinstance(current, datetime)
    assert current.tzinfo is timezone.utc
    assert current.utcoffset() == timedelta(0)


def test_utc_now_matches_current_utc_window() -> None:
    """utc_now() should fall within the surrounding UTC reference timestamps."""
    before = datetime.now(timezone.utc)
    actual = utc_now()
    after = datetime.now(timezone.utc)

    assert before <= actual <= after
