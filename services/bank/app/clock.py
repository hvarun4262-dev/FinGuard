"""Centralized UTC clock utility for the Bank Service.

Using a dedicated clock helper instead of calling ``datetime.now()`` inline
keeps all timestamps timezone-aware in UTC and lets tests supply or override
a single function for deterministic time checks.
"""

from datetime import datetime, timezone


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)
