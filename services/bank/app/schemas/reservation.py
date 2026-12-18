"""Internal Pydantic read schemas for payment reservations and usage accounting."""

from datetime import datetime
import uuid

from app.models.enums import PaymentReservationStatus
from app.schemas.common import NonNegativeMinorUnit, PositiveMinorUnit, ReadModel


class PaymentReservationRead(ReadModel):
    """Read representation of a payment capacity reservation record."""

    id: uuid.UUID
    payment_id: uuid.UUID
    source_account_id: uuid.UUID
    amount_minor: PositiveMinorUnit
    currency: str
    status: PaymentReservationStatus
    created_at: datetime
    released_at: datetime | None


class AccountSpendUsageSummary(ReadModel):
    """Deterministic rolling-window spend accounting breakdown for an operating account.

    Separates settled gross payouts (``executed`` and ``reversed`` payments) from
    outstanding ``active`` reservations so neither execution nor reversal causes
    double counting or drops reversed payments from cumulative usage.
    """

    source_account_id: uuid.UUID
    currency: str
    window_start: datetime
    window_end: datetime
    executed_minor: NonNegativeMinorUnit
    reversed_minor: NonNegativeMinorUnit
    active_reserved_minor: NonNegativeMinorUnit
    total_usage_minor: NonNegativeMinorUnit
