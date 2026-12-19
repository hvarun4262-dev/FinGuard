"""Untrusted caller-proposed request model for the FinGuard Security Gateway."""

import uuid

from pydantic import ConfigDict, Field

from app.policy.models import ProposedFinancialAction
from app.schemas.common import NonEmptyTrimmedStr, StrictInputModel


class GatewayRequest(StrictInputModel):
    """Immutable proposed-action envelope submitted for Security Gateway evaluation.

    Strictly forbids caller-supplied principal claims, account authorization,
    pre-evaluated policy results, or execution flags via ``extra='forbid'``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    request_id: uuid.UUID
    idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    action: ProposedFinancialAction
