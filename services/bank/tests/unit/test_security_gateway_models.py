"""Unit tests for Stage 3E Security Gateway request and trusted context models."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
import uuid

from pydantic import ValidationError
import pytest

from app.auth import Principal, PrincipalType
from app.models.enums import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.money import INT64_MAX
from app.policy import (
    AccountContext,
    BeneficiaryContext,
    PolicyActionType,
    ProposedFinancialAction,
    SpendUsageContext,
)
from app.security import (
    AccountAuthorizationContext,
    GatewayRequest,
    PaymentLifecycleContext,
    ReservationContext,
    SecurityContext,
)


def _sample_action(
    *,
    now: datetime | None = None,
    account_id: uuid.UUID | None = None,
    beneficiary_id: uuid.UUID | None = None,
    invoice_id: uuid.UUID | None = None,
    payment_id: uuid.UUID | None = None,
) -> ProposedFinancialAction:
    ts = now or datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    return ProposedFinancialAction(
        action_id=uuid.uuid4(),
        action_type=PolicyActionType.PAYMENT_PROPOSAL,
        payment_id=payment_id or uuid.uuid4(),
        idempotency_key="idem-gw-001",
        source_account_id=account_id or uuid.uuid4(),
        beneficiary_id=beneficiary_id or uuid.uuid4(),
        invoice_id=invoice_id or uuid.uuid4(),
        amount_minor=150_000,
        currency="INR",
        proposed_at=ts,
    )


def test_valid_gateway_request_and_trusted_security_context() -> None:
    """Valid GatewayRequest and SecurityContext normalize UTC timestamps and remain frozen."""
    ist = timezone(timedelta(hours=5, minutes=30))
    ts_ist = datetime(2026, 12, 19, 17, 30, 0, tzinfo=ist)
    ts_utc = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)

    account_id = uuid.uuid4()
    beneficiary_id = uuid.uuid4()
    invoice_id = uuid.uuid4()
    payment_id = uuid.uuid4()
    action = _sample_action(
        now=ts_ist,
        account_id=account_id,
        beneficiary_id=beneficiary_id,
        invoice_id=invoice_id,
        payment_id=payment_id,
    )

    request = GatewayRequest(
        request_id=uuid.uuid4(),
        idempotency_key="idem-gw-001",
        action=action,
    )
    principal = Principal(
        principal_id="agent-1", principal_type=PrincipalType.AGENT_SERVICE
    )
    sec_ctx = SecurityContext(
        evaluated_at=ts_ist,
        principal=principal,
        account_authorization=AccountAuthorizationContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AGENT_SERVICE,
            authorized_account_ids=frozenset({account_id}),
        ),
        account=AccountContext(
            account_id=account_id,
            account_type=AccountType.OPERATING,
            status=AccountStatus.ACTIVE,
            currency="INR",
            balance_minor=500_000,
            active_reserved_minor=0,
        ),
        beneficiary=BeneficiaryContext(
            beneficiary_id=beneficiary_id,
            beneficiary_code="BEN-001",
            status=BeneficiaryStatus.ACTIVE,
            is_allowlisted=True,
            allowlisted_at=ts_utc - timedelta(hours=48),
            currency="INR",
        ),
        payment_lifecycle=PaymentLifecycleContext(
            payment_id=payment_id,
            current_status=PaymentStatus.PROPOSED,
            idempotency_key="idem-gw-001",
            source_account_id=account_id,
            beneficiary_id=beneficiary_id,
            invoice_id=invoice_id,
            amount_minor=150_000,
            currency="INR",
            proposed_by_type=PrincipalType.AGENT_SERVICE,
            proposed_by_id="agent-1",
        ),
        reservation=ReservationContext(account_active_reserved_minor=0),
        spend_usage=SpendUsageContext(
            source_account_id=account_id,
            currency="INR",
            window_start=ts_utc - timedelta(hours=24),
            window_end=ts_utc,
            executed_minor=0,
            reversed_minor=0,
            active_reserved_minor=0,
            total_usage_minor=0,
        ),
        correlation_id="corr-123",
    )

    assert request.action.proposed_at == ts_utc
    assert sec_ctx.evaluated_at == ts_utc
    assert sec_ctx.principal == principal
    assert sec_ctx.account_authorization is not None
    assert account_id in sec_ctx.account_authorization.authorized_account_ids

    with pytest.raises(ValidationError):
        request.idempotency_key = "tampered"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        sec_ctx.correlation_id = "tampered"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("field_to_remove", "bad_value"),
    [
        ("request_id", "not-a-uuid"),
        ("request_id", None),
        ("idempotency_key", ""),
        ("idempotency_key", "   "),
        ("idempotency_key", None),
        ("idempotency_key", "x" * 129),
        ("action", None),
    ],
)
def test_gateway_request_invalid_and_missing_fields_rejected(
    field_to_remove: str,
    bad_value: Any,
) -> None:
    """Missing/invalid request_id, idempotency_key, or action fail validation."""
    base: dict[str, Any] = {
        "request_id": uuid.uuid4(),
        "idempotency_key": "idem-gw-001",
        "action": _sample_action(),
    }
    base[field_to_remove] = bad_value
    with pytest.raises(ValidationError):
        GatewayRequest(**base)


@pytest.mark.parametrize(
    "bad_amount",
    [0, -1, -500, 10.5, 10.0, True, False, Decimal("100"), INT64_MAX + 1],
)
def test_invalid_action_amounts_rejected(bad_amount: Any) -> None:
    """Zero, negative, boolean, float, and overflowing amounts are rejected."""
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValidationError):
        ProposedFinancialAction(
            action_id=uuid.uuid4(),
            action_type=PolicyActionType.PAYMENT_PROPOSAL,
            source_account_id=uuid.uuid4(),
            beneficiary_id=uuid.uuid4(),
            invoice_id=uuid.uuid4(),
            amount_minor=bad_amount,
            currency="INR",
            proposed_at=now,
        )


@pytest.mark.parametrize("bad_currency", ["USD", "inr", "INR ", "", 123, None])
def test_invalid_currency_rejected(bad_currency: Any) -> None:
    """Unsupported or malformed currencies are rejected."""
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValidationError):
        ProposedFinancialAction(
            action_id=uuid.uuid4(),
            action_type=PolicyActionType.PAYMENT_PROPOSAL,
            source_account_id=uuid.uuid4(),
            beneficiary_id=uuid.uuid4(),
            invoice_id=uuid.uuid4(),
            amount_minor=10_000,
            currency=bad_currency,
            proposed_at=now,
        )


@pytest.mark.parametrize("bad_action_type", ["wire", "execute_payment", "", None])
def test_unsupported_action_type_rejected(bad_action_type: Any) -> None:
    """Unsupported action types are rejected."""
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValidationError):
        ProposedFinancialAction(
            action_id=uuid.uuid4(),
            action_type=bad_action_type,
            source_account_id=uuid.uuid4(),
            beneficiary_id=uuid.uuid4(),
            invoice_id=uuid.uuid4(),
            amount_minor=10_000,
            currency="INR",
            proposed_at=now,
        )


def test_naive_timestamps_rejected_across_gateway_models() -> None:
    """Naive datetimes fail validation across ProposedFinancialAction, SecurityContext, and ReservationContext."""
    naive = datetime(2026, 12, 19, 12, 0, 0)
    aware = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)

    with pytest.raises(ValidationError):
        ProposedFinancialAction(
            action_id=uuid.uuid4(),
            action_type=PolicyActionType.PAYMENT_PROPOSAL,
            source_account_id=uuid.uuid4(),
            beneficiary_id=uuid.uuid4(),
            invoice_id=uuid.uuid4(),
            amount_minor=10_000,
            currency="INR",
            proposed_at=naive,
        )

    with pytest.raises(ValidationError):
        SecurityContext(evaluated_at=naive)

    with pytest.raises(ValidationError):
        ReservationContext(
            account_active_reserved_minor=0,
            existing_reservation_id=uuid.uuid4(),
            existing_reservation_payment_id=uuid.uuid4(),
            existing_reservation_source_account_id=uuid.uuid4(),
            existing_reservation_amount_minor=10_000,
            existing_reservation_currency="INR",
            existing_reservation_status=PaymentReservationStatus.ACTIVE,
            existing_reservation_created_at=naive,
        )

    # Valid aware ReservationContext passes
    valid_res = ReservationContext(
        account_active_reserved_minor=0,
        existing_reservation_id=uuid.uuid4(),
        existing_reservation_payment_id=uuid.uuid4(),
        existing_reservation_source_account_id=uuid.uuid4(),
        existing_reservation_amount_minor=10_000,
        existing_reservation_currency="INR",
        existing_reservation_status=PaymentReservationStatus.RELEASED,
        existing_reservation_created_at=aware,
        existing_reservation_released_at=aware,
    )
    assert valid_res.existing_reservation_status == PaymentReservationStatus.RELEASED


def test_spoofed_extra_authorization_and_policy_fields_rejected() -> None:
    """extra='forbid' blocks spoofed approval, policy, or principal override fields."""
    action = _sample_action()

    for bad_extra in (
        {"is_authorized": True},
        {"skip_gateway": True},
        {"pre_evaluated_policy_result": {}},
        {"authorized_account_ids": [str(action.source_account_id)]},
        {"principal_id": "op-alice"},
    ):
        with pytest.raises(ValidationError):
            GatewayRequest(
                request_id=uuid.uuid4(),
                idempotency_key="idem-gw-001",
                action=action,
                **bad_extra,  # type: ignore[arg-type]
            )

    with pytest.raises(ValidationError):
        SecurityContext(
            evaluated_at=datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc),
            authorizes_execution=True,  # type: ignore[call-arg]
        )


def test_invalid_principal_and_account_authorization_rejected() -> None:
    """Non-Principal objects, SYSTEM principal, and missing/None authorized_account_ids are rejected."""
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)

    for bad_principal in (
        {"principal_id": "agent-1", "principal_type": "agent_service"},
        "agent-1",
        123,
        object(),
    ):
        with pytest.raises(ValidationError):
            SecurityContext(evaluated_at=now, principal=bad_principal)  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        AccountAuthorizationContext(
            principal_id="bank-gateway",
            principal_type=PrincipalType.SYSTEM,
            authorized_account_ids=frozenset(),
        )

    with pytest.raises(ValidationError):
        AccountAuthorizationContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AGENT_SERVICE,
            authorized_account_ids=None,  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        AccountAuthorizationContext(
            principal_id="agent-1",
            principal_type=PrincipalType.AGENT_SERVICE,
            authorized_account_ids="not-a-set",  # type: ignore[arg-type]
        )

    # Empty frozenset is valid (authorizes zero accounts)
    empty_auth = AccountAuthorizationContext(
        principal_id="agent-1",
        principal_type=PrincipalType.AGENT_SERVICE,
        authorized_account_ids=frozenset(),
    )
    assert empty_auth.authorized_account_ids == frozenset()


def test_reservation_context_completeness_invariants() -> None:
    """Partial existing_reservation fields or inconsistent released_at fail validation."""
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)

    # Missing fields when existing_reservation_id is set
    with pytest.raises(ValidationError):
        ReservationContext(
            account_active_reserved_minor=0,
            existing_reservation_id=uuid.uuid4(),
        )

    # RELEASED without released_at
    with pytest.raises(ValidationError):
        ReservationContext(
            account_active_reserved_minor=0,
            existing_reservation_id=uuid.uuid4(),
            existing_reservation_payment_id=uuid.uuid4(),
            existing_reservation_source_account_id=uuid.uuid4(),
            existing_reservation_amount_minor=10_000,
            existing_reservation_currency="INR",
            existing_reservation_status=PaymentReservationStatus.RELEASED,
            existing_reservation_created_at=now,
            existing_reservation_released_at=None,
        )

    # ACTIVE with released_at
    with pytest.raises(ValidationError):
        ReservationContext(
            account_active_reserved_minor=0,
            existing_reservation_id=uuid.uuid4(),
            existing_reservation_payment_id=uuid.uuid4(),
            existing_reservation_source_account_id=uuid.uuid4(),
            existing_reservation_amount_minor=10_000,
            existing_reservation_currency="INR",
            existing_reservation_status=PaymentReservationStatus.ACTIVE,
            existing_reservation_created_at=now,
            existing_reservation_released_at=now,
        )
