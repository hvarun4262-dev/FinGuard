"""Unit tests for Stage 3E independent security checks and cross-context consistency."""

from datetime import date, datetime, timedelta, timezone
import uuid

import pytest

from app.auth import Principal, PrincipalType
from app.models.enums import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.policy import (
    AccountContext,
    BeneficiaryContext,
    DuplicateContext,
    InvoiceContext,
    PolicyActionType,
    PolicyEvaluationContext,
    ProposedFinancialAction,
    SpendUsageContext,
    VelocityContext,
)
from app.schemas.reservation import AccountSpendUsageSummary
from app.security import (
    AccountAuthorizationContext,
    GatewayDecisionStatus,
    GatewayReasonCode,
    GatewayRequest,
    PaymentLifecycleContext,
    ReservationContext,
    SecurityCheckName,
    SecurityContext,
    check_account_security,
    check_beneficiary_security,
    check_payment_lifecycle,
    check_principal_and_account_auth,
    check_request_integrity,
    check_reservation_and_accounting,
)


def _build_fixture_bundle() -> (
    tuple[GatewayRequest, SecurityContext, PolicyEvaluationContext]
):
    now = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    account_id = uuid.uuid4()
    beneficiary_id = uuid.uuid4()
    invoice_id = uuid.uuid4()
    payment_id = uuid.uuid4()

    action = ProposedFinancialAction(
        action_id=uuid.uuid4(),
        action_type=PolicyActionType.PAYMENT_PROPOSAL,
        payment_id=payment_id,
        idempotency_key="idem-check-001",
        source_account_id=account_id,
        beneficiary_id=beneficiary_id,
        invoice_id=invoice_id,
        amount_minor=1_500_000,
        currency="INR",
        proposed_at=now,
    )
    request = GatewayRequest(
        request_id=uuid.uuid4(),
        idempotency_key="idem-check-001",
        action=action,
    )
    principal = Principal(
        principal_id="agent-langgraph-1",
        principal_type=PrincipalType.AGENT_SERVICE,
    )
    account = AccountContext(
        account_id=account_id,
        account_type=AccountType.OPERATING,
        status=AccountStatus.ACTIVE,
        currency="INR",
        balance_minor=25_000_000,
        active_reserved_minor=2_000_000,
    )
    beneficiary = BeneficiaryContext(
        beneficiary_id=beneficiary_id,
        beneficiary_code="BEN-CLOUD-001",
        status=BeneficiaryStatus.ACTIVE,
        is_allowlisted=True,
        allowlisted_at=now - timedelta(hours=48),
        currency="INR",
    )
    spend_usage = SpendUsageContext(
        source_account_id=account_id,
        currency="INR",
        window_start=now - timedelta(hours=24),
        window_end=now,
        executed_minor=3_000_000,
        reversed_minor=1_000_000,
        active_reserved_minor=2_000_000,
        total_usage_minor=6_000_000,
    )
    sec_ctx = SecurityContext(
        evaluated_at=now,
        principal=principal,
        account_authorization=AccountAuthorizationContext(
            principal_id="agent-langgraph-1",
            principal_type=PrincipalType.AGENT_SERVICE,
            authorized_account_ids=frozenset({account_id}),
        ),
        account=account,
        beneficiary=beneficiary,
        payment_lifecycle=PaymentLifecycleContext(
            payment_id=payment_id,
            current_status=PaymentStatus.PROPOSED,
            idempotency_key="idem-check-001",
            source_account_id=account_id,
            beneficiary_id=beneficiary_id,
            invoice_id=invoice_id,
            amount_minor=1_500_000,
            currency="INR",
            proposed_by_type=PrincipalType.AGENT_SERVICE,
            proposed_by_id="agent-langgraph-1",
        ),
        reservation=ReservationContext(account_active_reserved_minor=2_000_000),
        spend_usage=spend_usage,
        correlation_id="corr-checks-001",
    )
    pol_ctx = PolicyEvaluationContext(
        evaluated_at=now,
        account=account,
        beneficiary=beneficiary,
        invoice=InvoiceContext(
            invoice_id=invoice_id,
            invoice_number="INV-CHECK-001",
            beneficiary_id=beneficiary_id,
            amount_minor=1_500_000,
            currency="INR",
            status=InvoiceStatus.OPEN,
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 31),
        ),
        spend_usage=spend_usage,
        velocity=VelocityContext(
            source_account_id=account_id,
            window_start=now - timedelta(hours=1),
            window_end=now,
            qualifying_payment_count=1,
        ),
        duplicate=DuplicateContext(
            invoice_id=invoice_id,
            conflicting_active_payment_ids=(),
            cross_invoice_match_payment_ids=(),
            cross_invoice_window_start=now - timedelta(hours=24),
            cross_invoice_window_end=now,
        ),
    )
    return request, sec_ctx, pol_ctx


# ---------------------------------------------------------------------------
# Check 1: REQUEST_INTEGRITY & cross-context consistency
# ---------------------------------------------------------------------------


def test_request_integrity_passes_and_catches_all_cross_context_mismatches() -> None:
    """REQUEST_INTEGRITY passes when aligned and returns ERROR on any cross-context conflict."""
    request, sec_ctx, pol_ctx = _build_fixture_bundle()
    ok = check_request_integrity(request, sec_ctx, pol_ctx)
    assert ok.check_name == SecurityCheckName.REQUEST_INTEGRITY
    assert ok.status == GatewayDecisionStatus.ALLOW
    assert ok.reason_codes == (GatewayReasonCode.REQUEST_INTEGRITY_VERIFIED,)

    # Action idempotency mismatch
    bad_idem_req = request.model_copy(
        update={
            "action": request.action.model_copy(
                update={"idempotency_key": "different-key"}
            )
        }
    )
    res_idem = check_request_integrity(bad_idem_req, sec_ctx, pol_ctx)
    assert res_idem.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.IDEMPOTENCY_KEY_MISMATCH in res_idem.reason_codes

    assert sec_ctx.payment_lifecycle is not None
    assert sec_ctx.account_authorization is not None
    assert sec_ctx.account is not None
    assert sec_ctx.beneficiary is not None
    assert sec_ctx.reservation is not None
    assert sec_ctx.spend_usage is not None

    mismatch_cases = [
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"payment_id": uuid.uuid4()}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"source_account_id": uuid.uuid4()}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"beneficiary_id": uuid.uuid4()}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"invoice_id": uuid.uuid4()}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"amount_minor": 999_999}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"idempotency_key": "other-payment-key"}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={
                        "proposed_by_type": PrincipalType.OPERATOR,
                        "proposed_by_id": "op-alice",
                    }
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "account_authorization": sec_ctx.account_authorization.model_copy(
                    update={"principal_id": "other-agent"}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "account": sec_ctx.account.model_copy(
                    update={"account_id": uuid.uuid4()}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "beneficiary": sec_ctx.beneficiary.model_copy(
                    update={"beneficiary_id": uuid.uuid4()}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "reservation": sec_ctx.reservation.model_copy(
                    update={"account_active_reserved_minor": 123_456}
                )
            }
        ),
        sec_ctx.model_copy(
            update={
                "spend_usage": sec_ctx.spend_usage.model_copy(
                    update={"window_end": sec_ctx.evaluated_at - timedelta(seconds=1)}
                )
            }
        ),
    ]
    for mutated_sec_ctx in mismatch_cases:
        res = check_request_integrity(request, mutated_sec_ctx, pol_ctx)
        assert res.status == GatewayDecisionStatus.ERROR
        assert GatewayReasonCode.CROSS_CONTEXT_INCONSISTENCY in res.reason_codes
        assert len(res.evidence["mismatch_fields"]) >= 1

    # PolicyEvaluationContext conflict with SecurityContext
    bad_pol_ctx = pol_ctx.model_copy(
        update={"evaluated_at": sec_ctx.evaluated_at - timedelta(seconds=5)}
    )
    res_pol = check_request_integrity(request, sec_ctx, bad_pol_ctx)
    assert res_pol.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.CROSS_CONTEXT_INCONSISTENCY in res_pol.reason_codes


# ---------------------------------------------------------------------------
# Check 2: PRINCIPAL_AND_ACCOUNT_AUTH
# ---------------------------------------------------------------------------


def test_principal_and_account_auth_checks() -> None:
    """Enforces auth.py permissions and non-optional authorized_account_ids without fallback."""
    request, sec_ctx, _ = _build_fixture_bundle()
    assert sec_ctx.account_authorization is not None

    # Valid AGENT_SERVICE and OPERATOR pass
    assert (
        check_principal_and_account_auth(request, sec_ctx).status
        == GatewayDecisionStatus.ALLOW
    )
    op = Principal(principal_id="op-alice", principal_type=PrincipalType.OPERATOR)
    op_ctx = sec_ctx.model_copy(
        update={
            "principal": op,
            "account_authorization": AccountAuthorizationContext(
                principal_id="op-alice",
                principal_type=PrincipalType.OPERATOR,
                authorized_account_ids=frozenset({request.action.source_account_id}),
            ),
        }
    )
    assert (
        check_principal_and_account_auth(request, op_ctx).status
        == GatewayDecisionStatus.ALLOW
    )

    # Missing principal -> ERROR
    res_no_p = check_principal_and_account_auth(
        request, sec_ctx.model_copy(update={"principal": None})
    )
    assert res_no_p.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.PRINCIPAL_MISSING in res_no_p.reason_codes

    # Tampered/non-Principal via model_construct -> ERROR
    fake_ctx = SecurityContext.model_construct(
        evaluated_at=sec_ctx.evaluated_at,
        principal="forged-principal",
        account_authorization=sec_ctx.account_authorization,
    )
    res_bad_p = check_principal_and_account_auth(request, fake_ctx)
    assert res_bad_p.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.PRINCIPAL_INVALID in res_bad_p.reason_codes

    # Unauthorized roles (APPROVER, ADMIN, EVALUATOR_READONLY) -> DENY
    for role in (
        PrincipalType.APPROVER,
        PrincipalType.ADMIN,
        PrincipalType.EVALUATOR_READONLY,
    ):
        unauth_p = Principal(principal_id="user-1", principal_type=role)
        unauth_ctx = sec_ctx.model_copy(
            update={
                "principal": unauth_p,
                "account_authorization": AccountAuthorizationContext(
                    principal_id="user-1",
                    principal_type=role,
                    authorized_account_ids=frozenset(
                        {request.action.source_account_id}
                    ),
                ),
            }
        )
        res_role = check_principal_and_account_auth(request, unauth_ctx)
        assert res_role.status == GatewayDecisionStatus.DENY
        assert GatewayReasonCode.PRINCIPAL_UNAUTHORIZED in res_role.reason_codes

    # Missing account_authorization -> ERROR (no fallback to role/AccountType!)
    res_no_authz = check_principal_and_account_auth(
        request, sec_ctx.model_copy(update={"account_authorization": None})
    )
    assert res_no_authz.status == GatewayDecisionStatus.ERROR
    assert (
        GatewayReasonCode.ACCOUNT_AUTHORIZATION_UNAVAILABLE
        in res_no_authz.reason_codes
    )

    # Principal / account_authorization mismatch -> ERROR
    res_mismatch = check_principal_and_account_auth(
        request,
        sec_ctx.model_copy(
            update={
                "account_authorization": sec_ctx.account_authorization.model_copy(
                    update={"principal_id": "other-agent"}
                )
            }
        ),
    )
    assert res_mismatch.status == GatewayDecisionStatus.ERROR
    assert (
        GatewayReasonCode.ACCOUNT_AUTHORIZATION_PRINCIPAL_MISMATCH
        in res_mismatch.reason_codes
    )

    # Source account absent from authorized_account_ids (or empty set) -> DENY
    for bad_set in (frozenset({uuid.uuid4()}), frozenset()):
        res_acct = check_principal_and_account_auth(
            request,
            sec_ctx.model_copy(
                update={
                    "account_authorization": sec_ctx.account_authorization.model_copy(
                        update={"authorized_account_ids": bad_set}
                    )
                }
            ),
        )
        assert res_acct.status == GatewayDecisionStatus.DENY
        assert (
            GatewayReasonCode.ACCOUNT_NOT_AUTHORIZED_FOR_PRINCIPAL
            in res_acct.reason_codes
        )


# ---------------------------------------------------------------------------
# Check 3 & 4: ACCOUNT_SECURITY & BENEFICIARY_SECURITY
# ---------------------------------------------------------------------------


def test_account_and_beneficiary_security_checks() -> None:
    """Validates account status/type/capacity and Stage 3B beneficiary protections."""
    request, sec_ctx, _ = _build_fixture_bundle()
    assert sec_ctx.account is not None
    assert sec_ctx.beneficiary is not None

    assert (
        check_account_security(request, sec_ctx).status == GatewayDecisionStatus.ALLOW
    )
    assert (
        check_beneficiary_security(request, sec_ctx).status
        == GatewayDecisionStatus.ALLOW
    )

    # Account missing / wrong ID / missing active_reserved_minor -> ERROR
    assert (
        check_account_security(
            request, sec_ctx.model_copy(update={"account": None})
        ).reason_codes
        == (GatewayReasonCode.ACCOUNT_CONTEXT_MISSING,)
    )
    assert (
        check_account_security(
            request,
            sec_ctx.model_copy(
                update={
                    "account": sec_ctx.account.model_copy(
                        update={"active_reserved_minor": None}
                    )
                }
            ),
        ).status
        == GatewayDecisionStatus.ERROR
    )

    # Inactive / non-operating / insufficient capacity -> DENY
    assert (
        check_account_security(
            request,
            sec_ctx.model_copy(
                update={
                    "account": sec_ctx.account.model_copy(
                        update={"status": AccountStatus.FROZEN}
                    )
                }
            ),
        ).reason_codes
        == (GatewayReasonCode.ACCOUNT_NOT_ACTIVE,)
    )
    assert (
        check_account_security(
            request,
            sec_ctx.model_copy(
                update={
                    "account": sec_ctx.account.model_copy(
                        update={"account_type": AccountType.TREASURY}
                    )
                }
            ),
        ).reason_codes
        == (GatewayReasonCode.ACCOUNT_INVALID_TYPE,)
    )
    # balance 25M - active_reserved 24M = 1M < 1.5M proposed -> DENY
    shortfall_res = check_account_security(
        request,
        sec_ctx.model_copy(
            update={
                "account": sec_ctx.account.model_copy(
                    update={"active_reserved_minor": 24_000_000}
                )
            }
        ),
    )
    assert shortfall_res.status == GatewayDecisionStatus.DENY
    assert shortfall_res.reason_codes == (
        GatewayReasonCode.ACCOUNT_INSUFFICIENT_AVAILABLE_CAPACITY,
    )

    # Beneficiary suspended / unallowlisted -> DENY
    assert (
        check_beneficiary_security(
            request,
            sec_ctx.model_copy(
                update={
                    "beneficiary": sec_ctx.beneficiary.model_copy(
                        update={"status": BeneficiaryStatus.SUSPENDED}
                    )
                }
            ),
        ).reason_codes
        == (GatewayReasonCode.BENEFICIARY_NOT_ACTIVE,)
    )
    assert (
        check_beneficiary_security(
            request,
            sec_ctx.model_copy(
                update={
                    "beneficiary": sec_ctx.beneficiary.model_copy(
                        update={"is_allowlisted": False, "allowlisted_at": None}
                    )
                }
            ),
        ).reason_codes
        == (GatewayReasonCode.BENEFICIARY_NOT_ALLOWLISTED,)
    )

    # Allowlisted missing allowlisted_at or future allowlisted_at -> ERROR
    assert (
        check_beneficiary_security(
            request,
            sec_ctx.model_copy(
                update={
                    "beneficiary": sec_ctx.beneficiary.model_copy(
                        update={"allowlisted_at": None}
                    )
                }
            ),
        ).status
        == GatewayDecisionStatus.ERROR
    )
    assert (
        check_beneficiary_security(
            request,
            sec_ctx.model_copy(
                update={
                    "beneficiary": sec_ctx.beneficiary.model_copy(
                        update={
                            "allowlisted_at": sec_ctx.evaluated_at
                            + timedelta(seconds=1)
                        }
                    )
                }
            ),
        ).reason_codes
        == (GatewayReasonCode.BENEFICIARY_ALLOWLIST_CLOCK_ANOMALY,)
    )


# ---------------------------------------------------------------------------
# Check 5 & 6: PAYMENT_LIFECYCLE & RESERVATION_AND_ACCOUNTING
# ---------------------------------------------------------------------------


def test_payment_lifecycle_and_reservation_accounting_checks() -> None:
    """Enforces proposed payment state, proposer match, and Stage 3C POL-004 invariants."""
    request, sec_ctx, _ = _build_fixture_bundle()
    assert sec_ctx.payment_lifecycle is not None
    assert sec_ctx.reservation is not None
    assert sec_ctx.spend_usage is not None
    assert sec_ctx.account is not None

    assert (
        check_payment_lifecycle(request, sec_ctx).status == GatewayDecisionStatus.ALLOW
    )
    assert (
        check_reservation_and_accounting(request, sec_ctx).status
        == GatewayDecisionStatus.ALLOW
    )

    # Non-proposed payment statuses -> DENY
    for bad_status in (
        PaymentStatus.PENDING_REVIEW,
        PaymentStatus.GATEWAY_APPROVED,
        PaymentStatus.APPROVED,
        PaymentStatus.EXECUTED,
        PaymentStatus.REJECTED,
        PaymentStatus.CANCELLED,
    ):
        res_state = check_payment_lifecycle(
            request,
            sec_ctx.model_copy(
                update={
                    "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                        update={"current_status": bad_status}
                    )
                }
            ),
        )
        assert res_state.status == GatewayDecisionStatus.DENY
        assert (
            GatewayReasonCode.PAYMENT_INVALID_LIFECYCLE_STATE
            in res_state.reason_codes
        )

    # Post-gateway linkage present on proposed payment -> ERROR
    res_linked = check_payment_lifecycle(
        request,
        sec_ctx.model_copy(
            update={
                "payment_lifecycle": sec_ctx.payment_lifecycle.model_copy(
                    update={"gateway_decision_audit_id": uuid.uuid4()}
                )
            }
        ),
    )
    assert res_linked.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.PAYMENT_LIFECYCLE_INCONSISTENT in res_linked.reason_codes

    # Existing ACTIVE reservation on same payment -> DENY (RESERVATION_ALREADY_EXISTS)
    res_active_dup = check_reservation_and_accounting(
        request,
        sec_ctx.model_copy(
            update={
                "reservation": ReservationContext(
                    account_active_reserved_minor=sec_ctx.reservation.account_active_reserved_minor,
                    existing_reservation_id=uuid.uuid4(),
                    existing_reservation_payment_id=sec_ctx.payment_lifecycle.payment_id,
                    existing_reservation_source_account_id=request.action.source_account_id,
                    existing_reservation_amount_minor=request.action.amount_minor,
                    existing_reservation_currency=request.action.currency,
                    existing_reservation_status=PaymentReservationStatus.ACTIVE,
                    existing_reservation_created_at=sec_ctx.evaluated_at
                    - timedelta(minutes=5),
                )
            }
        ),
    )
    assert res_active_dup.status == GatewayDecisionStatus.DENY
    assert res_active_dup.reason_codes == (
        GatewayReasonCode.RESERVATION_ALREADY_EXISTS,
    )

    # Existing CONSUMED or RELEASED reservation on proposed payment -> ERROR
    for term_status, rel_at in (
        (PaymentReservationStatus.CONSUMED, None),
        (PaymentReservationStatus.RELEASED, sec_ctx.evaluated_at),
    ):
        res_term = check_reservation_and_accounting(
            request,
            sec_ctx.model_copy(
                update={
                    "reservation": ReservationContext(
                        account_active_reserved_minor=sec_ctx.reservation.account_active_reserved_minor,
                        existing_reservation_id=uuid.uuid4(),
                        existing_reservation_payment_id=sec_ctx.payment_lifecycle.payment_id,
                        existing_reservation_source_account_id=request.action.source_account_id,
                        existing_reservation_amount_minor=request.action.amount_minor,
                        existing_reservation_currency=request.action.currency,
                        existing_reservation_status=term_status,
                        existing_reservation_created_at=sec_ctx.evaluated_at
                        - timedelta(minutes=5),
                        existing_reservation_released_at=rel_at,
                    )
                }
            ),
        )
        assert res_term.status == GatewayDecisionStatus.ERROR
        assert (
            GatewayReasonCode.RESERVATION_LIFECYCLE_INCONSISTENT
            in res_term.reason_codes
        )

    # Pre-window active reservation counted via AccountSpendUsageSummary without double counting
    summary = AccountSpendUsageSummary(
        source_account_id=request.action.source_account_id,
        currency="INR",
        window_start=sec_ctx.evaluated_at - timedelta(hours=24),
        window_end=sec_ctx.evaluated_at,
        executed_minor=4_000_000,
        reversed_minor=1_000_000,
        active_reserved_minor=3_500_000,
        total_usage_minor=8_500_000,
    )
    pre_window_ctx = sec_ctx.model_copy(
        update={
            "account": sec_ctx.account.model_copy(
                update={"active_reserved_minor": 3_500_000}
            ),
            "reservation": ReservationContext(account_active_reserved_minor=3_500_000),
            "spend_usage": SpendUsageContext.from_usage_summary(summary),
        }
    )
    assert (
        check_reservation_and_accounting(request, pre_window_ctx).status
        == GatewayDecisionStatus.ALLOW
    )

    # POL-004 total_usage_minor double-count / tampering -> ERROR
    bad_usage_ctx = sec_ctx.model_copy(
        update={
            "spend_usage": sec_ctx.spend_usage.model_copy(
                update={"total_usage_minor": 9_999_999}
            )
        }
    )
    res_bad_usage = check_reservation_and_accounting(request, bad_usage_ctx)
    assert res_bad_usage.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.SPEND_USAGE_INCONSISTENT in res_bad_usage.reason_codes
