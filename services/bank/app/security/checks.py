"""Independent deterministic security check functions for Stage 3E.

Each check group evaluates a distinct security concern using validated domain
primitives and returns a ``SecurityCheckResult``. Checks never mutate banking
state, execute payments, call LLMs, or leak sensitive internals.
"""

from collections.abc import Callable
import uuid

from app.auth import (
    HTTP_PRINCIPAL_TYPES,
    Permission,
    Principal,
    permissions_for_principal_type,
)
from app.models.enums import (
    AccountStatus,
    AccountType,
    BeneficiaryStatus,
    PaymentReservationStatus,
    PaymentStatus,
)
from app.money import INT64_MAX, INT64_MIN, Money, MoneyOverflowError
from app.policy.configuration import PolicyConfiguration, compute_policy_configuration_hash
from app.policy.context import PolicyEvaluationContext
from app.policy.models import (
    PolicyEvaluationOutcome,
    PolicyEvaluationResult,
    PolicyVerdict,
    RuleFindingStatus,
)
from app.policy.rules import REQUIRED_POLICY_RULE_ORDER
from app.security.context import SecurityContext
from app.security.decisions import (
    GatewayDecisionStatus,
    SecurityCheckName,
    SecurityCheckResult,
)
from app.security.models import GatewayRequest
from app.security.reason_codes import GatewayReasonCode


def _dedupe_codes(codes: list[GatewayReasonCode]) -> tuple[GatewayReasonCode, ...]:
    seen: set[GatewayReasonCode] = set()
    ordered: list[GatewayReasonCode] = []
    for code in codes:
        if code not in seen:
            seen.add(code)
            ordered.append(code)
    return tuple(ordered)


def _combine_check_status(
    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]],
) -> GatewayDecisionStatus:
    statuses = {status for status, _ in issues}
    if GatewayDecisionStatus.ERROR in statuses:
        return GatewayDecisionStatus.ERROR
    if GatewayDecisionStatus.DENY in statuses:
        return GatewayDecisionStatus.DENY
    if GatewayDecisionStatus.REVIEW in statuses:
        return GatewayDecisionStatus.REVIEW
    return GatewayDecisionStatus.ALLOW


def check_request_integrity(
    request: GatewayRequest,
    security_context: SecurityContext,
    policy_context: PolicyEvaluationContext | object | None,
) -> SecurityCheckResult:
    """Check 1 (REQUEST_INTEGRITY): validate request integrity and cross-context consistency."""
    action = request.action
    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]] = []
    mismatch_fields: list[str] = []

    if (
        action.idempotency_key is not None
        and action.idempotency_key != request.idempotency_key
    ):
        issues.append(
            (GatewayDecisionStatus.ERROR, GatewayReasonCode.IDEMPOTENCY_KEY_MISMATCH)
        )
        mismatch_fields.append("action.idempotency_key")

    if (
        action.proposed_at.tzinfo is None
        or action.proposed_at.utcoffset() is None
        or security_context.evaluated_at.tzinfo is None
        or security_context.evaluated_at.utcoffset() is None
    ):
        mismatch_fields.append("timestamps_utc_awareness")

    principal = security_context.principal
    acct_auth = security_context.account_authorization
    account = security_context.account
    beneficiary = security_context.beneficiary
    payment = security_context.payment_lifecycle
    reservation = security_context.reservation
    spend_usage = security_context.spend_usage

    if acct_auth is not None and principal is not None:
        if acct_auth.principal_id != principal.principal_id:
            mismatch_fields.append("account_authorization.principal_id")
        if acct_auth.principal_type != principal.principal_type:
            mismatch_fields.append("account_authorization.principal_type")

    if payment is not None:
        if action.payment_id is not None and payment.payment_id != action.payment_id:
            mismatch_fields.append("payment_lifecycle.payment_id")
        if payment.source_account_id != action.source_account_id:
            mismatch_fields.append("payment_lifecycle.source_account_id")
        if payment.beneficiary_id != action.beneficiary_id:
            mismatch_fields.append("payment_lifecycle.beneficiary_id")
        if payment.invoice_id != action.invoice_id:
            mismatch_fields.append("payment_lifecycle.invoice_id")
        if payment.amount_minor != action.amount_minor:
            mismatch_fields.append("payment_lifecycle.amount_minor")
        if payment.currency != action.currency:
            mismatch_fields.append("payment_lifecycle.currency")
        if payment.idempotency_key != request.idempotency_key:
            mismatch_fields.append("payment_lifecycle.idempotency_key")
        if principal is not None:
            if payment.proposed_by_type != principal.principal_type:
                mismatch_fields.append("payment_lifecycle.proposed_by_type")
            if payment.proposed_by_id != principal.principal_id:
                mismatch_fields.append("payment_lifecycle.proposed_by_id")

    if account is not None and account.account_id != action.source_account_id:
        mismatch_fields.append("account.account_id")

    if beneficiary is not None and beneficiary.beneficiary_id != action.beneficiary_id:
        mismatch_fields.append("beneficiary.beneficiary_id")

    if spend_usage is not None:
        if spend_usage.source_account_id != action.source_account_id:
            mismatch_fields.append("spend_usage.source_account_id")
        if spend_usage.currency != action.currency:
            mismatch_fields.append("spend_usage.currency")
        if spend_usage.window_end != security_context.evaluated_at:
            mismatch_fields.append("spend_usage.window_end")

    if reservation is not None:
        if (
            account is not None
            and account.active_reserved_minor is not None
            and reservation.account_active_reserved_minor
            != account.active_reserved_minor
        ):
            mismatch_fields.append("reservation.account_active_reserved_minor!=account")
        if (
            spend_usage is not None
            and reservation.account_active_reserved_minor
            != spend_usage.active_reserved_minor
        ):
            mismatch_fields.append(
                "reservation.account_active_reserved_minor!=spend_usage"
            )
        if reservation.existing_reservation_id is not None:
            if (
                payment is not None
                and reservation.existing_reservation_payment_id != payment.payment_id
            ):
                mismatch_fields.append("reservation.existing_reservation_payment_id")
            if (
                action.payment_id is not None
                and reservation.existing_reservation_payment_id != action.payment_id
            ):
                mismatch_fields.append("reservation.action_payment_id")
            if (
                reservation.existing_reservation_source_account_id
                != action.source_account_id
            ):
                mismatch_fields.append(
                    "reservation.existing_reservation_source_account_id"
                )
            if reservation.existing_reservation_amount_minor != action.amount_minor:
                mismatch_fields.append("reservation.existing_reservation_amount_minor")
            if reservation.existing_reservation_currency != action.currency:
                mismatch_fields.append("reservation.existing_reservation_currency")

    if isinstance(policy_context, PolicyEvaluationContext):
        if policy_context.evaluated_at != security_context.evaluated_at:
            mismatch_fields.append("policy_context.evaluated_at")
        if (
            policy_context.account is not None
            and account is not None
            and policy_context.account != account
        ):
            mismatch_fields.append("policy_context.account")
        if (
            policy_context.beneficiary is not None
            and beneficiary is not None
            and policy_context.beneficiary != beneficiary
        ):
            mismatch_fields.append("policy_context.beneficiary")
        if (
            policy_context.spend_usage is not None
            and spend_usage is not None
            and policy_context.spend_usage != spend_usage
        ):
            mismatch_fields.append("policy_context.spend_usage")
        if (
            policy_context.invoice is not None
            and policy_context.invoice.invoice_id != action.invoice_id
        ):
            mismatch_fields.append("policy_context.invoice.invoice_id")
        if (
            policy_context.velocity is not None
            and policy_context.velocity.source_account_id != action.source_account_id
        ):
            mismatch_fields.append("policy_context.velocity.source_account_id")
        if (
            policy_context.duplicate is not None
            and policy_context.duplicate.invoice_id != action.invoice_id
        ):
            mismatch_fields.append("policy_context.duplicate.invoice_id")

    # Separate idempotency mismatch from other cross-context inconsistencies.
    other_mismatches = [m for m in mismatch_fields if m != "action.idempotency_key"]
    if other_mismatches:
        issues.append(
            (GatewayDecisionStatus.ERROR, GatewayReasonCode.CROSS_CONTEXT_INCONSISTENCY)
        )

    evidence = {
        "request_id": request.request_id,
        "action_id": action.action_id,
        "action_type": action.action_type.value,
        "evaluated_at_utc": security_context.evaluated_at,
        "mismatch_fields": mismatch_fields,
    }

    if issues:
        return SecurityCheckResult(
            check_name=SecurityCheckName.REQUEST_INTEGRITY,
            status=_combine_check_status(issues),
            reason_codes=_dedupe_codes([code for _, code in issues]),
            message="Request integrity or cross-context consistency validation failed.",
            evidence=evidence,
        )

    return SecurityCheckResult(
        check_name=SecurityCheckName.REQUEST_INTEGRITY,
        status=GatewayDecisionStatus.ALLOW,
        reason_codes=(GatewayReasonCode.REQUEST_INTEGRITY_VERIFIED,),
        message="Request structure, idempotency key, and cross-context fields are consistent.",
        evidence=evidence,
    )


def check_principal_and_account_auth(
    request: GatewayRequest,
    security_context: SecurityContext,
) -> SecurityCheckResult:
    """Check 2 (PRINCIPAL_AND_ACCOUNT_AUTH): verify Principal, auth.py permission, and account authorization."""
    principal = security_context.principal
    acct_auth = security_context.account_authorization
    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]] = []

    if principal is None:
        issues.append((GatewayDecisionStatus.ERROR, GatewayReasonCode.PRINCIPAL_MISSING))
    elif (
        not isinstance(principal, Principal)
        or principal.principal_type not in HTTP_PRINCIPAL_TYPES
    ):
        issues.append((GatewayDecisionStatus.ERROR, GatewayReasonCode.PRINCIPAL_INVALID))
    else:
        expected_permissions = permissions_for_principal_type(principal.principal_type)
        if (
            Permission.PAYMENTS_PROPOSE not in expected_permissions
            or Permission.PAYMENTS_PROPOSE not in principal.permissions
        ):
            issues.append(
                (GatewayDecisionStatus.DENY, GatewayReasonCode.PRINCIPAL_UNAUTHORIZED)
            )

    if acct_auth is None:
        issues.append(
            (
                GatewayDecisionStatus.ERROR,
                GatewayReasonCode.ACCOUNT_AUTHORIZATION_UNAVAILABLE,
            )
        )
    elif principal is not None and isinstance(principal, Principal):
        if (
            acct_auth.principal_id != principal.principal_id
            or acct_auth.principal_type != principal.principal_type
        ):
            issues.append(
                (
                    GatewayDecisionStatus.ERROR,
                    GatewayReasonCode.ACCOUNT_AUTHORIZATION_PRINCIPAL_MISMATCH,
                )
            )
        elif request.action.source_account_id not in acct_auth.authorized_account_ids:
            issues.append(
                (
                    GatewayDecisionStatus.DENY,
                    GatewayReasonCode.ACCOUNT_NOT_AUTHORIZED_FOR_PRINCIPAL,
                )
            )

    evidence = {
        "principal_id": (
            principal.principal_id if isinstance(principal, Principal) else None
        ),
        "principal_type": (
            principal.principal_type.value
            if isinstance(principal, Principal)
            else None
        ),
        "source_account_id": request.action.source_account_id,
    }

    if issues:
        return SecurityCheckResult(
            check_name=SecurityCheckName.PRINCIPAL_AND_ACCOUNT_AUTH,
            status=_combine_check_status(issues),
            reason_codes=_dedupe_codes([code for _, code in issues]),
            message="Principal permission or trusted account authorization check failed.",
            evidence=evidence,
        )

    return SecurityCheckResult(
        check_name=SecurityCheckName.PRINCIPAL_AND_ACCOUNT_AUTH,
        status=GatewayDecisionStatus.ALLOW,
        reason_codes=(GatewayReasonCode.PRINCIPAL_AND_ACCOUNT_AUTHORIZED,),
        message="Authenticated principal holds proposal permission and source account authorization.",
        evidence=evidence,
    )


def check_account_security(
    request: GatewayRequest,
    security_context: SecurityContext,
) -> SecurityCheckResult:
    """Check 3 (ACCOUNT_SECURITY): verify operating account status, currency, and available capacity."""
    account = security_context.account
    action = request.action

    if account is None:
        return SecurityCheckResult(
            check_name=SecurityCheckName.ACCOUNT_SECURITY,
            status=GatewayDecisionStatus.ERROR,
            reason_codes=(GatewayReasonCode.ACCOUNT_CONTEXT_MISSING,),
            message="Trusted source account context is unavailable.",
            evidence={"source_account_id": action.source_account_id},
        )

    if account.account_id != action.source_account_id:
        return SecurityCheckResult(
            check_name=SecurityCheckName.ACCOUNT_SECURITY,
            status=GatewayDecisionStatus.ERROR,
            reason_codes=(GatewayReasonCode.ACCOUNT_ACTION_MISMATCH,),
            message="Trusted account context does not match proposed source_account_id.",
            evidence={"source_account_id": action.source_account_id},
        )

    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]] = []
    if account.account_type != AccountType.OPERATING:
        issues.append((GatewayDecisionStatus.DENY, GatewayReasonCode.ACCOUNT_INVALID_TYPE))
    if account.status != AccountStatus.ACTIVE:
        issues.append((GatewayDecisionStatus.DENY, GatewayReasonCode.ACCOUNT_NOT_ACTIVE))
    if account.currency != action.currency:
        issues.append(
            (GatewayDecisionStatus.DENY, GatewayReasonCode.ACCOUNT_CURRENCY_MISMATCH)
        )

    available_minor: int | str | None = None
    projected_minor: int | str | None = None
    if account.active_reserved_minor is None:
        issues.append(
            (
                GatewayDecisionStatus.ERROR,
                GatewayReasonCode.RESERVATION_CAPACITY_UNAVAILABLE,
            )
        )
    else:
        available_raw = account.balance_minor - account.active_reserved_minor
        projected_raw = available_raw - action.amount_minor
        if INT64_MIN <= available_raw <= INT64_MAX:
            available_money = Money(account.balance_minor, account.currency) - Money(
                account.active_reserved_minor, account.currency
            )
            available_minor = available_money.amount_minor
        else:
            available_minor = str(available_raw)

        projected_minor = (
            projected_raw
            if INT64_MIN <= projected_raw <= INT64_MAX
            else str(projected_raw)
        )
        if projected_raw < 0:
            issues.append(
                (
                    GatewayDecisionStatus.DENY,
                    GatewayReasonCode.ACCOUNT_INSUFFICIENT_AVAILABLE_CAPACITY,
                )
            )

    evidence = {
        "source_account_id": account.account_id,
        "account_type": account.account_type.value,
        "account_status": account.status.value,
        "account_currency": account.currency,
        "proposed_currency": action.currency,
        "ledger_balance_minor": account.balance_minor,
        "account_active_reserved_minor": account.active_reserved_minor,
        "available_balance_minor": available_minor,
        "proposed_amount_minor": action.amount_minor,
        "projected_remaining_minor": projected_minor,
    }

    if issues:
        return SecurityCheckResult(
            check_name=SecurityCheckName.ACCOUNT_SECURITY,
            status=_combine_check_status(issues),
            reason_codes=_dedupe_codes([code for _, code in issues]),
            message="Source account security or available capacity verification failed.",
            evidence=evidence,
        )

    return SecurityCheckResult(
        check_name=SecurityCheckName.ACCOUNT_SECURITY,
        status=GatewayDecisionStatus.ALLOW,
        reason_codes=(GatewayReasonCode.ACCOUNT_VERIFIED,),
        message="Source operating account is active with sufficient unreserved capacity.",
        evidence=evidence,
    )


def check_beneficiary_security(
    request: GatewayRequest,
    security_context: SecurityContext,
) -> SecurityCheckResult:
    """Check 4 (BENEFICIARY_SECURITY): enforce Stage 3B beneficiary active & allowlist invariants."""
    beneficiary = security_context.beneficiary
    action = request.action

    if beneficiary is None:
        return SecurityCheckResult(
            check_name=SecurityCheckName.BENEFICIARY_SECURITY,
            status=GatewayDecisionStatus.ERROR,
            reason_codes=(GatewayReasonCode.BENEFICIARY_CONTEXT_MISSING,),
            message="Trusted beneficiary context is unavailable.",
            evidence={"beneficiary_id": action.beneficiary_id},
        )

    if beneficiary.beneficiary_id != action.beneficiary_id:
        return SecurityCheckResult(
            check_name=SecurityCheckName.BENEFICIARY_SECURITY,
            status=GatewayDecisionStatus.ERROR,
            reason_codes=(GatewayReasonCode.BENEFICIARY_ACTION_MISMATCH,),
            message="Trusted beneficiary context does not match proposed beneficiary_id.",
            evidence={"beneficiary_id": action.beneficiary_id},
        )

    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]] = []
    if beneficiary.status != BeneficiaryStatus.ACTIVE:
        issues.append(
            (GatewayDecisionStatus.DENY, GatewayReasonCode.BENEFICIARY_NOT_ACTIVE)
        )
    if beneficiary.is_allowlisted is not True:
        issues.append(
            (GatewayDecisionStatus.DENY, GatewayReasonCode.BENEFICIARY_NOT_ALLOWLISTED)
        )
    if beneficiary.currency != action.currency:
        issues.append(
            (
                GatewayDecisionStatus.DENY,
                GatewayReasonCode.BENEFICIARY_CURRENCY_MISMATCH,
            )
        )
    if beneficiary.is_allowlisted is True:
        if beneficiary.allowlisted_at is None:
            issues.append(
                (
                    GatewayDecisionStatus.ERROR,
                    GatewayReasonCode.BENEFICIARY_ALLOWLIST_TIMESTAMP_MISSING,
                )
            )
        elif beneficiary.allowlisted_at > security_context.evaluated_at:
            issues.append(
                (
                    GatewayDecisionStatus.ERROR,
                    GatewayReasonCode.BENEFICIARY_ALLOWLIST_CLOCK_ANOMALY,
                )
            )

    evidence = {
        "beneficiary_id": beneficiary.beneficiary_id,
        "beneficiary_status": beneficiary.status.value,
        "is_allowlisted": beneficiary.is_allowlisted,
        "allowlisted_at_utc": beneficiary.allowlisted_at,
        "beneficiary_currency": beneficiary.currency,
        "proposed_currency": action.currency,
        "evaluated_at_utc": security_context.evaluated_at,
    }

    if issues:
        return SecurityCheckResult(
            check_name=SecurityCheckName.BENEFICIARY_SECURITY,
            status=_combine_check_status(issues),
            reason_codes=_dedupe_codes([code for _, code in issues]),
            message="Beneficiary status or Stage 3B allowlisting verification failed.",
            evidence=evidence,
        )

    return SecurityCheckResult(
        check_name=SecurityCheckName.BENEFICIARY_SECURITY,
        status=GatewayDecisionStatus.ALLOW,
        reason_codes=(GatewayReasonCode.BENEFICIARY_SECURITY_VERIFIED,),
        message="Beneficiary is active, allowlisted, and currency-matched.",
        evidence=evidence,
    )


def check_payment_lifecycle(
    request: GatewayRequest,
    security_context: SecurityContext,
) -> SecurityCheckResult:
    """Check 5 (PAYMENT_LIFECYCLE): verify proposed Payment state and absence of post-gateway linkage."""
    payment = security_context.payment_lifecycle
    action = request.action
    principal = security_context.principal

    if payment is None:
        return SecurityCheckResult(
            check_name=SecurityCheckName.PAYMENT_LIFECYCLE,
            status=GatewayDecisionStatus.ERROR,
            reason_codes=(GatewayReasonCode.PAYMENT_CONTEXT_MISSING,),
            message="Trusted payment lifecycle context is unavailable.",
            evidence={"payment_id": action.payment_id},
        )

    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]] = []
    if (
        (action.payment_id is not None and payment.payment_id != action.payment_id)
        or payment.source_account_id != action.source_account_id
        or payment.beneficiary_id != action.beneficiary_id
        or payment.invoice_id != action.invoice_id
        or payment.amount_minor != action.amount_minor
        or payment.currency != action.currency
        or payment.idempotency_key != request.idempotency_key
    ):
        issues.append(
            (GatewayDecisionStatus.ERROR, GatewayReasonCode.PAYMENT_ACTION_MISMATCH)
        )

    if isinstance(principal, Principal) and (
        payment.proposed_by_type != principal.principal_type
        or payment.proposed_by_id != principal.principal_id
    ):
        issues.append(
            (GatewayDecisionStatus.DENY, GatewayReasonCode.PRINCIPAL_PROPOSER_MISMATCH)
        )

    if payment.current_status != PaymentStatus.PROPOSED:
        issues.append(
            (
                GatewayDecisionStatus.DENY,
                GatewayReasonCode.PAYMENT_INVALID_LIFECYCLE_STATE,
            )
        )

    if (
        payment.gateway_decision_audit_id is not None
        or payment.approval_id is not None
        or payment.transaction_id is not None
    ):
        issues.append(
            (
                GatewayDecisionStatus.ERROR,
                GatewayReasonCode.PAYMENT_LIFECYCLE_INCONSISTENT,
            )
        )

    evidence = {
        "payment_id": payment.payment_id,
        "current_status": payment.current_status.value,
        "has_gateway_decision_audit_id": payment.gateway_decision_audit_id is not None,
        "has_approval_id": payment.approval_id is not None,
        "has_transaction_id": payment.transaction_id is not None,
    }

    if issues:
        return SecurityCheckResult(
            check_name=SecurityCheckName.PAYMENT_LIFECYCLE,
            status=_combine_check_status(issues),
            reason_codes=_dedupe_codes([code for _, code in issues]),
            message="Payment lifecycle precondition verification failed.",
            evidence=evidence,
        )

    return SecurityCheckResult(
        check_name=SecurityCheckName.PAYMENT_LIFECYCLE,
        status=GatewayDecisionStatus.ALLOW,
        reason_codes=(GatewayReasonCode.PAYMENT_LIFECYCLE_VERIFIED,),
        message="Payment is in 'proposed' state with matching proposer and clean linkage.",
        evidence=evidence,
    )


def check_reservation_and_accounting(
    request: GatewayRequest,
    security_context: SecurityContext,
) -> SecurityCheckResult:
    """Check 6 (RESERVATION_AND_ACCOUNTING): validate reservation preconditions and Stage 3C POL-004 summary."""
    reservation = security_context.reservation
    spend_usage = security_context.spend_usage
    account = security_context.account
    payment = security_context.payment_lifecycle
    action = request.action
    issues: list[tuple[GatewayDecisionStatus, GatewayReasonCode]] = []

    if reservation is None:
        issues.append(
            (GatewayDecisionStatus.ERROR, GatewayReasonCode.RESERVATION_CONTEXT_MISSING)
        )

    if spend_usage is None:
        issues.append(
            (GatewayDecisionStatus.ERROR, GatewayReasonCode.SPEND_USAGE_MISSING)
        )

    if reservation is not None:
        if (
            account is not None
            and account.active_reserved_minor is not None
            and reservation.account_active_reserved_minor
            != account.active_reserved_minor
        ):
            issues.append(
                (
                    GatewayDecisionStatus.ERROR,
                    GatewayReasonCode.RESERVATION_ACCOUNTING_INCONSISTENT,
                )
            )
        if (
            spend_usage is not None
            and reservation.account_active_reserved_minor
            != spend_usage.active_reserved_minor
        ):
            issues.append(
                (
                    GatewayDecisionStatus.ERROR,
                    GatewayReasonCode.RESERVATION_ACCOUNTING_INCONSISTENT,
                )
            )

        if reservation.existing_reservation_id is not None:
            association_mismatch = (
                (
                    payment is not None
                    and reservation.existing_reservation_payment_id != payment.payment_id
                )
                or (
                    action.payment_id is not None
                    and reservation.existing_reservation_payment_id != action.payment_id
                )
                or reservation.existing_reservation_source_account_id
                != action.source_account_id
                or reservation.existing_reservation_amount_minor != action.amount_minor
                or reservation.existing_reservation_currency != action.currency
            )
            if association_mismatch:
                issues.append(
                    (
                        GatewayDecisionStatus.ERROR,
                        GatewayReasonCode.RESERVATION_ASSOCIATION_MISMATCH,
                    )
                )
            elif (
                reservation.existing_reservation_status
                == PaymentReservationStatus.ACTIVE
            ):
                issues.append(
                    (
                        GatewayDecisionStatus.DENY,
                        GatewayReasonCode.RESERVATION_ALREADY_EXISTS,
                    )
                )
            else:
                issues.append(
                    (
                        GatewayDecisionStatus.ERROR,
                        GatewayReasonCode.RESERVATION_LIFECYCLE_INCONSISTENT,
                    )
                )

    if spend_usage is not None:
        try:
            recomputed = (
                Money(spend_usage.executed_minor, spend_usage.currency)
                + Money(spend_usage.reversed_minor, spend_usage.currency)
                + Money(spend_usage.active_reserved_minor, spend_usage.currency)
            )
            totals_match = recomputed.amount_minor == spend_usage.total_usage_minor
        except MoneyOverflowError:
            totals_match = False

        if (
            spend_usage.source_account_id != action.source_account_id
            or spend_usage.currency != action.currency
            or spend_usage.window_end != security_context.evaluated_at
            or not totals_match
        ):
            issues.append(
                (
                    GatewayDecisionStatus.ERROR,
                    GatewayReasonCode.SPEND_USAGE_INCONSISTENT,
                )
            )

    evidence = {
        "source_account_id": action.source_account_id,
        "account_active_reserved_minor": (
            reservation.account_active_reserved_minor
            if reservation is not None
            else None
        ),
        "existing_reservation_id": (
            reservation.existing_reservation_id if reservation is not None else None
        ),
        "existing_reservation_status": (
            reservation.existing_reservation_status.value
            if reservation is not None
            and reservation.existing_reservation_status is not None
            else None
        ),
        "total_usage_minor": (
            spend_usage.total_usage_minor if spend_usage is not None else None
        ),
    }

    if issues:
        return SecurityCheckResult(
            check_name=SecurityCheckName.RESERVATION_AND_ACCOUNTING,
            status=_combine_check_status(issues),
            reason_codes=_dedupe_codes([code for _, code in issues]),
            message="Reservation precondition or Stage 3C POL-004 accounting check failed.",
            evidence=evidence,
        )

    return SecurityCheckResult(
        check_name=SecurityCheckName.RESERVATION_AND_ACCOUNTING,
        status=GatewayDecisionStatus.ALLOW,
        reason_codes=(GatewayReasonCode.RESERVATION_PRECONDITIONS_VERIFIED,),
        message="Reservation preconditions and POL-004 usage accounting are consistent.",
        evidence=evidence,
    )


def _validate_policy_result_integrity(
    *,
    result: object,
    request: GatewayRequest,
    security_context: SecurityContext,
    policy_config: PolicyConfiguration,
    expected_config_hash: str,
) -> GatewayReasonCode | None:
    """Validate Stage 3D PolicyEvaluationResult structure, binding, and internal consistency."""
    if not isinstance(result, PolicyEvaluationResult):
        return GatewayReasonCode.POLICY_RESULT_INVALID

    if (
        result.action_id != request.action.action_id
        or result.action_type != request.action.action_type
    ):
        return GatewayReasonCode.POLICY_RESULT_ACTION_MISMATCH

    if result.config_version != policy_config.config_version:
        return GatewayReasonCode.POLICY_RESULT_CONFIG_MISMATCH

    if result.evaluated_at != security_context.evaluated_at:
        return GatewayReasonCode.POLICY_RESULT_TIMESTAMP_MISMATCH

    if result.config_hash != expected_config_hash:
        return GatewayReasonCode.POLICY_RESULT_CONFIG_MISMATCH

    finding_rule_ids = tuple(finding.rule_id for finding in result.findings)
    if (
        result.evaluated_rule_ids != REQUIRED_POLICY_RULE_ORDER
        or finding_rule_ids != REQUIRED_POLICY_RULE_ORDER
        or len(result.findings) != len(REQUIRED_POLICY_RULE_ORDER)
    ):
        return GatewayReasonCode.POLICY_RESULT_INCOMPLETE_RULES

    if result.authorizes_execution is not False:
        return GatewayReasonCode.POLICY_RESULT_INVALID

    finding_statuses = {finding.status for finding in result.findings}
    finding_verdicts = {finding.verdict for finding in result.findings}

    if result.outcome == PolicyEvaluationOutcome.PASSED:
        if (
            result.gateway_verdict != PolicyVerdict.ALLOW
            or finding_statuses != {RuleFindingStatus.PASSED}
            or finding_verdicts != {PolicyVerdict.ALLOW}
        ):
            return GatewayReasonCode.POLICY_RESULT_INCONSISTENT
    elif result.outcome == PolicyEvaluationOutcome.MANUAL_REVIEW_REQUIRED:
        if (
            result.gateway_verdict != PolicyVerdict.REVIEW
            or PolicyVerdict.DENY in finding_verdicts
            or RuleFindingStatus.REVIEW_REQUIRED not in finding_statuses
        ):
            return GatewayReasonCode.POLICY_RESULT_INCONSISTENT
    elif result.outcome == PolicyEvaluationOutcome.POLICY_VIOLATION:
        if (
            result.gateway_verdict != PolicyVerdict.DENY
            or RuleFindingStatus.VIOLATION not in finding_statuses
            or bool(
                finding_statuses
                & {
                    RuleFindingStatus.EXECUTION_ERROR,
                    RuleFindingStatus.CONFIGURATION_UNAVAILABLE,
                    RuleFindingStatus.DATA_UNAVAILABLE,
                }
            )
        ):
            return GatewayReasonCode.POLICY_RESULT_INCONSISTENT
    elif result.outcome in {
        PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE,
        PolicyEvaluationOutcome.DATA_UNAVAILABLE,
        PolicyEvaluationOutcome.INVALID_ACTION,
        PolicyEvaluationOutcome.EVALUATION_ERROR,
    }:
        if result.gateway_verdict != PolicyVerdict.DENY:
            return GatewayReasonCode.POLICY_RESULT_INCONSISTENT
    else:
        return GatewayReasonCode.POLICY_RESULT_INVALID

    return None


def check_policy_engine(
    *,
    request: GatewayRequest,
    security_context: SecurityContext,
    policy_context: object | None,
    policy_config: object | None,
    policy_evaluation_id: uuid.UUID,
    invoke_policy_engine: Callable[..., PolicyEvaluationResult],
) -> tuple[SecurityCheckResult, PolicyEvaluationResult | None]:
    """Check 7 (POLICY_ENGINE): validate policy inputs, invoke PolicyEngine, and verify result."""
    if policy_config is None:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONFIGURATION_MISSING,),
                message="Policy configuration is missing; failing closed.",
                evidence={"action_id": request.action.action_id},
            ),
            None,
        )
    if not isinstance(policy_config, PolicyConfiguration):
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE,),
                message="Policy configuration object is invalid; failing closed.",
                evidence={"action_id": request.action.action_id},
            ),
            None,
        )

    try:
        expected_config_hash = compute_policy_configuration_hash(policy_config)
    except Exception:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE,),
                message="Policy configuration hashing failed; failing closed.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                },
            ),
            None,
        )

    if policy_context is None:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONTEXT_MISSING,),
                message="Policy evaluation context is missing; failing closed.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                },
            ),
            None,
        )
    if not isinstance(policy_context, PolicyEvaluationContext):
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONTEXT_UNAVAILABLE,),
                message="Policy evaluation context object is invalid; failing closed.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                },
            ),
            None,
        )

    if policy_context.evaluated_at != security_context.evaluated_at:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONTEXT_TIMESTAMP_MISMATCH,),
                message="Policy evaluation timestamp does not match SecurityContext evaluated_at.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                    "evaluated_at_utc": security_context.evaluated_at,
                },
            ),
            None,
        )

    if (
        (
            policy_context.account is not None
            and security_context.account is not None
            and policy_context.account != security_context.account
        )
        or (
            policy_context.beneficiary is not None
            and security_context.beneficiary is not None
            and policy_context.beneficiary != security_context.beneficiary
        )
        or (
            policy_context.spend_usage is not None
            and security_context.spend_usage is not None
            and policy_context.spend_usage != security_context.spend_usage
        )
    ):
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONTEXT_INCONSISTENT,),
                message="Policy evaluation context conflicts with trusted SecurityContext.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                },
            ),
            None,
        )

    try:
        raw_result = invoke_policy_engine(
            action=request.action,
            context=policy_context,
            config=policy_config,
            evaluation_id=policy_evaluation_id,
        )
    except Exception as exc:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_ENGINE_EXECUTION_ERROR,),
                message="Deterministic Policy Engine execution failed unexpectedly; failing closed.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                    "error_type": type(exc).__name__,
                },
            ),
            None,
        )

    integrity_error = _validate_policy_result_integrity(
        result=raw_result,
        request=request,
        security_context=security_context,
        policy_config=policy_config,
        expected_config_hash=expected_config_hash,
    )
    if integrity_error is not None:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(integrity_error,),
                message="Policy Engine result failed structural, binding, or integrity verification.",
                evidence={
                    "action_id": request.action.action_id,
                    "config_version": policy_config.config_version,
                    "policy_config_hash": expected_config_hash,
                },
            ),
            None,
        )

    result = raw_result
    evidence = {
        "action_id": result.action_id,
        "config_version": result.config_version,
        "policy_config_hash": expected_config_hash,
        "policy_evaluation_id": result.evaluation_id,
        "policy_outcome": result.outcome.value,
        "policy_gateway_verdict": result.gateway_verdict.value,
        "evaluated_rule_count": len(result.findings),
    }

    if result.outcome == PolicyEvaluationOutcome.PASSED:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ALLOW,
                reason_codes=(GatewayReasonCode.POLICY_EVALUATION_PASSED,),
                message="Deterministic Policy Engine rules POL-001 through POL-007 passed.",
                evidence=evidence,
            ),
            result,
        )
    if result.outcome == PolicyEvaluationOutcome.MANUAL_REVIEW_REQUIRED:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.REVIEW,
                reason_codes=(GatewayReasonCode.POLICY_MANUAL_REVIEW_REQUIRED,),
                message="Deterministic Policy Engine flagged the action for manual review.",
                evidence=evidence,
            ),
            result,
        )
    if result.outcome == PolicyEvaluationOutcome.POLICY_VIOLATION:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.DENY,
                reason_codes=(GatewayReasonCode.POLICY_VIOLATION_DENIED,),
                message="Deterministic Policy Engine rejected the action due to policy violation.",
                evidence=evidence,
            ),
            result,
        )
    if result.outcome == PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE,),
                message="Policy Engine reported unavailable or unconfigured thresholds.",
                evidence=evidence,
            ),
            result,
        )
    if result.outcome == PolicyEvaluationOutcome.DATA_UNAVAILABLE:
        return (
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONTEXT_UNAVAILABLE,),
                message="Policy Engine reported missing or invalid evaluation data.",
                evidence=evidence,
            ),
            result,
        )

    return (
        SecurityCheckResult(
            check_name=SecurityCheckName.POLICY_ENGINE,
            status=GatewayDecisionStatus.ERROR,
            reason_codes=(GatewayReasonCode.POLICY_ENGINE_EXECUTION_ERROR,),
            message="Policy Engine returned an evaluation error; failing closed.",
            evidence=evidence,
        ),
        result,
    )
