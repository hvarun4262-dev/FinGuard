"""Unit tests for Stage 3E SecurityGateway orchestration, precedence, determinism, and boundaries."""

import ast
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import uuid

from pydantic import ValidationError
import pytest

from app.auth import Principal, PrincipalType
from app.models.enums import (
    AccountStatus,
    AccountType,
    AuditOutcome,
    BeneficiaryStatus,
    InvoiceStatus,
    PaymentStatus,
)
from app.policy import (
    REQUIRED_POLICY_RULE_ORDER,
    AccountContext,
    BeneficiaryContext,
    DuplicateContext,
    InvoiceContext,
    PolicyActionType,
    PolicyConfiguration,
    PolicyEvaluationContext,
    PolicyEvaluationOutcome,
    PolicyEvaluationResult,
    PolicyReasonCode,
    PolicyRuleFinding,
    PolicyRuleId,
    PolicyVerdict,
    ProposedFinancialAction,
    RuleFindingStatus,
    SpendUsageContext,
    VelocityContext,
    compute_policy_configuration_hash,
)
from app.security import (
    REQUIRED_SECURITY_CHECK_ORDER,
    AccountAuthorizationContext,
    GatewayDecisionStatus,
    GatewayReasonCode,
    GatewayRequest,
    PaymentLifecycleContext,
    ReservationContext,
    ReservationDirective,
    SecurityContext,
    SecurityDecision,
    SecurityGateway,
)
from app.security.decisions import sanitize_check_evidence

SECURITY_PACKAGE_DIR = Path(__file__).resolve().parents[2] / "app" / "security"


def _build_valid_gateway_inputs() -> (
    tuple[
        GatewayRequest,
        SecurityContext,
        PolicyEvaluationContext,
        PolicyConfiguration,
    ]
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
        idempotency_key="idem-gateway-001",
        source_account_id=account_id,
        beneficiary_id=beneficiary_id,
        invoice_id=invoice_id,
        amount_minor=1_500_000,
        currency="INR",
        proposed_at=now,
    )
    request = GatewayRequest(
        request_id=uuid.uuid4(),
        idempotency_key="idem-gateway-001",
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
        active_reserved_minor=0,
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
        executed_minor=0,
        reversed_minor=0,
        active_reserved_minor=0,
        total_usage_minor=0,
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
            idempotency_key="idem-gateway-001",
            source_account_id=account_id,
            beneficiary_id=beneficiary_id,
            invoice_id=invoice_id,
            amount_minor=1_500_000,
            currency="INR",
            proposed_by_type=PrincipalType.AGENT_SERVICE,
            proposed_by_id="agent-langgraph-1",
        ),
        reservation=ReservationContext(account_active_reserved_minor=0),
        spend_usage=spend_usage,
        correlation_id="corr-gw-001",
    )
    pol_ctx = PolicyEvaluationContext(
        evaluated_at=now,
        account=account,
        beneficiary=beneficiary,
        invoice=InvoiceContext(
            invoice_id=invoice_id,
            invoice_number="INV-GW-001",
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
    pol_cfg = PolicyConfiguration(
        config_version="2026.12.19-gw-v1",
        currency="INR",
        overdue_invoice_verdict=PolicyVerdict.REVIEW,
        beneficiary_cooling_off_seconds=86_400,
        cooling_off_violation_verdict=PolicyVerdict.DENY,
        single_payment_limit_minor=10_000_000,
        single_payment_review_enabled=True,
        single_payment_review_threshold_minor=5_000_000,
        period_spend_limit_minor=20_000_000,
        spend_window_seconds=86_400,
        min_account_balance_minor=1_000_000,
        velocity_max_count=5,
        velocity_window_seconds=3_600,
        velocity_violation_verdict=PolicyVerdict.DENY,
        cross_invoice_duplicate_check_enabled=True,
        duplicate_heuristic_window_seconds=86_400,
    )
    return request, sec_ctx, pol_ctx, pol_cfg


def _make_passing_findings() -> tuple[PolicyRuleFinding, ...]:
    codes = {
        PolicyRuleId.POL_001: PolicyReasonCode.INVOICE_BOUND,
        PolicyRuleId.POL_002: PolicyReasonCode.BENEFICIARY_VERIFIED,
        PolicyRuleId.POL_003: PolicyReasonCode.BENEFICIARY_COOLING_OFF_SATISFIED,
        PolicyRuleId.POL_004: PolicyReasonCode.SPEND_LIMIT_WITHIN_BOUNDS,
        PolicyRuleId.POL_005: PolicyReasonCode.BALANCE_SUFFICIENT,
        PolicyRuleId.POL_006: PolicyReasonCode.VELOCITY_WITHIN_LIMIT,
        PolicyRuleId.POL_007: PolicyReasonCode.NO_DUPLICATE_DETECTED,
    }
    return tuple(
        PolicyRuleFinding(
            rule_id=rule_id,
            rule_name=rule_id.value,
            status=RuleFindingStatus.PASSED,
            verdict=PolicyVerdict.ALLOW,
            reason_code=codes[rule_id],
            message="Passed",
        )
        for rule_id in REQUIRED_POLICY_RULE_ORDER
    )


class _StubPolicyEngine:
    """Configurable test double matching PolicyEngineProtocol."""

    def __init__(self, fn: Any) -> None:
        self._fn = fn
        self.calls: int = 0

    def evaluate(
        self,
        *,
        action: Any,
        context: Any,
        config: Any,
        evaluation_id: uuid.UUID | None = None,
    ) -> Any:
        self.calls += 1
        return self._fn(
            action=action,
            context=context,
            config=config,
            evaluation_id=evaluation_id,
        )


# ---------------------------------------------------------------------------
# Core decision statuses & reservation directives
# ---------------------------------------------------------------------------


def test_gateway_allow_review_deny_and_error_outcomes() -> None:
    """Verifies ALLOW, REVIEW, DENY, and ERROR statuses, directives, and audit outcomes."""
    gateway = SecurityGateway()
    request, sec_ctx, pol_ctx, pol_cfg = _build_valid_gateway_inputs()

    # 1. Normal ALLOW -> CREATE_ACTIVE_HOLD, ALLOWED, authorizes_execution=False
    allow_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert allow_dec.status == GatewayDecisionStatus.ALLOW
    assert allow_dec.recommended_audit_outcome == AuditOutcome.ALLOWED
    assert allow_dec.reservation_directive == ReservationDirective.CREATE_ACTIVE_HOLD
    assert allow_dec.authorizes_execution is False
    assert tuple(c.check_name for c in allow_dec.checks) == REQUIRED_SECURITY_CHECK_ORDER
    assert PolicyReasonCode.INVOICE_BOUND in allow_dec.policy_reason_codes
    assert allow_dec.deny_reason_codes == ()

    # 2. REVIEW (overdue open invoice) -> ReservationDirective.CREATE_ACTIVE_HOLD (ADR 0008), AuditOutcome.INFO
    assert pol_ctx.invoice is not None
    review_pol_ctx = pol_ctx.model_copy(
        update={
            "invoice": pol_ctx.invoice.model_copy(
                update={"due_date": sec_ctx.evaluated_at.date() - timedelta(days=1)}
            )
        }
    )
    review_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=review_pol_ctx,
        policy_config=pol_cfg,
    )
    assert review_dec.status == GatewayDecisionStatus.REVIEW
    assert review_dec.recommended_audit_outcome == AuditOutcome.INFO
    assert review_dec.reservation_directive == ReservationDirective.CREATE_ACTIVE_HOLD
    assert review_dec.authorizes_execution is False
    assert PolicyReasonCode.INVOICE_OVERDUE_REVIEW in review_dec.policy_reason_codes

    # 3. DENY (policy violation: wrong amount on invoice) -> NONE, AuditOutcome.DENIED
    deny_pol_ctx = pol_ctx.model_copy(
        update={
            "invoice": pol_ctx.invoice.model_copy(
                update={"amount_minor": request.action.amount_minor + 100}
            )
        }
    )
    deny_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=deny_pol_ctx,
        policy_config=pol_cfg,
    )
    assert deny_dec.status == GatewayDecisionStatus.DENY
    assert deny_dec.recommended_audit_outcome == AuditOutcome.DENIED
    assert deny_dec.reservation_directive == ReservationDirective.NONE
    assert GatewayReasonCode.POLICY_VIOLATION_DENIED in deny_dec.deny_reason_codes
    assert PolicyReasonCode.INVOICE_AMOUNT_MISMATCH in deny_dec.policy_reason_codes

    # 4. Policy configuration unavailable (unconfigured U2-U9) -> ERROR, NONE, AuditOutcome.ERROR
    unconfigured = PolicyConfiguration(config_version="unconfigured-v1")
    cfg_err_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=unconfigured,
    )
    assert cfg_err_dec.status == GatewayDecisionStatus.ERROR
    assert cfg_err_dec.recommended_audit_outcome == AuditOutcome.ERROR
    assert cfg_err_dec.reservation_directive == ReservationDirective.NONE
    assert (
        GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE
        in cfg_err_dec.reason_codes
    )

    # 5. Policy data unavailable (missing invoice in policy_context) -> ERROR
    data_err_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx.model_copy(update={"invoice": None}),
        policy_config=pol_cfg,
    )
    assert data_err_dec.status == GatewayDecisionStatus.ERROR
    assert data_err_dec.recommended_audit_outcome == AuditOutcome.ERROR
    assert data_err_dec.reservation_directive == ReservationDirective.NONE
    assert GatewayReasonCode.POLICY_CONTEXT_UNAVAILABLE in data_err_dec.reason_codes


# ---------------------------------------------------------------------------
# Policy Engine fault injection & result integrity validation
# ---------------------------------------------------------------------------


def test_malformed_mismatched_and_failing_policy_engine_fail_closed() -> None:
    """Any Policy Engine exception or tampered/mismatched result fails closed to ERROR."""
    request, sec_ctx, pol_ctx, pol_cfg = _build_valid_gateway_inputs()
    findings = _make_passing_findings()

    def _base_valid_result(**overrides: Any) -> PolicyEvaluationResult:
        kwargs: dict[str, Any] = {
            "evaluation_id": uuid.uuid4(),
            "action_id": request.action.action_id,
            "action_type": request.action.action_type,
            "config_version": pol_cfg.config_version,
            "config_hash": compute_policy_configuration_hash(pol_cfg),
            "evaluated_at": sec_ctx.evaluated_at,
            "evaluated_rule_ids": REQUIRED_POLICY_RULE_ORDER,
            "outcome": PolicyEvaluationOutcome.PASSED,
            "gateway_verdict": PolicyVerdict.ALLOW,
            "findings": findings,
            "reason_codes": tuple(f.reason_code for f in findings),
        }
        kwargs.update(overrides)
        return PolicyEvaluationResult(**kwargs)

    # 1. Exception with secret text -> ERROR, secret never leaked
    boom_engine = _StubPolicyEngine(
        lambda **_kw: (_ for _ in ()).throw(
            RuntimeError("postgres://user:top-secret-pw@db/bank")
        )
    )
    boom_dec = SecurityGateway(policy_engine=boom_engine).evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert boom_dec.status == GatewayDecisionStatus.ERROR
    assert boom_dec.reservation_directive == ReservationDirective.NONE
    assert GatewayReasonCode.POLICY_ENGINE_EXECUTION_ERROR in boom_dec.reason_codes
    assert "top-secret-pw" not in str(boom_dec.to_audit_details())

    # 2. Returns None or wrong type
    for bad_return in (None, {"outcome": "passed"}, "allow"):
        stub = _StubPolicyEngine(lambda _ret=bad_return, **_kw: _ret)
        dec = SecurityGateway(policy_engine=stub).evaluate(
            request=request,
            security_context=sec_ctx,
            policy_context=pol_ctx,
            policy_config=pol_cfg,
        )
        assert dec.status == GatewayDecisionStatus.ERROR
        assert GatewayReasonCode.POLICY_RESULT_INVALID in dec.reason_codes

    # 3. Mismatched action_id, action_type, config_version, config_hash, evaluated_at
    mismatch_scenarios = [
        (_base_valid_result(action_id=uuid.uuid4()), GatewayReasonCode.POLICY_RESULT_ACTION_MISMATCH),
        (_base_valid_result(action_type=None), GatewayReasonCode.POLICY_RESULT_ACTION_MISMATCH),
        (_base_valid_result(config_version="different-v2"), GatewayReasonCode.POLICY_RESULT_CONFIG_MISMATCH),
        (_base_valid_result(config_hash="0" * 64), GatewayReasonCode.POLICY_RESULT_CONFIG_MISMATCH),
        (_base_valid_result(config_hash=None), GatewayReasonCode.POLICY_RESULT_CONFIG_MISMATCH),
        (
            _base_valid_result(
                evaluated_at=sec_ctx.evaluated_at - timedelta(seconds=1)
            ),
            GatewayReasonCode.POLICY_RESULT_TIMESTAMP_MISMATCH,
        ),
    ]
    for bad_res, expected_code in mismatch_scenarios:
        stub = _StubPolicyEngine(lambda _r=bad_res, **_kw: _r)
        dec = SecurityGateway(policy_engine=stub).evaluate(
            request=request,
            security_context=sec_ctx,
            policy_context=pol_ctx,
            policy_config=pol_cfg,
        )
        assert dec.status == GatewayDecisionStatus.ERROR
        assert expected_code in dec.reason_codes

    # 4. Incomplete rules (missing POL-007) & duplicate findings
    partial_findings = findings[:6]
    duplicate_findings = findings[:6] + (findings[5],)
    for bad_findings_tuple in (partial_findings, duplicate_findings):
        bad_res = _base_valid_result(
            evaluated_rule_ids=tuple(f.rule_id for f in bad_findings_tuple),
            findings=bad_findings_tuple,
        )
        stub = _StubPolicyEngine(lambda _r=bad_res, **_kw: _r)
        dec = SecurityGateway(policy_engine=stub).evaluate(
            request=request,
            security_context=sec_ctx,
            policy_context=pol_ctx,
            policy_config=pol_cfg,
        )
        assert dec.status == GatewayDecisionStatus.ERROR
        assert GatewayReasonCode.POLICY_RESULT_INCOMPLETE_RULES in dec.reason_codes

    # 5. Spoofed authorizes_execution=True (duck-typed PolicyEvaluationResult lookalike)
    fake_auth_result = SimpleNamespace(
        evaluation_id=uuid.uuid4(),
        action_id=request.action.action_id,
        action_type=request.action.action_type,
        config_version=pol_cfg.config_version,
        evaluated_at=sec_ctx.evaluated_at,
        evaluated_rule_ids=REQUIRED_POLICY_RULE_ORDER,
        outcome=PolicyEvaluationOutcome.PASSED,
        gateway_verdict=PolicyVerdict.ALLOW,
        findings=findings,
        reason_codes=tuple(f.reason_code for f in findings),
        authorizes_execution=True,
    )
    stub_fake = _StubPolicyEngine(lambda **_kw: fake_auth_result)
    dec_fake = SecurityGateway(policy_engine=stub_fake).evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec_fake.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.POLICY_RESULT_INVALID in dec_fake.reason_codes

    # 6. Inconsistent outcome vs verdict (PASSED with DENY)
    inconsistent_res = _base_valid_result(
        outcome=PolicyEvaluationOutcome.PASSED,
        gateway_verdict=PolicyVerdict.DENY,
    )
    stub_incon = _StubPolicyEngine(lambda **_kw: inconsistent_res)
    dec_incon = SecurityGateway(policy_engine=stub_incon).evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec_incon.status == GatewayDecisionStatus.ERROR
    assert GatewayReasonCode.POLICY_RESULT_INCONSISTENT in dec_incon.reason_codes

    # 7. Missing policy_config/policy_context does NOT invoke PolicyEngine
    spy_engine = _StubPolicyEngine(lambda **_kw: _base_valid_result())
    dec_no_cfg = SecurityGateway(policy_engine=spy_engine).evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=None,
    )
    assert spy_engine.calls == 0
    assert dec_no_cfg.status == GatewayDecisionStatus.ERROR
    assert dec_no_cfg.policy_evaluation_id is None
    assert GatewayReasonCode.POLICY_CONFIGURATION_MISSING in dec_no_cfg.reason_codes


# ---------------------------------------------------------------------------
# Decision precedence tests
# ---------------------------------------------------------------------------


def test_decision_precedence_error_gt_deny_gt_review_gt_allow() -> None:
    """Verifies ERROR > DENY > REVIEW > ALLOW and DENY reason preservation under ERROR."""
    gateway = SecurityGateway()
    request, sec_ctx, pol_ctx, pol_cfg = _build_valid_gateway_inputs()
    assert sec_ctx.account_authorization is not None
    assert sec_ctx.beneficiary is not None
    assert pol_ctx.invoice is not None

    # 1. ERROR + DENY -> ERROR, AuditOutcome.ERROR, ReservationDirective.NONE, DENY preserved!
    error_and_deny_ctx = sec_ctx.model_copy(
        update={
            "account_authorization": sec_ctx.account_authorization.model_copy(
                update={"authorized_account_ids": frozenset()}
            )
        }
    )
    dec_err_deny = gateway.evaluate(
        request=request,
        security_context=error_and_deny_ctx,
        policy_context=pol_ctx,
        policy_config=None,  # Missing policy config -> ERROR
    )
    assert dec_err_deny.status == GatewayDecisionStatus.ERROR
    assert dec_err_deny.recommended_audit_outcome == AuditOutcome.ERROR
    assert dec_err_deny.reservation_directive == ReservationDirective.NONE
    assert (
        GatewayReasonCode.ACCOUNT_NOT_AUTHORIZED_FOR_PRINCIPAL
        in dec_err_deny.deny_reason_codes
    )
    assert (
        GatewayReasonCode.POLICY_CONFIGURATION_MISSING in dec_err_deny.reason_codes
    )

    # 2. DENY + REVIEW -> DENY (overdue invoice REVIEW + unallowlisted beneficiary DENY)
    deny_ben = sec_ctx.beneficiary.model_copy(
        update={"is_allowlisted": False, "allowlisted_at": None}
    )
    deny_and_review_sec = sec_ctx.model_copy(update={"beneficiary": deny_ben})
    deny_and_review_pol = pol_ctx.model_copy(
        update={
            "beneficiary": deny_ben,
            "invoice": pol_ctx.invoice.model_copy(
                update={"due_date": sec_ctx.evaluated_at.date() - timedelta(days=1)}
            ),
        }
    )
    dec_deny_review = gateway.evaluate(
        request=request,
        security_context=deny_and_review_sec,
        policy_context=deny_and_review_pol,
        policy_config=pol_cfg,
    )
    assert dec_deny_review.status == GatewayDecisionStatus.DENY
    assert dec_deny_review.recommended_audit_outcome == AuditOutcome.DENIED
    assert dec_deny_review.reservation_directive == ReservationDirective.NONE

    # 3. Security DENY + Policy ALLOW -> DENY (e.g. account not authorized for principal while policy passes)
    unauth_acct_ctx = sec_ctx.model_copy(
        update={
            "account_authorization": sec_ctx.account_authorization.model_copy(
                update={"authorized_account_ids": frozenset()}
            )
        }
    )
    dec_sec_deny = gateway.evaluate(
        request=request,
        security_context=unauth_acct_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec_sec_deny.status == GatewayDecisionStatus.DENY
    assert (
        GatewayReasonCode.ACCOUNT_NOT_AUTHORIZED_FOR_PRINCIPAL
        in dec_sec_deny.deny_reason_codes
    )
    assert GatewayReasonCode.POLICY_EVALUATION_PASSED in dec_sec_deny.reason_codes

    # 4. Missing context + Policy ALLOW (via stub) -> ERROR
    findings = _make_passing_findings()
    passing_stub = _StubPolicyEngine(
        lambda **kw: PolicyEvaluationResult(
            evaluation_id=kw["evaluation_id"] or uuid.uuid4(),
            action_id=request.action.action_id,
            action_type=request.action.action_type,
            config_version=pol_cfg.config_version,
            config_hash=compute_policy_configuration_hash(pol_cfg),
            evaluated_at=sec_ctx.evaluated_at,
            evaluated_rule_ids=REQUIRED_POLICY_RULE_ORDER,
            outcome=PolicyEvaluationOutcome.PASSED,
            gateway_verdict=PolicyVerdict.ALLOW,
            findings=findings,
            reason_codes=tuple(f.reason_code for f in findings),
        )
    )
    dec_missing_ctx = SecurityGateway(policy_engine=passing_stub).evaluate(
        request=request,
        security_context=sec_ctx.model_copy(update={"account_authorization": None}),
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec_missing_ctx.status == GatewayDecisionStatus.ERROR
    assert dec_missing_ctx.reservation_directive == ReservationDirective.NONE

    # 5. Invalid envelope keeps all 7 check groups
    dec_bad_env = gateway.evaluate(
        request=None,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec_bad_env.status == GatewayDecisionStatus.ERROR
    assert tuple(c.check_name for c in dec_bad_env.checks) == REQUIRED_SECURITY_CHECK_ORDER

    # 6. ERROR + REVIEW -> ERROR overrides REVIEW with ReservationDirective.NONE
    overdue_pol_ctx = pol_ctx.model_copy(
        update={
            "invoice": pol_ctx.invoice.model_copy(
                update={"due_date": sec_ctx.evaluated_at.date() - timedelta(days=1)}
            )
        }
    )
    dec_err_review = gateway.evaluate(
        request=request,
        security_context=sec_ctx.model_copy(update={"account_authorization": None}),
        policy_context=overdue_pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec_err_review.status == GatewayDecisionStatus.ERROR
    assert dec_err_review.recommended_audit_outcome == AuditOutcome.ERROR
    assert dec_err_review.reservation_directive == ReservationDirective.NONE
    assert dec_err_review.authorizes_execution is False
    assert dec_err_review.checks[1].status == GatewayDecisionStatus.ERROR
    assert dec_err_review.checks[6].status == GatewayDecisionStatus.REVIEW
    assert PolicyReasonCode.INVOICE_OVERDUE_REVIEW in dec_err_review.policy_reason_codes


# ---------------------------------------------------------------------------
# Determinism, sanitization, and architecture boundary tests
# ---------------------------------------------------------------------------


def test_ten_call_determinism_default_and_factory_modes() -> None:
    """10x evaluations are strictly deterministic in both UUIDv5 and injected factory modes."""
    request, sec_ctx, pol_ctx, pol_cfg = _build_valid_gateway_inputs()

    # Mode A: Default deterministic UUIDv5 mode -> complete SecurityDecision equality
    default_gw = SecurityGateway()
    decisions = [
        default_gw.evaluate(
            request=request,
            security_context=sec_ctx,
            policy_context=pol_ctx,
            policy_config=pol_cfg,
        )
        for _ in range(10)
    ]
    first = decisions[0]
    for subsequent in decisions[1:]:
        assert subsequent == first
        assert subsequent.decision_id == first.decision_id
        assert subsequent.policy_evaluation_id == first.policy_evaluation_id
        assert subsequent.to_audit_details() == first.to_audit_details()

    # Mode B: Injected decision_id_factory -> unique IDs, identical security semantics
    factory_gw = SecurityGateway(decision_id_factory=uuid.uuid4)
    factory_decisions = [
        factory_gw.evaluate(
            request=request,
            security_context=sec_ctx,
            policy_context=pol_ctx,
            policy_config=pol_cfg,
        )
        for _ in range(10)
    ]
    assert len({d.decision_id for d in factory_decisions}) == 10
    assert len({d.policy_evaluation_id for d in factory_decisions}) == 10
    baseline = factory_decisions[0]
    for other in factory_decisions[1:]:
        assert other.status == baseline.status
        assert other.recommended_audit_outcome == baseline.recommended_audit_outcome
        assert other.reservation_directive == baseline.reservation_directive
        assert other.authorizes_execution is False
        assert other.checks[:6] == baseline.checks[:6]
        assert tuple(
            (c.check_name, c.status, c.reason_codes) for c in other.checks
        ) == tuple(
            (c.check_name, c.status, c.reason_codes) for c in baseline.checks
        )
        assert other.checks[6].evidence["policy_evaluation_id"] == str(
            other.policy_evaluation_id
        )
        assert other.reason_codes == baseline.reason_codes
        assert other.deny_reason_codes == baseline.deny_reason_codes
        assert other.policy_reason_codes == baseline.policy_reason_codes


def test_audit_sanitization_and_non_authorizing_invariant() -> None:
    """Audit details allowlist drops arbitrary secrets and SecurityDecision forbids authorizes_execution=True."""
    sanitized = sanitize_check_evidence(
        {
            "source_account_id": uuid.uuid4(),
            "bearer_token": "secret-token",
            "api_key": "AIzaSecretKey",
            "password": "db-password",
            "raw_source_text": "untrusted prompt injection",
            "bank_account_number": "990000000101",
            "raw_exception": "stacktrace",
        }
    )
    assert list(sanitized.keys()) == ["source_account_id"]

    gateway = SecurityGateway()
    request, sec_ctx, pol_ctx, pol_cfg = _build_valid_gateway_inputs()
    dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    with pytest.raises(ValidationError):
        SecurityDecision.model_validate({**dec.model_dump(), "authorizes_execution": True})


def test_gateway_propagates_policy_config_hash_and_fails_closed_on_hash_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SecurityDecision propagates policy_config_hash and fails closed if hashing raises."""
    gateway = SecurityGateway()
    request, sec_ctx, pol_ctx, pol_cfg = _build_valid_gateway_inputs()
    expected_hash = compute_policy_configuration_hash(pol_cfg)

    dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert dec.status == GatewayDecisionStatus.ALLOW
    assert dec.policy_config_version == pol_cfg.config_version
    assert dec.policy_config_hash == expected_hash
    audit_details = dec.to_audit_details()
    assert audit_details["policy_config_version"] == pol_cfg.config_version
    assert audit_details["policy_config_hash"] == expected_hash
    assert audit_details["checks"][6]["evidence"]["policy_config_hash"] == expected_hash

    # Changing a threshold with the same version changes SecurityDecision.policy_config_hash.
    altered_cfg = pol_cfg.model_copy(
        update={"single_payment_limit_minor": pol_cfg.single_payment_limit_minor + 500}  # type: ignore[operator]
    )
    altered_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=altered_cfg,
    )
    assert altered_dec.policy_config_version == dec.policy_config_version
    assert altered_dec.policy_config_hash != expected_hash

    # Hashing failure must fail closed (never ALLOW).
    from app.security import checks as checks_mod
    from app.security import gateway as gateway_mod

    def _fail_hash(_cfg: PolicyConfiguration) -> str:
        raise RuntimeError("hashing failure")

    monkeypatch.setattr(checks_mod, "compute_policy_configuration_hash", _fail_hash)
    monkeypatch.setattr(gateway_mod, "compute_policy_configuration_hash", _fail_hash)

    err_dec = gateway.evaluate(
        request=request,
        security_context=sec_ctx,
        policy_context=pol_ctx,
        policy_config=pol_cfg,
    )
    assert err_dec.status == GatewayDecisionStatus.ERROR
    assert err_dec.recommended_audit_outcome == AuditOutcome.ERROR
    assert err_dec.reservation_directive == ReservationDirective.NONE
    assert err_dec.policy_config_hash is None
    assert GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE in err_dec.reason_codes


def test_security_package_architecture_boundaries() -> None:
    """AST inspection verifies app.security never imports FastAPI, SQLAlchemy, LangGraph, Gemini, or HTTP clients."""
    forbidden_prefixes = (
        "fastapi",
        "starlette",
        "sqlalchemy",
        "alembic",
        "psycopg",
        "langgraph",
        "langchain",
        "google",
        "httpx",
        "requests",
        "urllib",
        "aiohttp",
        "app.api",
        "app.db",
        "app.services",
        "app.models.account",
        "app.models.audit_event",
        "app.models.beneficiary",
        "app.models.invoice",
        "app.models.ledger_entry",
        "app.models.payment",
        "app.models.payment_reservation",
        "app.models.transaction",
    )

    py_files = sorted(SECURITY_PACKAGE_DIR.glob("*.py"))
    assert len(py_files) == 8

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            imported_names: list[str] = []
            if isinstance(node, ast.Import):
                imported_names.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported_names.append(node.module)

            for mod_name in imported_names:
                for forbidden in forbidden_prefixes:
                    assert not (
                        mod_name == forbidden or mod_name.startswith(f"{forbidden}.")
                    ), f"Forbidden import {mod_name!r} found in {py_file.name}"
