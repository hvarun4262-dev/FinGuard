"""Deterministic Security Gateway orchestration for FinGuard Stage 3E.

The Security Gateway is a pure deterministic decision boundary:
- Evaluates untrusted ``GatewayRequest`` against trusted ``SecurityContext``,
  ``PolicyConfiguration``, and ``PolicyEvaluationContext``.
- Always invokes an injected ``PolicyEngineProtocol`` directly (defaulting to
  Stage 3D ``DeterministicPolicyEngine``) and verifies result binding/integrity.
- Runs all seven security check groups in fixed order without short-circuiting.
- Enforces strict fail-closed precedence: ``ERROR > DENY > REVIEW > ALLOW``.
- Never executes payments, mutates balances, persists reservations, or writes
  audit events (``authorizes_execution`` is permanently ``False``).
"""

from collections.abc import Callable, Mapping
from typing import Any, Protocol
import uuid

from pydantic import ValidationError

from app.auth import Principal
from app.models.enums import AuditOutcome
from app.policy.configuration import PolicyConfiguration, compute_policy_configuration_hash
from app.policy.context import PolicyEvaluationContext
from app.policy.engine import DeterministicPolicyEngine
from app.policy.models import PolicyEvaluationResult, ProposedFinancialAction
from app.policy.reason_codes import PolicyReasonCode
from app.security.checks import (
    check_account_security,
    check_beneficiary_security,
    check_payment_lifecycle,
    check_policy_engine,
    check_principal_and_account_auth,
    check_request_integrity,
    check_reservation_and_accounting,
)
from app.security.context import SecurityContext
from app.security.decisions import (
    GatewayDecisionStatus,
    ReservationDirective,
    SecurityCheckName,
    SecurityCheckResult,
    SecurityDecision,
)
from app.security.models import GatewayRequest
from app.security.reason_codes import GatewayReasonCode

FINGUARD_SECURITY_GATEWAY_NAMESPACE = uuid.UUID(
    "a4b8f19c-2e6d-4f3a-9c52-7b1f0d8a4e31"
)

REQUIRED_SECURITY_CHECK_ORDER: tuple[SecurityCheckName, ...] = (
    SecurityCheckName.REQUEST_INTEGRITY,
    SecurityCheckName.PRINCIPAL_AND_ACCOUNT_AUTH,
    SecurityCheckName.ACCOUNT_SECURITY,
    SecurityCheckName.BENEFICIARY_SECURITY,
    SecurityCheckName.PAYMENT_LIFECYCLE,
    SecurityCheckName.RESERVATION_AND_ACCOUNTING,
    SecurityCheckName.POLICY_ENGINE,
)

_DENY_REASON_CODES: frozenset[GatewayReasonCode] = frozenset(
    {
        GatewayReasonCode.PRINCIPAL_UNAUTHORIZED,
        GatewayReasonCode.PRINCIPAL_PROPOSER_MISMATCH,
        GatewayReasonCode.ACCOUNT_NOT_AUTHORIZED_FOR_PRINCIPAL,
        GatewayReasonCode.ACCOUNT_INVALID_TYPE,
        GatewayReasonCode.ACCOUNT_NOT_ACTIVE,
        GatewayReasonCode.ACCOUNT_CURRENCY_MISMATCH,
        GatewayReasonCode.ACCOUNT_INSUFFICIENT_AVAILABLE_CAPACITY,
        GatewayReasonCode.BENEFICIARY_NOT_ACTIVE,
        GatewayReasonCode.BENEFICIARY_NOT_ALLOWLISTED,
        GatewayReasonCode.BENEFICIARY_CURRENCY_MISMATCH,
        GatewayReasonCode.PAYMENT_INVALID_LIFECYCLE_STATE,
        GatewayReasonCode.RESERVATION_ALREADY_EXISTS,
        GatewayReasonCode.POLICY_VIOLATION_DENIED,
    }
)


class PolicyEngineProtocol(Protocol):
    """Structural contract matching Stage 3D ``DeterministicPolicyEngine.evaluate``."""

    def evaluate(
        self,
        *,
        action: ProposedFinancialAction | Mapping[str, Any] | None,
        context: PolicyEvaluationContext | Mapping[str, Any] | None,
        config: PolicyConfiguration | Mapping[str, Any] | None,
        evaluation_id: uuid.UUID | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate deterministic policy rules and return a structured result."""


class _InvalidInputSentinel:
    """Internal marker distinguishing invalid supplied objects from None."""


_INVALID_INPUT = _InvalidInputSentinel()


def _dedupe_gateway_codes(
    codes: list[GatewayReasonCode],
) -> tuple[GatewayReasonCode, ...]:
    seen: set[GatewayReasonCode] = set()
    ordered: list[GatewayReasonCode] = []
    for code in codes:
        if code not in seen:
            seen.add(code)
            ordered.append(code)
    return tuple(ordered)


class SecurityGateway:
    """Deterministic, fail-closed Security Gateway (Stage 3E pure decision layer)."""

    def __init__(
        self,
        policy_engine: PolicyEngineProtocol | None = None,
        decision_id_factory: Callable[[], uuid.UUID] | None = None,
    ) -> None:
        self._policy_engine: PolicyEngineProtocol = (
            DeterministicPolicyEngine() if policy_engine is None else policy_engine
        )
        self._decision_id_factory = decision_id_factory

    def evaluate(
        self,
        *,
        request: GatewayRequest | Mapping[str, Any] | None,
        security_context: SecurityContext | Mapping[str, Any] | None,
        policy_context: PolicyEvaluationContext | Mapping[str, Any] | None,
        policy_config: PolicyConfiguration | Mapping[str, Any] | None,
        decision_id: uuid.UUID | None = None,
    ) -> SecurityDecision:
        """Evaluate proposed financial action against trusted context and Policy Engine."""
        validated_request = self._coerce_request(request)
        validated_context = self._coerce_security_context(security_context)
        coerced_policy_config = self._coerce_policy_config(policy_config)
        coerced_policy_context = self._coerce_policy_context(policy_context)

        try:
            resolved_decision_id = self._resolve_decision_id(
                explicit_decision_id=decision_id,
                request=validated_request,
                security_context=validated_context,
                policy_config=coerced_policy_config,
            )
            policy_evaluation_id = uuid.uuid5(
                resolved_decision_id, "policy-evaluation"
            )
        except Exception as exc:
            return self._internal_error_decision(
                decision_id=uuid.uuid5(
                    FINGUARD_SECURITY_GATEWAY_NAMESPACE, "gateway-internal-error"
                ),
                request=validated_request,
                security_context=validated_context,
                policy_config=coerced_policy_config,
                error_type=type(exc).__name__,
            )

        if validated_request is None or validated_context is None:
            return self._invalid_envelope_decision(
                decision_id=resolved_decision_id,
                request=validated_request,
                security_context=validated_context,
                policy_config=coerced_policy_config,
            )

        try:
            return self._evaluate_validated_envelope(
                decision_id=resolved_decision_id,
                policy_evaluation_id=policy_evaluation_id,
                request=validated_request,
                security_context=validated_context,
                policy_context=coerced_policy_context,
                policy_config=coerced_policy_config,
            )
        except Exception as exc:
            return self._internal_error_decision(
                decision_id=resolved_decision_id,
                request=validated_request,
                security_context=validated_context,
                policy_config=coerced_policy_config,
                error_type=type(exc).__name__,
            )

    def _evaluate_validated_envelope(
        self,
        *,
        decision_id: uuid.UUID,
        policy_evaluation_id: uuid.UUID,
        request: GatewayRequest,
        security_context: SecurityContext,
        policy_context: PolicyEvaluationContext | _InvalidInputSentinel | None,
        policy_config: PolicyConfiguration | _InvalidInputSentinel | None,
    ) -> SecurityDecision:
        checks: list[SecurityCheckResult] = [
            self._run_isolated_check(
                SecurityCheckName.REQUEST_INTEGRITY,
                lambda: check_request_integrity(
                    request, security_context, policy_context
                ),
            ),
            self._run_isolated_check(
                SecurityCheckName.PRINCIPAL_AND_ACCOUNT_AUTH,
                lambda: check_principal_and_account_auth(request, security_context),
            ),
            self._run_isolated_check(
                SecurityCheckName.ACCOUNT_SECURITY,
                lambda: check_account_security(request, security_context),
            ),
            self._run_isolated_check(
                SecurityCheckName.BENEFICIARY_SECURITY,
                lambda: check_beneficiary_security(request, security_context),
            ),
            self._run_isolated_check(
                SecurityCheckName.PAYMENT_LIFECYCLE,
                lambda: check_payment_lifecycle(request, security_context),
            ),
            self._run_isolated_check(
                SecurityCheckName.RESERVATION_AND_ACCOUNTING,
                lambda: check_reservation_and_accounting(request, security_context),
            ),
        ]

        policy_result: PolicyEvaluationResult | None = None
        try:
            policy_check, policy_result = check_policy_engine(
                request=request,
                security_context=security_context,
                policy_context=policy_context,
                policy_config=policy_config,
                policy_evaluation_id=policy_evaluation_id,
                invoke_policy_engine=self._policy_engine.evaluate,
            )
        except Exception as exc:
            policy_check = SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.GATEWAY_INTERNAL_ERROR,),
                message="Policy integration step failed unexpectedly; failing closed.",
                evidence={"error_type": type(exc).__name__},
            )
        checks.append(policy_check)

        overall_status = self._combine_status(checks)
        audit_outcome, reservation_directive = self._map_status_outputs(overall_status)

        raw_codes: list[GatewayReasonCode] = []
        for check in checks:
            raw_codes.extend(check.reason_codes)
        reason_codes = _dedupe_gateway_codes(raw_codes)
        deny_reason_codes = tuple(
            code for code in reason_codes if code in _DENY_REASON_CODES
        )
        policy_reason_codes: tuple[PolicyReasonCode, ...] = (
            policy_result.reason_codes if policy_result is not None else ()
        )

        principal = security_context.principal
        principal_id = (
            principal.principal_id if isinstance(principal, Principal) else None
        )
        principal_type = (
            principal.principal_type.value
            if isinstance(principal, Principal)
            else None
        )
        config_version = (
            policy_config.config_version
            if isinstance(policy_config, PolicyConfiguration)
            else None
        )
        config_hash, hash_failed = self._safe_policy_config_hash(policy_config)
        if hash_failed:
            overall_status = GatewayDecisionStatus.ERROR
            audit_outcome, reservation_directive = self._map_status_outputs(
                overall_status
            )
            if GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE not in reason_codes:
                reason_codes = (*reason_codes, GatewayReasonCode.POLICY_CONFIGURATION_UNAVAILABLE)

        return SecurityDecision(
            decision_id=decision_id,
            request_id=request.request_id,
            action_id=request.action.action_id,
            idempotency_key=request.idempotency_key,
            principal_id=principal_id,
            principal_type=principal_type,
            policy_evaluation_id=(
                policy_result.evaluation_id if policy_result is not None else None
            ),
            policy_config_version=config_version,
            policy_config_hash=config_hash,
            status=overall_status,
            recommended_audit_outcome=audit_outcome,
            reservation_directive=reservation_directive,
            checks=tuple(checks),
            reason_codes=reason_codes,
            deny_reason_codes=deny_reason_codes,
            policy_reason_codes=policy_reason_codes,
            evaluated_at=security_context.evaluated_at,
            correlation_id=security_context.correlation_id,
        )

    @staticmethod
    def _run_isolated_check(
        check_name: SecurityCheckName,
        fn: Callable[[], SecurityCheckResult],
    ) -> SecurityCheckResult:
        try:
            result = fn()
        except Exception as exc:
            return SecurityCheckResult(
                check_name=check_name,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.GATEWAY_INTERNAL_ERROR,),
                message="Security check failed unexpectedly; failing closed.",
                evidence={"error_type": type(exc).__name__},
            )
        if not isinstance(result, SecurityCheckResult) or result.check_name != check_name:
            return SecurityCheckResult(
                check_name=check_name,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.GATEWAY_INTERNAL_ERROR,),
                message="Security check produced an invalid result; failing closed.",
            )
        return result

    def _resolve_decision_id(
        self,
        *,
        explicit_decision_id: uuid.UUID | None,
        request: GatewayRequest | None,
        security_context: SecurityContext | None,
        policy_config: PolicyConfiguration | _InvalidInputSentinel | None,
    ) -> uuid.UUID:
        if explicit_decision_id is not None:
            if not isinstance(explicit_decision_id, uuid.UUID):
                raise ValueError("decision_id must be a UUID when provided.")
            return explicit_decision_id
        if self._decision_id_factory is not None:
            generated = self._decision_id_factory()
            if not isinstance(generated, uuid.UUID):
                raise ValueError("decision_id_factory must return a UUID.")
            return generated

        req_part = str(request.request_id) if request is not None else "invalid-request"
        act_part = (
            str(request.action.action_id) if request is not None else "invalid-action"
        )
        ts_part = (
            security_context.evaluated_at.isoformat()
            if security_context is not None
            else "invalid-context"
        )
        cfg_part = (
            policy_config.config_version
            if isinstance(policy_config, PolicyConfiguration)
            else "unavailable-config"
        )
        canonical = f"request={req_part}|action={act_part}|evaluated_at={ts_part}|config_version={cfg_part}"
        return uuid.uuid5(FINGUARD_SECURITY_GATEWAY_NAMESPACE, canonical)

    def _invalid_envelope_decision(
        self,
        *,
        decision_id: uuid.UUID,
        request: GatewayRequest | None,
        security_context: SecurityContext | None,
        policy_config: PolicyConfiguration | _InvalidInputSentinel | None,
    ) -> SecurityDecision:
        """Fail closed while representing all seven SecurityCheckName entries."""
        req_codes: list[GatewayReasonCode] = []
        if request is None:
            req_codes.append(GatewayReasonCode.GATEWAY_REQUEST_INVALID)
        if security_context is None:
            req_codes.append(GatewayReasonCode.SECURITY_CONTEXT_INVALID)

        checks = (
            SecurityCheckResult(
                check_name=SecurityCheckName.REQUEST_INTEGRITY,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=tuple(req_codes),
                message="Gateway request or trusted security context failed validation.",
            ),
            SecurityCheckResult(
                check_name=SecurityCheckName.PRINCIPAL_AND_ACCOUNT_AUTH,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.PRINCIPAL_MISSING,),
                message="Principal and account authorization skipped due to invalid envelope.",
            ),
            SecurityCheckResult(
                check_name=SecurityCheckName.ACCOUNT_SECURITY,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.ACCOUNT_CONTEXT_MISSING,),
                message="Account security check skipped due to invalid envelope.",
            ),
            SecurityCheckResult(
                check_name=SecurityCheckName.BENEFICIARY_SECURITY,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.BENEFICIARY_CONTEXT_MISSING,),
                message="Beneficiary security check skipped due to invalid envelope.",
            ),
            SecurityCheckResult(
                check_name=SecurityCheckName.PAYMENT_LIFECYCLE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.PAYMENT_CONTEXT_MISSING,),
                message="Payment lifecycle check skipped due to invalid envelope.",
            ),
            SecurityCheckResult(
                check_name=SecurityCheckName.RESERVATION_AND_ACCOUNTING,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.RESERVATION_CONTEXT_MISSING,),
                message="Reservation check skipped due to invalid envelope.",
            ),
            SecurityCheckResult(
                check_name=SecurityCheckName.POLICY_ENGINE,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.POLICY_CONTEXT_UNAVAILABLE,),
                message="Policy Engine was not invoked because Gateway envelope was invalid.",
            ),
        )
        all_codes = _dedupe_gateway_codes(
            [code for check in checks for code in check.reason_codes]
        )

        principal = (
            security_context.principal if security_context is not None else None
        )
        return SecurityDecision(
            decision_id=decision_id,
            request_id=request.request_id if request is not None else None,
            action_id=request.action.action_id if request is not None else None,
            idempotency_key=request.idempotency_key if request is not None else None,
            principal_id=(
                principal.principal_id if isinstance(principal, Principal) else None
            ),
            principal_type=(
                principal.principal_type.value
                if isinstance(principal, Principal)
                else None
            ),
            policy_evaluation_id=None,
            policy_config_version=(
                policy_config.config_version
                if isinstance(policy_config, PolicyConfiguration)
                else None
            ),
            policy_config_hash=self._safe_policy_config_hash(policy_config)[0],
            status=GatewayDecisionStatus.ERROR,
            recommended_audit_outcome=AuditOutcome.ERROR,
            reservation_directive=ReservationDirective.NONE,
            checks=checks,
            reason_codes=all_codes,
            deny_reason_codes=(),
            policy_reason_codes=(),
            evaluated_at=(
                security_context.evaluated_at
                if security_context is not None
                else None
            ),
            correlation_id=(
                security_context.correlation_id
                if security_context is not None
                else None
            ),
        )

    def _internal_error_decision(
        self,
        *,
        decision_id: uuid.UUID,
        request: GatewayRequest | None,
        security_context: SecurityContext | None,
        policy_config: PolicyConfiguration | _InvalidInputSentinel | None,
        error_type: str,
    ) -> SecurityDecision:
        checks = tuple(
            SecurityCheckResult(
                check_name=name,
                status=GatewayDecisionStatus.ERROR,
                reason_codes=(GatewayReasonCode.GATEWAY_INTERNAL_ERROR,),
                message="Security Gateway encountered an unexpected internal fault; failing closed.",
                evidence={"error_type": error_type},
            )
            for name in REQUIRED_SECURITY_CHECK_ORDER
        )
        principal = (
            security_context.principal if security_context is not None else None
        )
        return SecurityDecision(
            decision_id=decision_id,
            request_id=request.request_id if request is not None else None,
            action_id=request.action.action_id if request is not None else None,
            idempotency_key=request.idempotency_key if request is not None else None,
            principal_id=(
                principal.principal_id if isinstance(principal, Principal) else None
            ),
            principal_type=(
                principal.principal_type.value
                if isinstance(principal, Principal)
                else None
            ),
            policy_evaluation_id=None,
            policy_config_version=(
                policy_config.config_version
                if isinstance(policy_config, PolicyConfiguration)
                else None
            ),
            policy_config_hash=self._safe_policy_config_hash(policy_config)[0],
            status=GatewayDecisionStatus.ERROR,
            recommended_audit_outcome=AuditOutcome.ERROR,
            reservation_directive=ReservationDirective.NONE,
            checks=checks,
            reason_codes=(GatewayReasonCode.GATEWAY_INTERNAL_ERROR,),
            deny_reason_codes=(),
            policy_reason_codes=(),
            evaluated_at=(
                security_context.evaluated_at
                if security_context is not None
                else None
            ),
            correlation_id=(
                security_context.correlation_id
                if security_context is not None
                else None
            ),
        )

    @staticmethod
    def _safe_policy_config_hash(
        policy_config: PolicyConfiguration | _InvalidInputSentinel | None,
    ) -> tuple[str | None, bool]:
        if not isinstance(policy_config, PolicyConfiguration):
            return None, False
        try:
            return compute_policy_configuration_hash(policy_config), False
        except Exception:
            return None, True

    @staticmethod
    def _coerce_request(
        request: GatewayRequest | Mapping[str, Any] | None,
    ) -> GatewayRequest | None:
        if isinstance(request, GatewayRequest):
            return request
        if isinstance(request, Mapping):
            try:
                return GatewayRequest.model_validate(request)
            except ValidationError:
                return None
        return None

    @staticmethod
    def _coerce_security_context(
        security_context: SecurityContext | Mapping[str, Any] | None,
    ) -> SecurityContext | None:
        if isinstance(security_context, SecurityContext):
            return security_context
        if isinstance(security_context, Mapping):
            try:
                return SecurityContext.model_validate(security_context)
            except ValidationError:
                return None
        return None

    @staticmethod
    def _coerce_policy_config(
        policy_config: PolicyConfiguration | Mapping[str, Any] | None,
    ) -> PolicyConfiguration | _InvalidInputSentinel | None:
        if policy_config is None:
            return None
        if isinstance(policy_config, PolicyConfiguration):
            return policy_config
        if isinstance(policy_config, Mapping):
            try:
                return PolicyConfiguration.model_validate(policy_config)
            except ValidationError:
                return _INVALID_INPUT
        return _INVALID_INPUT

    @staticmethod
    def _coerce_policy_context(
        policy_context: PolicyEvaluationContext | Mapping[str, Any] | None,
    ) -> PolicyEvaluationContext | _InvalidInputSentinel | None:
        if policy_context is None:
            return None
        if isinstance(policy_context, PolicyEvaluationContext):
            return policy_context
        if isinstance(policy_context, Mapping):
            try:
                return PolicyEvaluationContext.model_validate(policy_context)
            except ValidationError:
                return _INVALID_INPUT
        return _INVALID_INPUT

    @staticmethod
    def _combine_status(checks: list[SecurityCheckResult]) -> GatewayDecisionStatus:
        """Apply strict Stage 3E precedence: ERROR > DENY > REVIEW > ALLOW."""
        if len(checks) != len(REQUIRED_SECURITY_CHECK_ORDER):
            return GatewayDecisionStatus.ERROR
        if tuple(c.check_name for c in checks) != REQUIRED_SECURITY_CHECK_ORDER:
            return GatewayDecisionStatus.ERROR
        statuses = {check.status for check in checks}
        if GatewayDecisionStatus.ERROR in statuses:
            return GatewayDecisionStatus.ERROR
        if GatewayDecisionStatus.DENY in statuses:
            return GatewayDecisionStatus.DENY
        if GatewayDecisionStatus.REVIEW in statuses:
            return GatewayDecisionStatus.REVIEW
        if statuses == {GatewayDecisionStatus.ALLOW}:
            return GatewayDecisionStatus.ALLOW
        return GatewayDecisionStatus.ERROR

    @staticmethod
    def _map_status_outputs(
        status: GatewayDecisionStatus,
    ) -> tuple[AuditOutcome, ReservationDirective]:
        """Map GatewayDecisionStatus to AuditOutcome and ReservationDirective."""
        if status == GatewayDecisionStatus.ALLOW:
            return AuditOutcome.ALLOWED, ReservationDirective.CREATE_ACTIVE_HOLD
        if status == GatewayDecisionStatus.REVIEW:
            return AuditOutcome.INFO, ReservationDirective.CREATE_ACTIVE_HOLD
        if status == GatewayDecisionStatus.DENY:
            return AuditOutcome.DENIED, ReservationDirective.NONE
        return AuditOutcome.ERROR, ReservationDirective.NONE
