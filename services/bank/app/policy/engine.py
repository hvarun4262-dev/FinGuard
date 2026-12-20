"""Deterministic Policy Engine for FinGuard Stage 3D.

Evaluates a proposed financial action against the fixed registry of
deterministic policy rules (``POL-001`` through ``POL-007``) using validated
evaluation context and immutable policy configuration.

Design guarantees:
- Pure and side-effect-free (no DB writes, HTTP calls, or LLM/RAG calls).
- Fail-closed on missing/invalid action, configuration, context, or rule errors.
- Evaluates all required rules in canonical order without short-circuiting so
  downstream auditing receives complete reason codes and findings.
- Never authorizes execution (`authorizes_execution` is always `False`).
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any
import uuid

from pydantic import ValidationError

from app.policy.configuration import PolicyConfiguration, compute_policy_configuration_hash
from app.policy.context import PolicyEvaluationContext
from app.policy.models import (
    PolicyEvaluationOutcome,
    PolicyEvaluationResult,
    PolicyRuleFinding,
    PolicyRuleId,
    PolicyVerdict,
    ProposedFinancialAction,
    RuleFindingStatus,
)
from app.policy.reason_codes import PolicyReasonCode
from app.policy.rules import (
    DEFAULT_POLICY_RULES,
    REQUIRED_POLICY_RULE_ORDER,
    PolicyRuleDefinition,
)

_EXPECTED_VERDICT_FOR_STATUS: Mapping[RuleFindingStatus, PolicyVerdict] = (
    MappingProxyType(
        {
            RuleFindingStatus.PASSED: PolicyVerdict.ALLOW,
            RuleFindingStatus.REVIEW_REQUIRED: PolicyVerdict.REVIEW,
            RuleFindingStatus.VIOLATION: PolicyVerdict.DENY,
            RuleFindingStatus.CONFIGURATION_UNAVAILABLE: PolicyVerdict.DENY,
            RuleFindingStatus.DATA_UNAVAILABLE: PolicyVerdict.DENY,
            RuleFindingStatus.EXECUTION_ERROR: PolicyVerdict.DENY,
        }
    )
)


def _dedupe_reason_codes(
    codes: list[PolicyReasonCode],
) -> tuple[PolicyReasonCode, ...]:
    """Preserve first-seen deterministic order while deduplicating reason codes."""
    seen: set[PolicyReasonCode] = set()
    ordered: list[PolicyReasonCode] = []
    for code in codes:
        if code not in seen:
            seen.add(code)
            ordered.append(code)
    return tuple(ordered)


class DeterministicPolicyEngine:
    """Stateless, fail-closed policy evaluator for proposed financial actions."""

    def __init__(
        self,
        rules: Mapping[Any, PolicyRuleDefinition] | None = None,
    ) -> None:
        raw_rules = DEFAULT_POLICY_RULES if rules is None else rules
        self._rules: Mapping[Any, PolicyRuleDefinition] = MappingProxyType(
            dict(raw_rules)
        )

    def evaluate(
        self,
        *,
        action: ProposedFinancialAction | Mapping[str, Any] | None,
        context: PolicyEvaluationContext | Mapping[str, Any] | None,
        config: PolicyConfiguration | Mapping[str, Any] | None,
        evaluation_id: uuid.UUID | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate all required policy rules deterministically and fail closed."""
        resolved_eval_id = evaluation_id if evaluation_id is not None else uuid.uuid4()

        validated_action = self._coerce_action(action)
        if validated_action is None:
            return PolicyEvaluationResult(
                evaluation_id=resolved_eval_id,
                action_id=None,
                action_type=None,
                config_version=(
                    config.config_version
                    if isinstance(config, PolicyConfiguration)
                    else None
                ),
                evaluated_at=(
                    context.evaluated_at
                    if isinstance(context, PolicyEvaluationContext)
                    else None
                ),
                evaluated_rule_ids=(),
                outcome=PolicyEvaluationOutcome.INVALID_ACTION,
                gateway_verdict=PolicyVerdict.DENY,
                findings=(),
                reason_codes=(PolicyReasonCode.POLICY_ACTION_INVALID,),
            )

        validated_config, config_reason = self._coerce_config(config)
        if validated_config is None:
            assert config_reason is not None
            return PolicyEvaluationResult(
                evaluation_id=resolved_eval_id,
                action_id=validated_action.action_id,
                action_type=validated_action.action_type,
                config_version=None,
                config_hash=None,
                evaluated_at=(
                    context.evaluated_at
                    if isinstance(context, PolicyEvaluationContext)
                    else None
                ),
                evaluated_rule_ids=(),
                outcome=PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE,
                gateway_verdict=PolicyVerdict.DENY,
                findings=(),
                reason_codes=(config_reason,),
            )

        try:
            config_hash = compute_policy_configuration_hash(validated_config)
        except Exception:
            return PolicyEvaluationResult(
                evaluation_id=resolved_eval_id,
                action_id=validated_action.action_id,
                action_type=validated_action.action_type,
                config_version=validated_config.config_version,
                config_hash=None,
                evaluated_at=(
                    context.evaluated_at
                    if isinstance(context, PolicyEvaluationContext)
                    else None
                ),
                evaluated_rule_ids=(),
                outcome=PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE,
                gateway_verdict=PolicyVerdict.DENY,
                findings=(),
                reason_codes=(PolicyReasonCode.POLICY_CONFIG_INVALID,),
            )

        validated_context = self._coerce_context(context)
        if validated_context is None:
            return PolicyEvaluationResult(
                evaluation_id=resolved_eval_id,
                action_id=validated_action.action_id,
                action_type=validated_action.action_type,
                config_version=validated_config.config_version,
                config_hash=config_hash,
                evaluated_at=None,
                evaluated_rule_ids=(),
                outcome=PolicyEvaluationOutcome.DATA_UNAVAILABLE,
                gateway_verdict=PolicyVerdict.DENY,
                findings=(),
                reason_codes=(PolicyReasonCode.POLICY_CONTEXT_MISSING,),
            )

        findings: list[PolicyRuleFinding] = []
        for rule_id in REQUIRED_POLICY_RULE_ORDER:
            finding = self._execute_single_rule(
                rule_id=rule_id,
                action=validated_action,
                context=validated_context,
                config=validated_config,
            )
            findings.append(finding)

        unknown_rule_keys = [
            key
            for key in self._rules.keys()
            if not isinstance(key, PolicyRuleId)
            or key not in REQUIRED_POLICY_RULE_ORDER
        ]
        has_unknown_rule = len(unknown_rule_keys) > 0

        raw_reason_codes = [finding.reason_code for finding in findings]
        if has_unknown_rule:
            raw_reason_codes.append(PolicyReasonCode.POLICY_UNKNOWN_RULE)
        reason_codes = _dedupe_reason_codes(raw_reason_codes)

        gateway_verdict = self._combine_gateway_verdict(
            findings=findings,
            has_unknown_rule=has_unknown_rule,
        )
        outcome = self._determine_outcome(
            findings=findings,
            has_unknown_rule=has_unknown_rule,
        )

        return PolicyEvaluationResult(
            evaluation_id=resolved_eval_id,
            action_id=validated_action.action_id,
            action_type=validated_action.action_type,
            config_version=validated_config.config_version,
            config_hash=config_hash,
            evaluated_at=validated_context.evaluated_at,
            evaluated_rule_ids=tuple(finding.rule_id for finding in findings),
            outcome=outcome,
            gateway_verdict=gateway_verdict,
            findings=tuple(findings),
            reason_codes=reason_codes,
        )

    @staticmethod
    def _coerce_action(
        action: ProposedFinancialAction | Mapping[str, Any] | None,
    ) -> ProposedFinancialAction | None:
        if isinstance(action, ProposedFinancialAction):
            return action
        if isinstance(action, Mapping):
            try:
                return ProposedFinancialAction.model_validate(action)
            except ValidationError:
                return None
        return None

    @staticmethod
    def _coerce_config(
        config: PolicyConfiguration | Mapping[str, Any] | None,
    ) -> tuple[PolicyConfiguration | None, PolicyReasonCode | None]:
        if config is None:
            return None, PolicyReasonCode.POLICY_CONFIG_MISSING
        if isinstance(config, PolicyConfiguration):
            return config, None
        if isinstance(config, Mapping):
            try:
                return PolicyConfiguration.model_validate(config), None
            except ValidationError:
                return None, PolicyReasonCode.POLICY_CONFIG_INVALID
        return None, PolicyReasonCode.POLICY_CONFIG_INVALID

    @staticmethod
    def _coerce_context(
        context: PolicyEvaluationContext | Mapping[str, Any] | None,
    ) -> PolicyEvaluationContext | None:
        if isinstance(context, PolicyEvaluationContext):
            return context
        if isinstance(context, Mapping):
            try:
                return PolicyEvaluationContext.model_validate(context)
            except ValidationError:
                return None
        return None

    def _execute_single_rule(
        self,
        *,
        rule_id: PolicyRuleId,
        action: ProposedFinancialAction,
        context: PolicyEvaluationContext,
        config: PolicyConfiguration,
    ) -> PolicyRuleFinding:
        rule_def = self._rules.get(rule_id)
        if rule_def is None or rule_def.rule_id != rule_id:
            return PolicyRuleFinding(
                rule_id=rule_id,
                rule_name=rule_id.value,
                status=RuleFindingStatus.EXECUTION_ERROR,
                verdict=PolicyVerdict.DENY,
                reason_code=PolicyReasonCode.POLICY_RULE_UNAVAILABLE,
                message="Required policy rule is unavailable in the active registry.",
                evidence={"rule_id": rule_id.value},
            )

        try:
            finding = rule_def.evaluator(action, context, config)
        except Exception as exc:
            return PolicyRuleFinding(
                rule_id=rule_id,
                rule_name=rule_def.rule_name,
                status=RuleFindingStatus.EXECUTION_ERROR,
                verdict=PolicyVerdict.DENY,
                reason_code=PolicyReasonCode.POLICY_RULE_EXECUTION_ERROR,
                message="Policy rule evaluation failed unexpectedly; failing closed.",
                evidence={"error_type": type(exc).__name__},
            )

        if not isinstance(finding, PolicyRuleFinding):
            return PolicyRuleFinding(
                rule_id=rule_id,
                rule_name=rule_def.rule_name,
                status=RuleFindingStatus.EXECUTION_ERROR,
                verdict=PolicyVerdict.DENY,
                reason_code=PolicyReasonCode.POLICY_MALFORMED_RESULT,
                message="Policy rule returned a malformed or null finding; failing closed.",
                evidence={"returned_type": type(finding).__name__},
            )

        expected_verdict = _EXPECTED_VERDICT_FOR_STATUS.get(finding.status)
        if finding.rule_id != rule_id or finding.verdict != expected_verdict:
            return PolicyRuleFinding(
                rule_id=rule_id,
                rule_name=rule_def.rule_name,
                status=RuleFindingStatus.EXECUTION_ERROR,
                verdict=PolicyVerdict.DENY,
                reason_code=PolicyReasonCode.POLICY_MALFORMED_RESULT,
                message="Policy rule finding violated rule identity or verdict consistency; failing closed.",
                evidence={
                    "reported_rule_id": finding.rule_id.value,
                    "reported_status": finding.status.value,
                    "reported_verdict": finding.verdict.value,
                },
            )

        return finding

    @staticmethod
    def _combine_gateway_verdict(
        *,
        findings: list[PolicyRuleFinding],
        has_unknown_rule: bool,
    ) -> PolicyVerdict:
        """Apply ADR 0008 precedence: DENY > REVIEW > ALLOW (unanimous)."""
        if has_unknown_rule or len(findings) != len(REQUIRED_POLICY_RULE_ORDER):
            return PolicyVerdict.DENY
        if any(finding.verdict == PolicyVerdict.DENY for finding in findings):
            return PolicyVerdict.DENY
        if any(finding.verdict == PolicyVerdict.REVIEW for finding in findings):
            return PolicyVerdict.REVIEW
        if all(finding.verdict == PolicyVerdict.ALLOW for finding in findings):
            return PolicyVerdict.ALLOW
        return PolicyVerdict.DENY

    @staticmethod
    def _determine_outcome(
        *,
        findings: list[PolicyRuleFinding],
        has_unknown_rule: bool,
    ) -> PolicyEvaluationOutcome:
        """Classify aggregate evaluation outcome for downstream Gateway & audit handling."""
        if has_unknown_rule or len(findings) != len(REQUIRED_POLICY_RULE_ORDER):
            return PolicyEvaluationOutcome.EVALUATION_ERROR
        statuses = {finding.status for finding in findings}
        if RuleFindingStatus.EXECUTION_ERROR in statuses:
            return PolicyEvaluationOutcome.EVALUATION_ERROR
        if RuleFindingStatus.CONFIGURATION_UNAVAILABLE in statuses:
            return PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE
        if RuleFindingStatus.DATA_UNAVAILABLE in statuses:
            return PolicyEvaluationOutcome.DATA_UNAVAILABLE
        if RuleFindingStatus.VIOLATION in statuses:
            return PolicyEvaluationOutcome.POLICY_VIOLATION
        if RuleFindingStatus.REVIEW_REQUIRED in statuses:
            return PolicyEvaluationOutcome.MANUAL_REVIEW_REQUIRED
        if statuses == {RuleFindingStatus.PASSED}:
            return PolicyEvaluationOutcome.PASSED
        return PolicyEvaluationOutcome.EVALUATION_ERROR
