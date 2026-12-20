"""Unit tests for Policy Engine precedence, determinism, fault injection, and architecture boundaries."""

import ast
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import uuid

from pydantic import ValidationError
import pytest

from app.models.enums import AccountStatus, AccountType, BeneficiaryStatus, InvoiceStatus
from app.policy import (
    DEFAULT_POLICY_RULES,
    REQUIRED_POLICY_RULE_ORDER,
    AccountContext,
    BeneficiaryContext,
    DeterministicPolicyEngine,
    DuplicateContext,
    InvoiceContext,
    PolicyActionType,
    PolicyConfiguration,
    PolicyEvaluationContext,
    PolicyEvaluationOutcome,
    PolicyReasonCode,
    PolicyRuleDefinition,
    PolicyRuleFinding,
    PolicyRuleId,
    PolicyVerdict,
    ProposedFinancialAction,
    RuleFindingStatus,
    SpendUsageContext,
    VelocityContext,
    canonicalize_policy_configuration,
    compute_policy_configuration_hash,
)

POLICY_PACKAGE_DIR = Path(__file__).resolve().parents[2] / "app" / "policy"


def _build_passing_inputs() -> (
    tuple[ProposedFinancialAction, PolicyEvaluationContext, PolicyConfiguration]
):
    evaluated_at = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
    account_id = uuid.uuid4()
    beneficiary_id = uuid.uuid4()
    invoice_id = uuid.uuid4()
    payment_id = uuid.uuid4()

    action = ProposedFinancialAction(
        action_id=uuid.uuid4(),
        action_type=PolicyActionType.PAYMENT_PROPOSAL,
        payment_id=payment_id,
        idempotency_key="idem-engine-001",
        source_account_id=account_id,
        beneficiary_id=beneficiary_id,
        invoice_id=invoice_id,
        amount_minor=1_500_000,
        currency="INR",
        proposed_at=evaluated_at,
    )
    config = PolicyConfiguration(
        config_version="2026.12.19-engine-v1",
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
    context = PolicyEvaluationContext(
        evaluated_at=evaluated_at,
        account=AccountContext(
            account_id=account_id,
            account_type=AccountType.OPERATING,
            status=AccountStatus.ACTIVE,
            currency="INR",
            balance_minor=25_000_000,
            active_reserved_minor=0,
        ),
        beneficiary=BeneficiaryContext(
            beneficiary_id=beneficiary_id,
            beneficiary_code="BEN-CLOUD-001",
            status=BeneficiaryStatus.ACTIVE,
            is_allowlisted=True,
            allowlisted_at=evaluated_at - timedelta(hours=72),
            currency="INR",
        ),
        invoice=InvoiceContext(
            invoice_id=invoice_id,
            invoice_number="INV-ENGINE-001",
            beneficiary_id=beneficiary_id,
            amount_minor=1_500_000,
            currency="INR",
            status=InvoiceStatus.OPEN,
            issued_date=date(2026, 12, 1),
            due_date=date(2026, 12, 31),
        ),
        spend_usage=SpendUsageContext(
            source_account_id=account_id,
            currency="INR",
            window_start=evaluated_at - timedelta(seconds=86_400),
            window_end=evaluated_at,
            executed_minor=0,
            reversed_minor=0,
            active_reserved_minor=0,
            total_usage_minor=0,
        ),
        velocity=VelocityContext(
            source_account_id=account_id,
            window_start=evaluated_at - timedelta(seconds=3_600),
            window_end=evaluated_at,
            qualifying_payment_count=1,
        ),
        duplicate=DuplicateContext(
            invoice_id=invoice_id,
            conflicting_active_payment_ids=(),
            cross_invoice_match_payment_ids=(),
            cross_invoice_window_start=evaluated_at - timedelta(seconds=86_400),
            cross_invoice_window_end=evaluated_at,
        ),
    )
    return action, context, config


# ---------------------------------------------------------------------------
# 10.5 Decision precedence tests
# ---------------------------------------------------------------------------


def test_unanimous_pass_returns_passed_without_authorizing_execution() -> None:
    """Passing all 7 rules returns PASSED/ALLOW while keeping authorizes_execution=False."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()

    result = engine.evaluate(action=action, context=context, config=config)

    assert result.outcome == PolicyEvaluationOutcome.PASSED
    assert result.gateway_verdict == PolicyVerdict.ALLOW
    assert result.authorizes_execution is False
    assert result.is_fail_closed is False
    assert result.config_version == config.config_version
    assert result.evaluated_rule_ids == REQUIRED_POLICY_RULE_ORDER
    assert len(result.findings) == 7
    audit_details = result.to_audit_details()
    assert audit_details["authorizes_execution"] is False
    assert audit_details["outcome"] == "passed"


def test_multiple_policy_violations_collected_in_deterministic_order() -> None:
    """Engine does not short-circuit on first violation; all findings and codes are collected."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()
    assert context.beneficiary is not None
    assert context.account is not None

    bad_action = action.model_copy(update={"amount_minor": action.amount_minor + 500})
    bad_context = context.model_copy(
        update={
            "beneficiary": context.beneficiary.model_copy(
                update={"is_allowlisted": False, "allowlisted_at": None}
            ),
            "account": context.account.model_copy(
                update={"status": AccountStatus.FROZEN}
            ),
        }
    )

    result = engine.evaluate(action=bad_action, context=bad_context, config=config)

    assert result.outcome == PolicyEvaluationOutcome.POLICY_VIOLATION
    assert result.gateway_verdict == PolicyVerdict.DENY
    assert result.authorizes_execution is False
    assert result.evaluated_rule_ids == REQUIRED_POLICY_RULE_ORDER
    assert result.findings[0].reason_code == PolicyReasonCode.INVOICE_AMOUNT_MISMATCH
    assert result.findings[1].reason_code == PolicyReasonCode.BENEFICIARY_NOT_ALLOWLISTED
    assert result.findings[4].reason_code == PolicyReasonCode.SOURCE_ACCOUNT_NOT_ACTIVE
    assert PolicyReasonCode.INVOICE_AMOUNT_MISMATCH in result.reason_codes
    assert PolicyReasonCode.BENEFICIARY_NOT_ALLOWLISTED in result.reason_codes
    assert PolicyReasonCode.SOURCE_ACCOUNT_NOT_ACTIVE in result.reason_codes


def test_policy_violation_overrides_review_requirement() -> None:
    """ADR 0008: DENY overrides REVIEW when both a violation and a review occur."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()
    assert context.invoice is not None
    assert context.beneficiary is not None

    # POL-001 -> REVIEW (overdue open invoice); POL-002 -> DENY (not allowlisted)
    mixed_ctx = context.model_copy(
        update={
            "invoice": context.invoice.model_copy(
                update={"due_date": context.evaluated_at.date() - timedelta(days=2)}
            ),
            "beneficiary": context.beneficiary.model_copy(
                update={"is_allowlisted": False, "allowlisted_at": None}
            ),
        }
    )

    result = engine.evaluate(action=action, context=mixed_ctx, config=config)

    assert result.findings[0].verdict == PolicyVerdict.REVIEW
    assert result.findings[0].reason_code == PolicyReasonCode.INVOICE_OVERDUE_REVIEW
    assert result.findings[1].verdict == PolicyVerdict.DENY
    assert result.outcome == PolicyEvaluationOutcome.POLICY_VIOLATION
    assert result.gateway_verdict == PolicyVerdict.DENY


def test_review_overrides_allow_when_zero_denies() -> None:
    """ADR 0008: REVIEW overrides ALLOW when zero rules return DENY or fault."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()
    assert context.invoice is not None

    review_ctx = context.model_copy(
        update={
            "invoice": context.invoice.model_copy(
                update={"due_date": context.evaluated_at.date() - timedelta(days=1)}
            )
        }
    )

    result = engine.evaluate(action=action, context=review_ctx, config=config)

    assert result.outcome == PolicyEvaluationOutcome.MANUAL_REVIEW_REQUIRED
    assert result.gateway_verdict == PolicyVerdict.REVIEW
    assert result.authorizes_execution is False
    assert PolicyReasonCode.INVOICE_OVERDUE_REVIEW in result.reason_codes


def test_missing_configuration_with_otherwise_valid_action_fails_closed() -> None:
    """Missing config or unresolved U2-U9 fails closed with CONFIGURATION_UNAVAILABLE."""
    engine = DeterministicPolicyEngine()
    action, context, _ = _build_passing_inputs()

    res_none = engine.evaluate(action=action, context=context, config=None)
    assert res_none.outcome == PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE
    assert res_none.gateway_verdict == PolicyVerdict.DENY
    assert res_none.is_fail_closed is True
    assert res_none.reason_codes == (PolicyReasonCode.POLICY_CONFIG_MISSING,)

    unconfigured = PolicyConfiguration(config_version="empty-u-thresholds")
    res_partial = engine.evaluate(action=action, context=context, config=unconfigured)
    assert res_partial.outcome == PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE
    assert res_partial.gateway_verdict == PolicyVerdict.DENY
    assert res_partial.is_fail_closed is True
    assert res_partial.findings[1].status == RuleFindingStatus.PASSED
    assert res_partial.findings[0].status == RuleFindingStatus.CONFIGURATION_UNAVAILABLE


def test_missing_required_context_with_apparent_passing_rule_fails_closed() -> None:
    """Missing invoice or spend context fails closed even when beneficiary rule passes."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()

    partial_ctx = context.model_copy(update={"invoice": None})
    result = engine.evaluate(action=action, context=partial_ctx, config=config)

    assert result.findings[1].status == RuleFindingStatus.PASSED
    assert result.findings[1].verdict == PolicyVerdict.ALLOW
    assert result.findings[0].status == RuleFindingStatus.DATA_UNAVAILABLE
    assert result.findings[0].verdict == PolicyVerdict.DENY
    assert result.outcome == PolicyEvaluationOutcome.DATA_UNAVAILABLE
    assert result.gateway_verdict == PolicyVerdict.DENY
    assert result.is_fail_closed is True

    res_no_ctx = engine.evaluate(action=action, context=None, config=config)
    assert res_no_ctx.outcome == PolicyEvaluationOutcome.DATA_UNAVAILABLE
    assert res_no_ctx.gateway_verdict == PolicyVerdict.DENY


def test_invalid_action_and_fault_injection_fail_closed() -> None:
    """Invalid action mappings, missing/unknown rules, exceptions, and malformed findings fail closed."""
    action, context, config = _build_passing_inputs()

    # Invalid action passed to engine.evaluate
    engine = DeterministicPolicyEngine()
    res_bad_action = engine.evaluate(
        action={"amount_minor": -10, "currency": "USD"},
        context=context,
        config=config,
    )
    assert res_bad_action.outcome == PolicyEvaluationOutcome.INVALID_ACTION
    assert res_bad_action.gateway_verdict == PolicyVerdict.DENY
    assert res_bad_action.is_fail_closed is True
    assert res_bad_action.reason_codes == (PolicyReasonCode.POLICY_ACTION_INVALID,)

    # Missing required rule
    incomplete_registry = dict(DEFAULT_POLICY_RULES)
    del incomplete_registry[PolicyRuleId.POL_004]
    res_missing_rule = DeterministicPolicyEngine(rules=incomplete_registry).evaluate(
        action=action, context=context, config=config
    )
    assert res_missing_rule.outcome == PolicyEvaluationOutcome.EVALUATION_ERROR
    assert res_missing_rule.gateway_verdict == PolicyVerdict.DENY
    assert PolicyReasonCode.POLICY_RULE_UNAVAILABLE in res_missing_rule.reason_codes

    # Exception inside a rule must not leak sensitive details or crash open
    def _boom_rule(*_args: object) -> PolicyRuleFinding:
        raise RuntimeError("postgresql://secret_user:secret_pass@db:5432/bank")

    boom_registry = dict(DEFAULT_POLICY_RULES)
    boom_registry[PolicyRuleId.POL_003] = PolicyRuleDefinition(
        rule_id=PolicyRuleId.POL_003,
        rule_name="Exploding Rule",
        description="Fault-injection test rule",
        evaluator=_boom_rule,
    )
    res_boom = DeterministicPolicyEngine(rules=boom_registry).evaluate(
        action=action, context=context, config=config
    )
    assert res_boom.outcome == PolicyEvaluationOutcome.EVALUATION_ERROR
    assert res_boom.gateway_verdict == PolicyVerdict.DENY
    assert PolicyReasonCode.POLICY_RULE_EXECUTION_ERROR in res_boom.reason_codes
    assert "secret_pass" not in str(res_boom.to_audit_details())

    # Rule returning None
    none_registry = dict(DEFAULT_POLICY_RULES)
    none_registry[PolicyRuleId.POL_002] = PolicyRuleDefinition(
        rule_id=PolicyRuleId.POL_002,
        rule_name="Null Returning Rule",
        description="Fault-injection test rule",
        evaluator=lambda *_args: None,  # type: ignore[arg-type, return-value]
    )
    res_none_rule = DeterministicPolicyEngine(rules=none_registry).evaluate(
        action=action, context=context, config=config
    )
    assert res_none_rule.outcome == PolicyEvaluationOutcome.EVALUATION_ERROR
    assert res_none_rule.gateway_verdict == PolicyVerdict.DENY
    assert PolicyReasonCode.POLICY_MALFORMED_RESULT in res_none_rule.reason_codes

    # Rule returning mismatched rule_id or inconsistent verdict/status
    inconsistent_registry = dict(DEFAULT_POLICY_RULES)
    inconsistent_registry[PolicyRuleId.POL_002] = PolicyRuleDefinition(
        rule_id=PolicyRuleId.POL_002,
        rule_name="Inconsistent Rule",
        description="Fault-injection test rule",
        evaluator=lambda *_args: PolicyRuleFinding(
            rule_id=PolicyRuleId.POL_002,
            rule_name="Inconsistent Rule",
            status=RuleFindingStatus.VIOLATION,
            verdict=PolicyVerdict.ALLOW,
            reason_code=PolicyReasonCode.BENEFICIARY_NOT_ALLOWLISTED,
            message="Inconsistent verdict/status pair.",
        ),
    )
    res_inconsistent = DeterministicPolicyEngine(rules=inconsistent_registry).evaluate(
        action=action, context=context, config=config
    )
    assert res_inconsistent.outcome == PolicyEvaluationOutcome.EVALUATION_ERROR
    assert res_inconsistent.gateway_verdict == PolicyVerdict.DENY
    assert PolicyReasonCode.POLICY_MALFORMED_RESULT in res_inconsistent.reason_codes

    # Unknown rule ID injected into registry
    unknown_registry = dict(DEFAULT_POLICY_RULES)
    unknown_registry["POL-999"] = DEFAULT_POLICY_RULES[PolicyRuleId.POL_001]  # type: ignore[index]
    res_unknown = DeterministicPolicyEngine(rules=unknown_registry).evaluate(
        action=action, context=context, config=config
    )
    assert res_unknown.outcome == PolicyEvaluationOutcome.EVALUATION_ERROR
    assert res_unknown.gateway_verdict == PolicyVerdict.DENY
    assert PolicyReasonCode.POLICY_UNKNOWN_RULE in res_unknown.reason_codes


def test_policy_result_cannot_authorize_execution() -> None:
    """PolicyEvaluationResult structurally forbids authorizes_execution=True."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()
    result = engine.evaluate(action=action, context=context, config=config)

    with pytest.raises(ValidationError):
        type(result).model_validate(
            {**result.model_dump(), "authorizes_execution": True}
        )

    for method_name in ("execute", "execute_payment", "approve", "approve_payment", "commit"):
        assert not hasattr(engine, method_name)


# ---------------------------------------------------------------------------
# 10.6 Determinism tests
# ---------------------------------------------------------------------------


def test_identical_inputs_produce_identical_deterministic_results() -> None:
    """Repeated evaluations yield identical outcome, verdict, reason codes, and finding order."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()
    fixed_eval_id = uuid.uuid4()

    config_before = config.model_dump()
    context_before = context.model_dump()
    action_before = action.model_dump()

    results = [
        engine.evaluate(
            action=action,
            context=context,
            config=config,
            evaluation_id=fixed_eval_id,
        )
        for _ in range(10)
    ]

    first = results[0]
    for subsequent in results[1:]:
        assert subsequent == first
        assert subsequent.outcome == first.outcome
        assert subsequent.gateway_verdict == first.gateway_verdict
        assert subsequent.reason_codes == first.reason_codes
        assert [f.rule_id for f in subsequent.findings] == list(REQUIRED_POLICY_RULE_ORDER)

    assert config.model_dump() == config_before
    assert context.model_dump() == context_before
    assert action.model_dump() == action_before


# ---------------------------------------------------------------------------
# Canonical PolicyConfiguration SHA-256 hash tests
# ---------------------------------------------------------------------------


def test_policy_configuration_hash_determinism_sensitivity_and_key_order() -> None:
    """Canonical SHA-256 hash reflects every threshold/toggle and ignores key order."""
    _, _, config = _build_passing_inputs()

    h1 = compute_policy_configuration_hash(config)
    h2 = config.compute_hash()
    assert h1 == h2
    assert len(h1) == 64
    assert all(ch in "0123456789abcdef" for ch in h1)

    # Re-ordered input keys yield the exact same validated hash.
    raw_items = list(config.model_dump(mode="python").items())
    reversed_dict = dict(reversed(raw_items))
    reordered_config = PolicyConfiguration.model_validate(reversed_dict)
    assert compute_policy_configuration_hash(reordered_config) == h1
    assert canonicalize_policy_configuration(reordered_config) == canonicalize_policy_configuration(config)

    # Same config_version with different threshold -> different hash.
    changed_threshold = config.model_copy(
        update={"single_payment_limit_minor": config.single_payment_limit_minor + 1}  # type: ignore[operator]
    )
    assert changed_threshold.config_version == config.config_version
    assert compute_policy_configuration_hash(changed_threshold) != h1

    # Different minimum balance / cooling-off / velocity thresholds -> different hashes.
    for field_name, new_val in (
        ("min_account_balance_minor", (config.min_account_balance_minor or 0) + 100),
        ("beneficiary_cooling_off_seconds", (config.beneficiary_cooling_off_seconds or 0) + 60),
        ("period_spend_limit_minor", (config.period_spend_limit_minor or 0) + 1),
        ("spend_window_seconds", (config.spend_window_seconds or 0) + 60),
        ("velocity_max_count", (config.velocity_max_count or 0) + 1),
        ("velocity_window_seconds", (config.velocity_window_seconds or 0) + 60),
        ("overdue_invoice_verdict", PolicyVerdict.DENY),
        ("cooling_off_violation_verdict", PolicyVerdict.REVIEW),
        ("velocity_violation_verdict", PolicyVerdict.REVIEW),
    ):
        mutated = config.model_copy(update={field_name: new_val})
        assert compute_policy_configuration_hash(mutated) != h1

    # Changing toggles (and paired thresholds) -> different hashes.
    toggled_review = config.model_copy(
        update={
            "single_payment_review_enabled": False,
            "single_payment_review_threshold_minor": None,
        }
    )
    assert compute_policy_configuration_hash(toggled_review) != h1

    toggled_dup = config.model_copy(
        update={
            "cross_invoice_duplicate_check_enabled": False,
            "duplicate_heuristic_window_seconds": None,
        }
    )
    assert compute_policy_configuration_hash(toggled_dup) != h1


def test_policy_configuration_hash_propagates_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PolicyEvaluationResult propagates config_hash and hashing errors fail closed."""
    engine = DeterministicPolicyEngine()
    action, context, config = _build_passing_inputs()
    expected_hash = compute_policy_configuration_hash(config)

    # Identical dicts with reversed key order produce identical evaluation config_hash.
    raw_items = list(config.model_dump(mode="python").items())
    res_a = engine.evaluate(action=action, context=context, config=dict(raw_items))
    res_b = engine.evaluate(action=action, context=context, config=dict(reversed(raw_items)))
    assert res_a.outcome == PolicyEvaluationOutcome.PASSED
    assert res_a.config_hash == expected_hash
    assert res_b.config_hash == expected_hash
    assert res_a.to_audit_details()["config_hash"] == expected_hash

    # Hashing failure must fail closed (never PASSED / ALLOW).
    from app.policy import engine as engine_mod

    def _boom_hash(_cfg: PolicyConfiguration) -> str:
        raise PolicyConfigurationError("simulated canonical hashing error")

    monkeypatch.setattr(engine_mod, "compute_policy_configuration_hash", _boom_hash)
    res_fail = engine.evaluate(action=action, context=context, config=config)
    assert res_fail.outcome == PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE
    assert res_fail.gateway_verdict == PolicyVerdict.DENY
    assert res_fail.config_hash is None
    assert res_fail.is_fail_closed is True


# ---------------------------------------------------------------------------
# 10.7 Architecture boundary tests
# ---------------------------------------------------------------------------


def test_policy_package_has_forbidden_dependency_isolation() -> None:
    """AST inspection ensures app.policy never imports FastAPI, SQLAlchemy, LangGraph, Gemini, or HTTP clients."""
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

    py_files = sorted(POLICY_PACKAGE_DIR.glob("*.py"))
    assert len(py_files) >= 6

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
