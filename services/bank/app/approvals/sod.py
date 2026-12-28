"""Separation of Duties (SoD) validators for Stage 4 actors (ADR 0011).

All comparisons operate strictly on trusted, server-verified
``Principal.principal_id`` values (and persisted immutable actor columns loaded
from PostgreSQL), never on client-supplied identity claims.

Finalized Owner Rules (Phase 4A Final Closure):
    Let ``P`` = proposer, ``GA`` = Gate A reviewer (present only when a Gate A
    review exists), ``A`` = human approver, ``R`` = Gate B reviewer,
    ``E`` = execution actor, ``Rev`` = reversal actor.

    - For payments requiring Gate A: ``P != GA``, ``P != A``, ``P != R``,
      ``GA != A``, ``GA != R``, ``A != R`` (three distinct ``approver`` IDs).
    - Execution: ``E != P``, ``E != A``, ``E != R``, and ``E != GA`` (if Gate A ran).
    - Reversal: ``Rev != E``, ``Rev != P``, ``Rev != A``, ``Rev != R``, and
      ``Rev != GA`` (if Gate A ran).
    - ``agent_service`` is permanently forbidden from approval, review,
      execution, and reversal duties.
"""

from app.auth import Permission, Principal, PrincipalType
from app.exceptions import AuthorizationRequiredError, SeparationOfDutiesError


def _require_non_empty_id(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SeparationOfDutiesError(
            f"Missing or empty actor identity for {label}.",
            rule_code="SOD_MISSING_ACTOR_IDENTITY",
        )
    return value


def _require_optional_non_empty_id(value: object, *, label: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_id(value, label=label)


def _require_principal(
    principal: object,
    *,
    allowed_types: frozenset[PrincipalType],
    required_permission: Permission,
    role_label: str,
) -> Principal:
    if not isinstance(principal, Principal):
        raise AuthorizationRequiredError(
            f"Authenticated Principal is required for {role_label}."
        )
    if principal.principal_type == PrincipalType.AGENT_SERVICE:
        raise SeparationOfDutiesError(
            f"AI agent_service is forbidden from performing {role_label}.",
            rule_code="SOD_AGENT_FORBIDDEN",
        )
    if principal.principal_type not in allowed_types:
        raise AuthorizationRequiredError(
            f"Principal type {principal.principal_type.value!r} is not permitted for {role_label}."
        )
    if required_permission not in principal.permissions:
        raise AuthorizationRequiredError(
            f"Principal lacks required permission {required_permission.value!r} for {role_label}."
        )
    _require_non_empty_id(principal.principal_id, label=role_label)
    return principal


def _assert_distinct(
    left_id: str,
    right_id: str,
    *,
    rule_code: str,
    message: str,
) -> None:
    if left_id == right_id:
        raise SeparationOfDutiesError(message, rule_code=rule_code)


def validate_approval_sod(
    *,
    proposer_id: str,
    approver_principal: Principal,
    gate_a_reviewer_id: str | None = None,
) -> None:
    """Enforce ``P != A`` and (when Gate A exists) ``GA != A`` and ``P != GA``."""
    approver = _require_principal(
        approver_principal,
        allowed_types=frozenset({PrincipalType.APPROVER}),
        required_permission=Permission.PAYMENTS_APPROVE,
        role_label="payment approval",
    )
    p_id = _require_non_empty_id(proposer_id, label="proposer (P)")
    ga_id = _require_optional_non_empty_id(gate_a_reviewer_id, label="Gate A reviewer (GA)")

    _assert_distinct(
        p_id,
        approver.principal_id,
        rule_code="SOD_PROPOSER_SELF_APPROVAL",
        message="Proposer cannot approve their own payment (P != A).",
    )
    if ga_id is not None:
        _assert_distinct(
            p_id,
            ga_id,
            rule_code="SOD_PROPOSER_SELF_GATE_A_REVIEW",
            message="Proposer cannot serve as Gate A reviewer (P != GA).",
        )
        _assert_distinct(
            ga_id,
            approver.principal_id,
            rule_code="SOD_GATE_A_CANNOT_APPROVE",
            message="Gate A reviewer cannot approve the same payment (GA != A).",
        )


def validate_gate_a_review_sod(
    *,
    proposer_id: str,
    reviewer_principal: Principal,
) -> None:
    """Enforce ``P != GA`` for Gate A exception review (``approver`` + ``payments:review``)."""
    reviewer = _require_principal(
        reviewer_principal,
        allowed_types=frozenset({PrincipalType.APPROVER}),
        required_permission=Permission.PAYMENTS_REVIEW,
        role_label="Gate A exception review",
    )
    p_id = _require_non_empty_id(proposer_id, label="proposer (P)")
    _assert_distinct(
        p_id,
        reviewer.principal_id,
        rule_code="SOD_PROPOSER_SELF_GATE_A_REVIEW",
        message="Proposer cannot clear their own Gate A exception review (P != GA).",
    )


def validate_gate_b_review_sod(
    *,
    proposer_id: str,
    approver_id: str,
    reviewer_principal: Principal,
    gate_a_reviewer_id: str | None = None,
) -> None:
    """Enforce ``P != R``, ``A != R``, and (when Gate A exists) ``GA != R``, ``P != GA``, ``GA != A``."""
    reviewer = _require_principal(
        reviewer_principal,
        allowed_types=frozenset({PrincipalType.APPROVER}),
        required_permission=Permission.PAYMENTS_REVIEW,
        role_label="Gate B pre-execution review",
    )
    p_id = _require_non_empty_id(proposer_id, label="proposer (P)")
    a_id = _require_non_empty_id(approver_id, label="approver (A)")
    ga_id = _require_optional_non_empty_id(gate_a_reviewer_id, label="Gate A reviewer (GA)")

    _assert_distinct(
        p_id,
        a_id,
        rule_code="SOD_PROPOSER_SELF_APPROVAL",
        message="Proposer and approver must be distinct (P != A).",
    )
    _assert_distinct(
        p_id,
        reviewer.principal_id,
        rule_code="SOD_PROPOSER_SELF_GATE_B_REVIEW",
        message="Proposer cannot perform Gate B review on their own payment (P != R).",
    )
    _assert_distinct(
        a_id,
        reviewer.principal_id,
        rule_code="SOD_APPROVER_SELF_REVIEW",
        message="Approver cannot perform Gate B review on their own approval (A != R).",
    )
    if ga_id is not None:
        _assert_distinct(
            p_id,
            ga_id,
            rule_code="SOD_PROPOSER_SELF_GATE_A_REVIEW",
            message="Proposer and Gate A reviewer must be distinct (P != GA).",
        )
        _assert_distinct(
            ga_id,
            a_id,
            rule_code="SOD_GATE_A_CANNOT_APPROVE",
            message="Gate A reviewer and approver must be distinct (GA != A).",
        )
        _assert_distinct(
            ga_id,
            reviewer.principal_id,
            rule_code="SOD_GATE_A_CANNOT_GATE_B_REVIEW",
            message="Gate A reviewer cannot perform Gate B review on the same payment (GA != R).",
        )


def validate_execution_sod(
    *,
    proposer_id: str,
    approver_id: str,
    gate_b_reviewer_id: str,
    executor_principal: Principal,
    gate_a_reviewer_id: str | None = None,
) -> None:
    """Enforce all execution SoD rules: ``E != P/A/R/GA`` and all upstream distinctness rules."""
    executor = _require_principal(
        executor_principal,
        allowed_types=frozenset({PrincipalType.OPERATOR, PrincipalType.ADMIN}),
        required_permission=Permission.PAYMENTS_EXECUTE,
        role_label="payment execution",
    )
    p_id = _require_non_empty_id(proposer_id, label="proposer (P)")
    a_id = _require_non_empty_id(approver_id, label="approver (A)")
    r_id = _require_non_empty_id(gate_b_reviewer_id, label="Gate B reviewer (R)")
    ga_id = _require_optional_non_empty_id(gate_a_reviewer_id, label="Gate A reviewer (GA)")

    _assert_distinct(
        p_id, a_id, rule_code="SOD_PROPOSER_SELF_APPROVAL", message="P != A violated."
    )
    _assert_distinct(
        p_id, r_id, rule_code="SOD_PROPOSER_SELF_GATE_B_REVIEW", message="P != R violated."
    )
    _assert_distinct(
        a_id, r_id, rule_code="SOD_APPROVER_SELF_REVIEW", message="A != R violated."
    )
    _assert_distinct(
        executor.principal_id,
        p_id,
        rule_code="SOD_PROPOSER_CANNOT_EXECUTE",
        message="Proposer cannot execute their own payment (E != P).",
    )
    _assert_distinct(
        executor.principal_id,
        a_id,
        rule_code="SOD_APPROVER_CANNOT_EXECUTE",
        message="Approver cannot execute a payment they approved (E != A).",
    )
    _assert_distinct(
        executor.principal_id,
        r_id,
        rule_code="SOD_REVIEWER_CANNOT_EXECUTE",
        message="Gate B reviewer cannot execute a payment they cleared (E != R).",
    )
    if ga_id is not None:
        _assert_distinct(
            p_id, ga_id, rule_code="SOD_PROPOSER_SELF_GATE_A_REVIEW", message="P != GA violated."
        )
        _assert_distinct(
            ga_id, a_id, rule_code="SOD_GATE_A_CANNOT_APPROVE", message="GA != A violated."
        )
        _assert_distinct(
            ga_id, r_id, rule_code="SOD_GATE_A_CANNOT_GATE_B_REVIEW", message="GA != R violated."
        )
        _assert_distinct(
            executor.principal_id,
            ga_id,
            rule_code="SOD_GATE_A_REVIEWER_CANNOT_EXECUTE",
            message="Gate A reviewer cannot execute a payment they cleared (E != GA).",
        )


def validate_reversal_sod(
    *,
    proposer_id: str,
    approver_id: str,
    gate_b_reviewer_id: str,
    executor_id: str,
    reversal_principal: Principal,
    gate_a_reviewer_id: str | None = None,
) -> None:
    """Enforce reversal SoD: ``Rev != E, P, A, R`` and (if Gate A exists) ``Rev != GA``."""
    reverser = _require_principal(
        reversal_principal,
        allowed_types=frozenset({PrincipalType.ADMIN}),
        required_permission=Permission.PAYMENTS_REVERSE,
        role_label="payment reversal",
    )
    p_id = _require_non_empty_id(proposer_id, label="proposer (P)")
    a_id = _require_non_empty_id(approver_id, label="approver (A)")
    r_id = _require_non_empty_id(gate_b_reviewer_id, label="Gate B reviewer (R)")
    e_id = _require_non_empty_id(executor_id, label="execution actor (E)")
    ga_id = _require_optional_non_empty_id(gate_a_reviewer_id, label="Gate A reviewer (GA)")

    _assert_distinct(
        reverser.principal_id,
        e_id,
        rule_code="SOD_EXECUTOR_CANNOT_REVERSE",
        message="Execution actor cannot reverse the same payment (Rev != E).",
    )
    _assert_distinct(
        reverser.principal_id,
        p_id,
        rule_code="SOD_PROPOSER_CANNOT_REVERSE",
        message="Proposer cannot reverse their own payment (Rev != P).",
    )
    _assert_distinct(
        reverser.principal_id,
        a_id,
        rule_code="SOD_APPROVER_CANNOT_REVERSE",
        message="Approver cannot reverse a payment they approved (Rev != A).",
    )
    _assert_distinct(
        reverser.principal_id,
        r_id,
        rule_code="SOD_REVIEWER_CANNOT_REVERSE",
        message="Gate B reviewer cannot reverse a payment they reviewed (Rev != R).",
    )
    if ga_id is not None:
        _assert_distinct(
            reverser.principal_id,
            ga_id,
            rule_code="SOD_GATE_A_REVIEWER_CANNOT_REVERSE",
            message="Gate A reviewer cannot reverse a payment they reviewed (Rev != GA).",
        )
