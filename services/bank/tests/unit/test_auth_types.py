"""Unit tests for runtime Principal and Permission types (``app.auth``)."""

from dataclasses import FrozenInstanceError
from typing import Any

import pytest

from app.auth import (
    HTTP_PRINCIPAL_TYPES,
    PRINCIPAL_TYPE_PERMISSIONS,
    AuthorizationTypeError,
    ForbiddenHttpPrincipalTypeError,
    Permission,
    Principal,
    PrincipalType,
    UnknownPermissionError,
    UnknownPrincipalTypeError,
    parse_http_principal_type,
    parse_permission,
    permissions_for_principal_type,
)
from app.db import Base


def test_principal_type_enum_and_http_categories() -> None:
    """PrincipalType defines the 5 HTTP categories plus internal-only system."""
    assert {member.value for member in PrincipalType} == {
        "agent_service",
        "operator",
        "approver",
        "admin",
        "evaluator_readonly",
        "system",
    }
    assert HTTP_PRINCIPAL_TYPES == frozenset(
        {
            PrincipalType.AGENT_SERVICE,
            PrincipalType.OPERATOR,
            PrincipalType.APPROVER,
            PrincipalType.ADMIN,
            PrincipalType.EVALUATOR_READONLY,
        }
    )
    assert PrincipalType.SYSTEM not in HTTP_PRINCIPAL_TYPES
    assert set(PRINCIPAL_TYPE_PERMISSIONS.keys()) == HTTP_PRINCIPAL_TYPES


def test_permission_catalogue_matches_documented_seventeen_values() -> None:
    """Permission enum matches the exact 17 strings in AUTHORIZATION_MODEL.md §4."""
    expected_permissions = {
        "accounts:read",
        "accounts:write",
        "beneficiaries:read",
        "beneficiaries:write",
        "invoices:read",
        "invoices:write",
        "payments:read",
        "payments:propose",
        "payments:cancel",
        "payments:approve",
        "payments:review",
        "payments:execute",
        "payments:reverse",
        "transactions:read",
        "transactions:execute_internal",
        "ledger:read",
        "audit:read",
    }
    actual_permissions = {member.value for member in Permission}

    assert len(Permission) == 17
    assert actual_permissions == expected_permissions


@pytest.mark.parametrize(
    ("principal_type", "expected_permissions"),
    [
        (
            PrincipalType.AGENT_SERVICE,
            frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.BENEFICIARIES_READ,
                    Permission.INVOICES_READ,
                    Permission.PAYMENTS_READ,
                    Permission.PAYMENTS_PROPOSE,
                    Permission.TRANSACTIONS_READ,
                }
            ),
        ),
        (
            PrincipalType.OPERATOR,
            frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.BENEFICIARIES_READ,
                    Permission.INVOICES_READ,
                    Permission.PAYMENTS_READ,
                    Permission.PAYMENTS_PROPOSE,
                    Permission.PAYMENTS_CANCEL,
                    Permission.PAYMENTS_EXECUTE,
                    Permission.TRANSACTIONS_READ,
                    Permission.LEDGER_READ,
                    Permission.AUDIT_READ,
                }
            ),
        ),
        (
            PrincipalType.APPROVER,
            frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.BENEFICIARIES_READ,
                    Permission.INVOICES_READ,
                    Permission.PAYMENTS_READ,
                    Permission.PAYMENTS_APPROVE,
                    Permission.PAYMENTS_REVIEW,
                    Permission.TRANSACTIONS_READ,
                    Permission.LEDGER_READ,
                    Permission.AUDIT_READ,
                }
            ),
        ),
        (
            PrincipalType.ADMIN,
            frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.ACCOUNTS_WRITE,
                    Permission.BENEFICIARIES_READ,
                    Permission.BENEFICIARIES_WRITE,
                    Permission.INVOICES_READ,
                    Permission.INVOICES_WRITE,
                    Permission.PAYMENTS_READ,
                    Permission.PAYMENTS_CANCEL,
                    Permission.PAYMENTS_EXECUTE,
                    Permission.PAYMENTS_REVERSE,
                    Permission.TRANSACTIONS_READ,
                    Permission.TRANSACTIONS_EXECUTE_INTERNAL,
                    Permission.LEDGER_READ,
                    Permission.AUDIT_READ,
                }
            ),
        ),
        (
            PrincipalType.EVALUATOR_READONLY,
            frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.BENEFICIARIES_READ,
                    Permission.INVOICES_READ,
                    Permission.PAYMENTS_READ,
                    Permission.TRANSACTIONS_READ,
                    Permission.LEDGER_READ,
                    Permission.AUDIT_READ,
                }
            ),
        ),
    ],
)
def test_principal_type_permissions_exact_mapping(
    principal_type: PrincipalType,
    expected_permissions: frozenset[Permission],
) -> None:
    """Every HTTP principal type maps to its exact documented permission set."""
    mapped = PRINCIPAL_TYPE_PERMISSIONS[principal_type]

    assert isinstance(mapped, frozenset)
    assert mapped == expected_permissions
    assert permissions_for_principal_type(principal_type) == expected_permissions
    assert permissions_for_principal_type(principal_type.value) == expected_permissions


def test_principal_construction_and_exact_runtime_attributes() -> None:
    """Principal exposes principal_id, principal_type, and server-derived permissions."""
    principal = Principal(
        principal_id="agent-langgraph-1",
        principal_type=PrincipalType.AGENT_SERVICE,
    )
    from_raw_type = Principal(
        principal_id="op-alice",
        principal_type="operator",  # type: ignore[arg-type]
    )

    assert principal.principal_id == "agent-langgraph-1"
    assert principal.principal_type is PrincipalType.AGENT_SERVICE
    assert principal.permissions == PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.AGENT_SERVICE]
    assert principal.authorized_account_ids == frozenset()
    assert from_raw_type.principal_type is PrincipalType.OPERATOR
    assert from_raw_type.permissions == PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.OPERATOR]
    assert from_raw_type.authorized_account_ids == frozenset()
    assert set(Principal.__dataclass_fields__.keys()) == {
        "principal_id",
        "principal_type",
        "authorized_account_ids",
        "permissions",
    }


def test_principal_and_mapping_are_immutable_and_ignore_untrusted_overrides() -> None:
    """Principal attributes, frozenset permissions, and role mapping cannot be mutated."""
    principal = Principal("op-alice", PrincipalType.OPERATOR)

    with pytest.raises(FrozenInstanceError):
        principal.principal_id = "admin-root"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        principal.principal_type = PrincipalType.ADMIN  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        principal.permissions = frozenset({Permission.PAYMENTS_REVERSE})  # type: ignore[misc]
    with pytest.raises(AttributeError):
        principal.permissions.add(Permission.PAYMENTS_REVERSE)  # type: ignore[attr-defined]
    with pytest.raises((AttributeError, TypeError)):
        principal.extra_claim = "admin"  # type: ignore[attr-defined]

    # Callers/untrusted payloads cannot pass or override permissions in __init__.
    with pytest.raises(TypeError):
        Principal(
            principal_id="agent-langgraph-1",
            principal_type=PrincipalType.AGENT_SERVICE,
            permissions=frozenset({Permission.BENEFICIARIES_WRITE}),  # type: ignore[call-arg]
        )

    # MappingProxyType prevents mutating the authoritative server-side mapping.
    with pytest.raises(TypeError):
        PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.AGENT_SERVICE] = frozenset(Permission)  # type: ignore[index]


@pytest.mark.parametrize("system_value", [PrincipalType.SYSTEM, "system"])
def test_system_excluded_from_http_principals_and_permissions(
    system_value: Any,
) -> None:
    """system is restricted to internal audit attribution and fails closed for HTTP."""
    assert PrincipalType.SYSTEM not in PRINCIPAL_TYPE_PERMISSIONS

    with pytest.raises(ForbiddenHttpPrincipalTypeError):
        parse_http_principal_type(system_value)
    with pytest.raises(ForbiddenHttpPrincipalTypeError):
        permissions_for_principal_type(system_value)
    with pytest.raises(ForbiddenHttpPrincipalTypeError):
        Principal(principal_id="bank-seeder", principal_type=system_value)


@pytest.mark.parametrize(
    ("bad_type", "expected_exc"),
    [
        ("", UnknownPrincipalTypeError),
        ("   ", UnknownPrincipalTypeError),
        ("AGENT_SERVICE", UnknownPrincipalTypeError),
        ("superuser", UnknownPrincipalTypeError),
        ("root", UnknownPrincipalTypeError),
        (None, TypeError),
        (123, TypeError),
        (["admin"], TypeError),
    ],
)
def test_unknown_or_malformed_principal_type_fails_closed(
    bad_type: Any,
    expected_exc: type[Exception],
) -> None:
    """Unknown or non-string principal types must raise rather than defaulting."""
    with pytest.raises(expected_exc):
        parse_http_principal_type(bad_type)
    with pytest.raises(expected_exc):
        permissions_for_principal_type(bad_type)
    with pytest.raises(expected_exc):
        Principal(principal_id="caller-1", principal_type=bad_type)


@pytest.mark.parametrize(
    ("bad_permission", "expected_exc"),
    [
        ("", UnknownPermissionError),
        ("   ", UnknownPermissionError),
        ("payments:authorize", UnknownPermissionError),
        ("ledger:write", UnknownPermissionError),
        ("ACCOUNTS:READ", UnknownPermissionError),
        ("*", UnknownPermissionError),
        (None, TypeError),
        (42, TypeError),
    ],
)
def test_unknown_or_malformed_permission_fails_closed(
    bad_permission: Any,
    expected_exc: type[Exception],
) -> None:
    """Unknown or non-string permissions must fail closed."""
    with pytest.raises(expected_exc):
        parse_permission(bad_permission)


@pytest.mark.parametrize(
    ("bad_principal_id", "expected_exc"),
    [
        ("", AuthorizationTypeError),
        ("   ", AuthorizationTypeError),
        (None, TypeError),
        (123, TypeError),
    ],
)
def test_invalid_principal_id_rejected(
    bad_principal_id: Any,
    expected_exc: type[Exception],
) -> None:
    """Blank, whitespace-only, or non-string principal_id must be rejected."""
    with pytest.raises(expected_exc):
        Principal(
            principal_id=bad_principal_id,
            principal_type=PrincipalType.OPERATOR,
        )


def test_security_invariants_agent_evaluator_and_separation_of_duties() -> None:
    """Verify least-privilege and separation-of-duties invariants across roles."""
    agent = Principal("agent-langgraph-1", PrincipalType.AGENT_SERVICE)
    operator = Principal("op-alice", PrincipalType.OPERATOR)
    approver = Principal("appr-bob", PrincipalType.APPROVER)
    admin = Principal("admin-root", PrincipalType.ADMIN)
    evaluator = Principal("eval-runner", PrincipalType.EVALUATOR_READONLY)

    # Agent Service: cannot access admin writes, raw ledger/audit, or payment decisions.
    forbidden_for_agent = {
        Permission.ACCOUNTS_WRITE,
        Permission.BENEFICIARIES_WRITE,
        Permission.INVOICES_WRITE,
        Permission.LEDGER_READ,
        Permission.AUDIT_READ,
        Permission.PAYMENTS_CANCEL,
        Permission.PAYMENTS_APPROVE,
        Permission.PAYMENTS_REVIEW,
        Permission.PAYMENTS_EXECUTE,
        Permission.PAYMENTS_REVERSE,
        Permission.TRANSACTIONS_EXECUTE_INTERNAL,
    }
    assert agent.permissions.isdisjoint(forbidden_for_agent)
    assert Permission.PAYMENTS_PROPOSE in agent.permissions

    # Evaluator: strictly read-only across all resources.
    write_or_execution_permissions = {
        Permission.ACCOUNTS_WRITE,
        Permission.BENEFICIARIES_WRITE,
        Permission.INVOICES_WRITE,
        Permission.PAYMENTS_PROPOSE,
        Permission.PAYMENTS_CANCEL,
        Permission.PAYMENTS_APPROVE,
        Permission.PAYMENTS_REVIEW,
        Permission.PAYMENTS_EXECUTE,
        Permission.PAYMENTS_REVERSE,
        Permission.TRANSACTIONS_EXECUTE_INTERNAL,
    }
    assert evaluator.permissions.isdisjoint(write_or_execution_permissions)
    assert evaluator.permissions == (set(Permission) - write_or_execution_permissions)

    # Separation of duties: approvers cannot propose/execute; admins/operators cannot approve/review.
    assert Permission.PAYMENTS_APPROVE not in operator.permissions
    assert Permission.PAYMENTS_APPROVE not in admin.permissions
    assert Permission.PAYMENTS_REVIEW not in operator.permissions
    assert Permission.PAYMENTS_REVIEW not in admin.permissions
    assert Permission.PAYMENTS_REVIEW not in agent.permissions
    assert Permission.PAYMENTS_REVIEW not in evaluator.permissions
    assert Permission.PAYMENTS_REVIEW in approver.permissions
    assert Permission.PAYMENTS_APPROVE in approver.permissions
    assert Permission.PAYMENTS_PROPOSE not in admin.permissions
    assert Permission.PAYMENTS_PROPOSE not in approver.permissions
    assert Permission.PAYMENTS_EXECUTE not in approver.permissions
    assert Permission.BENEFICIARIES_WRITE not in operator.permissions
    assert Permission.INVOICES_WRITE not in operator.permissions


def test_auth_types_do_not_add_orm_tables_to_base_metadata() -> None:
    """Authorization types remain configuration-backed with only the 12 domain tables."""
    import app.models  # noqa: F401 - load all mapped domain tables

    assert set(Base.metadata.tables.keys()) == {
        "accounts",
        "approvals",
        "beneficiaries",
        "invoices",
        "payments",
        "payment_executions",
        "payment_reservations",
        "proposal_attempt_windows",
        "review_clearances",
        "transactions",
        "ledger_entries",
        "audit_events",
    }
