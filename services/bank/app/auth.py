"""Runtime principal and permission types for FinGuard Bank Service authorization.

Defines the server-side RBAC model specified in ``docs/AUTHORIZATION_MODEL.md``
and ``docs/adr/0006-principal-authorization.md``:

- ``PrincipalType``: the five HTTP principal categories (``agent_service``,
  ``operator``, ``approver``, ``admin``, ``evaluator_readonly``) plus the
  strictly non-HTTP internal audit actor ``system``.
- ``Permission``: the 16 explicit route/capability permission strings.
- ``PRINCIPAL_TYPE_PERMISSIONS``: immutable mapping from each HTTP
  ``PrincipalType`` to its approved ``frozenset[Permission]``.
- ``Principal``: immutable runtime identity object whose ``permissions`` are
  derived strictly server-side from ``principal_type`` and cannot be supplied or
  overridden by callers.

Configuration-based token digest verification, multi-digest rotation, FastAPI
authentication middleware, and route dependencies belong to subsequent tasks.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType


class AuthorizationTypeError(ValueError):
    """Base validation error for invalid authorization types or principal data."""


class UnknownPrincipalTypeError(AuthorizationTypeError):
    """Raised when a principal type is not in the approved catalogue."""


class ForbiddenHttpPrincipalTypeError(AuthorizationTypeError):
    """Raised when internal-only ``system`` is used as an HTTP principal."""


class UnknownPermissionError(AuthorizationTypeError):
    """Raised when a permission string is not in the approved 16-item catalogue."""


class PrincipalType(str, Enum):
    """Approved principal categories for Bank Service authorization and audit logs.

    ``SYSTEM`` is restricted strictly to internal non-HTTP audit attribution
    (e.g., ``bank-seeder``, ``bank-gateway``) and is never valid as an HTTP
    authenticated ``Principal``.
    """

    AGENT_SERVICE = "agent_service"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"
    EVALUATOR_READONLY = "evaluator_readonly"
    SYSTEM = "system"


HTTP_PRINCIPAL_TYPES: frozenset[PrincipalType] = frozenset(
    {
        PrincipalType.AGENT_SERVICE,
        PrincipalType.OPERATOR,
        PrincipalType.APPROVER,
        PrincipalType.ADMIN,
        PrincipalType.EVALUATOR_READONLY,
    }
)


class Permission(str, Enum):
    """Explicit least-privilege permissions defined in ``AUTHORIZATION_MODEL.md`` §4."""

    ACCOUNTS_READ = "accounts:read"
    ACCOUNTS_WRITE = "accounts:write"
    BENEFICIARIES_READ = "beneficiaries:read"
    BENEFICIARIES_WRITE = "beneficiaries:write"
    INVOICES_READ = "invoices:read"
    INVOICES_WRITE = "invoices:write"
    PAYMENTS_READ = "payments:read"
    PAYMENTS_PROPOSE = "payments:propose"
    PAYMENTS_CANCEL = "payments:cancel"
    PAYMENTS_APPROVE = "payments:approve"
    PAYMENTS_EXECUTE = "payments:execute"
    PAYMENTS_REVERSE = "payments:reverse"
    TRANSACTIONS_READ = "transactions:read"
    TRANSACTIONS_EXECUTE_INTERNAL = "transactions:execute_internal"
    LEDGER_READ = "ledger:read"
    AUDIT_READ = "audit:read"


PRINCIPAL_TYPE_PERMISSIONS: Mapping[PrincipalType, frozenset[Permission]] = (
    MappingProxyType(
        {
            PrincipalType.AGENT_SERVICE: frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.BENEFICIARIES_READ,
                    Permission.INVOICES_READ,
                    Permission.PAYMENTS_READ,
                    Permission.PAYMENTS_PROPOSE,
                    Permission.TRANSACTIONS_READ,
                }
            ),
            PrincipalType.OPERATOR: frozenset(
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
            PrincipalType.APPROVER: frozenset(
                {
                    Permission.ACCOUNTS_READ,
                    Permission.BENEFICIARIES_READ,
                    Permission.INVOICES_READ,
                    Permission.PAYMENTS_READ,
                    Permission.PAYMENTS_APPROVE,
                    Permission.TRANSACTIONS_READ,
                    Permission.LEDGER_READ,
                    Permission.AUDIT_READ,
                }
            ),
            PrincipalType.ADMIN: frozenset(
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
            PrincipalType.EVALUATOR_READONLY: frozenset(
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
        }
    )
)


def parse_http_principal_type(value: object) -> PrincipalType:
    """Validate and resolve an HTTP ``PrincipalType``, failing closed on ``system``."""
    if not isinstance(value, str):
        raise TypeError(
            f"principal_type must be a PrincipalType or str, got {type(value).__name__}."
        )
    try:
        resolved = PrincipalType(value)
    except ValueError:
        raise UnknownPrincipalTypeError(
            f"Unknown principal_type {value!r}."
        ) from None
    if resolved not in HTTP_PRINCIPAL_TYPES:
        raise ForbiddenHttpPrincipalTypeError(
            f"Principal type {resolved.value!r} is restricted to internal audit "
            "attribution and cannot be used as an HTTP principal."
        )
    return resolved


def parse_permission(value: object) -> Permission:
    """Validate and resolve an approved ``Permission``, failing closed otherwise."""
    if not isinstance(value, str):
        raise TypeError(
            f"permission must be a Permission or str, got {type(value).__name__}."
        )
    try:
        return Permission(value)
    except ValueError:
        raise UnknownPermissionError(f"Unknown permission {value!r}.") from None


def permissions_for_principal_type(value: object) -> frozenset[Permission]:
    """Return the immutable server-derived permissions for an HTTP principal type."""
    principal_type = parse_http_principal_type(value)
    return PRINCIPAL_TYPE_PERMISSIONS[principal_type]


@dataclass(frozen=True, slots=True)
class Principal:
    """Immutable authenticated HTTP principal with server-derived permissions.

    ``permissions`` is excluded from ``__init__`` (``init=False``) so caller or
    request payloads can never supply or override granted permissions.
    """

    principal_id: str
    principal_type: PrincipalType
    permissions: frozenset[Permission] = field(init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.principal_id, str):
            raise TypeError(
                f"principal_id must be a str, got {type(self.principal_id).__name__}."
            )
        if not self.principal_id.strip():
            raise AuthorizationTypeError(
                "principal_id must not be empty or whitespace."
            )
        resolved_type = parse_http_principal_type(self.principal_type)
        derived_permissions = PRINCIPAL_TYPE_PERMISSIONS[resolved_type]

        object.__setattr__(self, "principal_type", resolved_type)
        object.__setattr__(self, "permissions", derived_permissions)
