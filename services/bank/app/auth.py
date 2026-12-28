"""Runtime principal and permission types for FinGuard Bank Service authorization.

Defines the server-side RBAC model specified in ``docs/AUTHORIZATION_MODEL.md``
and ``docs/adr/0006-principal-authorization.md``:

- ``PrincipalType``: the five HTTP principal categories (``agent_service``,
  ``operator``, ``approver``, ``admin``, ``evaluator_readonly``) plus the
  strictly non-HTTP internal audit actor ``system``.
- ``Permission``: the 17 explicit route/capability permission strings
  (16 Stage 2/3 permissions plus ``payments:review`` per ADR 0006 Amendment).
- ``PRINCIPAL_TYPE_PERMISSIONS``: immutable mapping from each HTTP
  ``PrincipalType`` to its approved ``frozenset[Permission]``.
- ``Principal``: immutable runtime identity object whose ``permissions`` are
  derived strictly server-side from ``principal_type`` and cannot be supplied or
  overridden by callers.

Configuration-based token digest verification and multi-digest rotation are
implemented via ``BearerTokenVerifier`` using SHA-256 hex digests and
``hmac.compare_digest``. Reusable FastAPI dependency injection is provided by
``get_bearer_token_verifier``, ``get_current_principal``, and
``require_permission``; applying permissions to production routes and Security
Gateway checks belong to subsequent tasks.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import logging
import threading
from types import MappingProxyType
from typing import TYPE_CHECKING
import uuid

from fastapi import Depends, HTTPException, Request, status

if TYPE_CHECKING:
    from app.config import Settings

logger = logging.getLogger(__name__)

_HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdef")
_verifier_init_lock = threading.Lock()


class AuthorizationTypeError(ValueError):
    """Base validation error for invalid authorization types or principal data."""


class UnknownPrincipalTypeError(AuthorizationTypeError):
    """Raised when a principal type is not in the approved catalogue."""


class ForbiddenHttpPrincipalTypeError(AuthorizationTypeError):
    """Raised when internal-only ``system`` is used as an HTTP principal."""


class UnknownPermissionError(AuthorizationTypeError):
    """Raised when a permission string is not in the approved 17-item catalogue."""


class AuthenticationConfigError(AuthorizationTypeError):
    """Raised when bearer-token configuration is malformed or ambiguous."""


class AuthenticationError(HTTPException):
    """Fail-closed HTTP 401 authentication error with zero credential leakage."""

    def __init__(self) -> None:
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


class AuthorizationError(HTTPException):
    """Fail-closed HTTP 403 authorization error without leaking role/permission config."""

    def __init__(self) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions.",
        )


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
    PAYMENTS_REVIEW = "payments:review"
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
                    Permission.PAYMENTS_REVIEW,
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


def _normalize_principal_authorized_accounts(
    value: object,
) -> frozenset[uuid.UUID]:
    """Validate an immutable set of UUIDs for Principal.authorized_account_ids."""
    if value is None or isinstance(value, (str, bytes, bytearray, dict)) or not isinstance(
        value, (frozenset, set, tuple, list)
    ):
        raise AuthorizationTypeError(
            "authorized_account_ids must be a collection of uuid.UUID values."
        )
    parsed: set[uuid.UUID] = set()
    for item in value:
        if not isinstance(item, uuid.UUID):
            raise AuthorizationTypeError(
                "Each authorized_account_ids entry on Principal must be a uuid.UUID."
            )
        parsed.add(item)
    return frozenset(parsed)


def _parse_configured_authorized_account_ids(
    raw_accounts: object,
) -> frozenset[uuid.UUID]:
    """Parse and validate server-configured authorized_account_ids fail-closed."""
    if raw_accounts is None:
        return frozenset()
    if isinstance(raw_accounts, (str, bytes, bytearray, dict)) or not isinstance(
        raw_accounts, (Sequence, set, frozenset)
    ):
        raise AuthenticationConfigError(
            "Configured authorized_account_ids must be a sequence or set of valid UUIDs."
        )
    parsed: set[uuid.UUID] = set()
    for item in raw_accounts:
        if isinstance(item, uuid.UUID):
            parsed.add(item)
        elif isinstance(item, str):
            stripped = item.strip()
            if not stripped:
                raise AuthenticationConfigError(
                    "Configured authorized_account_ids entries must be valid UUIDs."
                )
            try:
                parsed.add(uuid.UUID(stripped))
            except ValueError as exc:
                raise AuthenticationConfigError(
                    "Configured authorized_account_ids entries must be valid UUIDs."
                ) from exc
        else:
            raise AuthenticationConfigError(
                "Configured authorized_account_ids entries must be valid UUIDs."
            )
    return frozenset(parsed)


@dataclass(frozen=True, slots=True)
class Principal:
    """Immutable authenticated HTTP principal with server-derived permissions.

    ``permissions`` is excluded from ``__init__`` (``init=False``) so caller or
    request payloads can never supply or override granted permissions.
    ``authorized_account_ids`` defaults to an empty ``frozenset()`` (authorizing
    zero source accounts) and is populated strictly from server configuration.
    """

    principal_id: str
    principal_type: PrincipalType
    authorized_account_ids: frozenset[uuid.UUID] = frozenset()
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
        frozen_accounts = _normalize_principal_authorized_accounts(
            self.authorized_account_ids
        )

        object.__setattr__(self, "principal_type", resolved_type)
        object.__setattr__(self, "authorized_account_ids", frozen_accounts)
        object.__setattr__(self, "permissions", derived_permissions)


def validate_sha256_hex_digest(value: object) -> str:
    """Validate a 64-character lowercase hexadecimal SHA-256 digest.

    Never includes the supplied value in error messages so accidental
    plaintext tokens in configuration are not exposed.
    """
    if not isinstance(value, str):
        raise AuthenticationConfigError("Token digest must be a string.")
    if len(value) != 64 or not all(ch in _HEX_DIGITS for ch in value):
        raise AuthenticationConfigError(
            "Token digest must be a 64-character lowercase hexadecimal SHA-256 digest."
        )
    return value


def hash_bearer_token(token: str) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a bearer token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def extract_bearer_token(authorization_header: object) -> str:
    """Extract an opaque bearer token from an Authorization header value.

    Fails closed with ``AuthenticationError`` (HTTP 401) on missing,
    non-string, non-Bearer, empty, whitespace-containing, or non-printable
    headers without logging or echoing header contents.
    """
    if not isinstance(authorization_header, str):
        logger.warning("Bearer token authentication failed.")
        raise AuthenticationError()

    scheme, sep, token = authorization_header.partition(" ")
    if (
        sep != " "
        or scheme.lower() != "bearer"
        or not token
        or not token.isprintable()
        or any(ch.isspace() for ch in token)
    ):
        logger.warning("Bearer token authentication failed.")
        raise AuthenticationError()

    return token


def _extract_digest_value(raw_digest: object) -> str:
    """Read a digest string from ``SecretStr`` or ``str`` and validate SHA-256 hex."""
    get_secret = getattr(raw_digest, "get_secret_value", None)
    digest_value = get_secret() if callable(get_secret) else raw_digest
    return validate_sha256_hex_digest(digest_value)


class BearerTokenVerifier:
    """Configuration-backed verifier mapping SHA-256 token digests to Principals.

    Each configured entry binds one or more validated SHA-256 hex digests to a
    ``(principal_id, principal_type)`` pair. Incoming tokens are hashed with
    SHA-256 and compared via ``hmac.compare_digest``; permissions are derived
    strictly server-side from ``PRINCIPAL_TYPE_PERMISSIONS``.
    """

    def __init__(self, principal_configs: Sequence[object]) -> None:
        entries: list[tuple[str, Principal]] = []
        seen_principals: set[str] = set()
        seen_digests: set[str] = set()

        for config_item in principal_configs:
            principal_id = getattr(config_item, "principal_id", None)
            principal_type = getattr(config_item, "principal_type", None)
            raw_digests = getattr(config_item, "token_digests", None)
            raw_authorized_accounts = getattr(
                config_item, "authorized_account_ids", ()
            )

            if not isinstance(principal_id, str) or not principal_id.strip():
                raise AuthenticationConfigError(
                    "Configured principal_id must be a non-empty string."
                )
            if principal_id in seen_principals:
                raise AuthenticationConfigError(
                    f"Duplicate principal_id {principal_id!r} in auth configuration."
                )
            seen_principals.add(principal_id)

            authorized_accounts = _parse_configured_authorized_account_ids(
                raw_authorized_accounts
            )
            principal = Principal(
                principal_id=principal_id,
                principal_type=principal_type,  # type: ignore[arg-type]
                authorized_account_ids=authorized_accounts,
            )

            if (
                raw_digests is None
                or isinstance(raw_digests, (str, bytes))
                or not isinstance(raw_digests, Sequence)
                or len(raw_digests) == 0
            ):
                raise AuthenticationConfigError(
                    "Configured principal must define at least one SHA-256 token digest."
                )

            for raw_digest in raw_digests:
                digest = _extract_digest_value(raw_digest)
                if digest in seen_digests:
                    raise AuthenticationConfigError(
                        "Duplicate token digest in auth configuration."
                    )
                seen_digests.add(digest)
                entries.append((digest, principal))

        self._digest_entries: tuple[tuple[str, Principal], ...] = tuple(entries)

    @classmethod
    def from_settings(cls, settings: "Settings") -> "BearerTokenVerifier":
        """Build a ``BearerTokenVerifier`` from ``Settings.auth_principals``."""
        return cls(settings.auth_principals)

    @property
    def is_configured(self) -> bool:
        """Return True when at least one principal digest is configured."""
        return len(self._digest_entries) > 0

    def verify_token(self, token: object) -> Principal:
        """Verify an extracted opaque bearer token using constant-time digest matching."""
        if (
            not isinstance(token, str)
            or not token
            or not token.isprintable()
            or any(ch.isspace() for ch in token)
        ):
            logger.warning("Bearer token authentication failed.")
            raise AuthenticationError()

        if not self._digest_entries:
            logger.warning("Bearer token authentication failed.")
            raise AuthenticationError()

        presented_digest = hash_bearer_token(token)
        matched_principal: Principal | None = None
        for configured_digest, principal in self._digest_entries:
            if hmac.compare_digest(presented_digest, configured_digest):
                matched_principal = principal

        if matched_principal is None:
            logger.warning("Bearer token authentication failed.")
            raise AuthenticationError()

        return matched_principal

    def verify_authorization_header(self, authorization_header: object) -> Principal:
        """Extract and verify a bearer token from an Authorization header value."""
        token = extract_bearer_token(authorization_header)
        return self.verify_token(token)


def get_bearer_token_verifier(request: Request) -> BearerTokenVerifier:
    """Return the app-scoped ``BearerTokenVerifier`` for FastAPI dependencies.

    Lazily constructs and caches the verifier on ``request.app.state`` from
    ``request.app.state.settings`` (falling back to ``get_settings()``) so no
    module-level global credential state is required.
    """
    verifier: BearerTokenVerifier | None = getattr(
        request.app.state, "bearer_token_verifier", None
    )
    if verifier is None:
        with _verifier_init_lock:
            verifier = getattr(request.app.state, "bearer_token_verifier", None)
            if verifier is None:
                settings = getattr(request.app.state, "settings", None)
                if settings is None:
                    from app.config import get_settings

                    settings = get_settings()
                verifier = BearerTokenVerifier.from_settings(settings)
                request.app.state.bearer_token_verifier = verifier
    return verifier


def _extract_correlation_id(request: Request) -> str | None:
    """Extract and normalize an optional X-Correlation-ID header for audit logs."""
    raw = request.headers.get("x-correlation-id")
    if raw is None:
        return None
    stripped = raw.strip()
    if not stripped:
        return None
    return stripped[:64]


def _try_record_denied_audit_event(
    request: Request,
    *,
    event_type: str,
    actor_type: str,
    actor_id: str,
    details: dict[str, object],
) -> None:
    """Best-effort audit logging for 401/403 denials without masking auth errors."""
    try:
        from app.db import create_db_engine, create_session_factory, get_db
        from app.models.enums import AuditOutcome
        from app.schemas.audit import AuditEventCreate
        from app.services.audit_service import AuditService

        event_in = AuditEventCreate(
            event_type=event_type,
            outcome=AuditOutcome.DENIED,
            actor_type=actor_type,
            actor_id=actor_id,
            correlation_id=_extract_correlation_id(request),
            details=dict(details),
        )

        db_override = request.app.dependency_overrides.get(get_db)
        if db_override is not None:
            result = db_override()
            if hasattr(result, "__next__"):
                try:
                    session = next(result)
                    AuditService.record_event(session, event_in)
                finally:
                    close_fn = getattr(result, "close", None)
                    if callable(close_fn):
                        close_fn()
            else:
                AuditService.record_event(result, event_in)
            return

        session_factory = getattr(request.app.state, "session_factory", None)
        if session_factory is None:
            settings = getattr(request.app.state, "settings", None)
            if settings is None or settings.database_url is None:
                return
            engine = getattr(request.app.state, "db_engine", None)
            if engine is None:
                engine = create_db_engine(settings)
                request.app.state.db_engine = engine
            session_factory = create_session_factory(engine)
            request.app.state.session_factory = session_factory

        with session_factory() as session:
            AuditService.record_event(session, event_in)
    except Exception:
        logger.warning("Failed to record denied authorization audit event.")


def get_current_principal(
    request: Request,
    verifier: BearerTokenVerifier = Depends(get_bearer_token_verifier),
) -> Principal:
    """FastAPI dependency returning the authenticated ``Principal`` for a request.

    Reads only the HTTP ``Authorization`` header (rejecting missing or duplicate
    headers) and delegates verification to ``BearerTokenVerifier`` without
    inspecting query parameters, request bodies, or non-credential headers.
    """
    auth_headers = request.headers.getlist("authorization")
    if len(auth_headers) != 1:
        logger.warning("Bearer token authentication failed.")
        _try_record_denied_audit_event(
            request,
            event_type="auth.authentication.denied",
            actor_type="anonymous",
            actor_id="unauthenticated",
            details={
                "method": request.method,
                "path": request.url.path,
                "reason": "missing_or_duplicate_authorization_header",
            },
        )
        raise AuthenticationError()
    try:
        return verifier.verify_authorization_header(auth_headers[0])
    except AuthenticationError:
        _try_record_denied_audit_event(
            request,
            event_type="auth.authentication.denied",
            actor_type="anonymous",
            actor_id="unauthenticated",
            details={
                "method": request.method,
                "path": request.url.path,
                "reason": "invalid_or_malformed_bearer_token",
            },
        )
        raise


def _get_optional_request(request: Request) -> Request:
    """Provide the active Starlette Request to FastAPI-invoked dependencies."""
    return request


def require_permission(
    permission: Permission | str,
) -> Callable[..., Principal]:
    """Return a FastAPI dependency enforcing that the Principal holds ``permission``.

    Reuses ``get_current_principal`` for authentication (yielding HTTP 401 on
    missing/invalid credentials), verifies the requested permission against both
    ``PRINCIPAL_TYPE_PERMISSIONS`` and ``principal.permissions``, and raises
    ``AuthorizationError`` (HTTP 403) when unauthorized.
    """
    required_permission = parse_permission(permission)

    def _authorize_principal(
        principal: Principal = Depends(get_current_principal),
        request: Request | None = Depends(_get_optional_request),
    ) -> Principal:
        active_request = request if isinstance(request, Request) else None

        if not isinstance(principal, Principal):
            logger.warning("Authorization denied.")
            if active_request is not None:
                _try_record_denied_audit_event(
                    active_request,
                    event_type="auth.authentication.denied",
                    actor_type="anonymous",
                    actor_id="unauthenticated",
                    details={
                        "method": active_request.method,
                        "path": active_request.url.path,
                        "reason": "invalid_principal_context",
                    },
                )
            raise AuthenticationError()

        expected_permissions = permissions_for_principal_type(principal.principal_type)
        if (
            required_permission not in expected_permissions
            or required_permission not in principal.permissions
        ):
            logger.warning("Authorization denied.")
            if active_request is not None:
                _try_record_denied_audit_event(
                    active_request,
                    event_type="auth.authorization.denied",
                    actor_type=principal.principal_type.value,
                    actor_id=principal.principal_id,
                    details={
                        "method": active_request.method,
                        "path": active_request.url.path,
                        "required_permission": required_permission.value,
                    },
                )
            raise AuthorizationError()

        return principal

    _authorize_principal._required_permission = required_permission  # type: ignore[attr-defined]
    return _authorize_principal
