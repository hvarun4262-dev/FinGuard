"""Opaque SHA-256 Bearer caller authentication for the Agent Service API.

Mirrors the Bank Service authentication convention (ADR 0006):
- Never parses JWTs or trusts self-asserted identity headers (``X-Owner``, ``X-Role``).
- Verifies opaque Bearer tokens against configured SHA-256 hex digests using
  constant-time ``hmac.compare_digest``.
- Rejects ``BANK_API_TOKEN`` if a caller ever replays the Agent's upstream Bank
  credential against the Agent Service API.
- Derives ``owner_id`` strictly server-side.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import hashlib
import hmac
import re

from fastapi import HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

_PRINCIPAL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

LOCAL_DEV_OWNER_ID = "local-dev-default"


class CallerPrincipalConfig(BaseModel):
    """Configured caller principal holding SHA-256 hex digests only (never raw tokens)."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    principal_id: str = Field(min_length=1, max_length=64)
    token_sha256_digests: tuple[str, ...] = Field(min_length=1, max_length=8)

    @field_validator("principal_id")
    @classmethod
    def _validate_principal_id(cls, value: str) -> str:
        if _PRINCIPAL_ID_RE.fullmatch(value) is None:
            raise ValueError(
                "principal_id must start with an alphanumeric character and use only "
                "alphanumerics, '_', '.', ':', '@', or '-' (max 64 chars)."
            )
        return value

    @field_validator("token_sha256_digests")
    @classmethod
    def _validate_digests(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized: list[str] = []
        for digest in value:
            if type(digest) is not str:
                raise ValueError("Token digest must be a lowercase 64-char SHA-256 hex string.")
            lowered = digest.strip().lower()
            if _SHA256_HEX_RE.fullmatch(lowered) is None:
                raise ValueError("Token digest must be a valid 64-char SHA-256 hex string.")
            normalized.append(lowered)
        return tuple(dict.fromkeys(normalized))


@dataclass(frozen=True, slots=True)
class CallerPrincipal:
    """Immutable authenticated caller identity derived strictly server-side."""

    principal_id: str
    is_local_dev_fallback: bool = False


class CallerAuthenticationError(HTTPException):
    """Fail-closed HTTP 401 error without leaking token material or config."""

    def __init__(self) -> None:
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


class CallerAuthVerifier:
    """Constant-time opaque Bearer token verifier for Agent API callers."""

    def __init__(
        self,
        principals: Iterable[CallerPrincipalConfig] = (),
        *,
        allow_unauthenticated_dev: bool = False,
        forbidden_tokens: Iterable[SecretStr] = (),
    ) -> None:
        stored: list[CallerPrincipalConfig] = []
        seen_ids: set[str] = set()
        seen_digests: set[str] = set()
        for entry in principals:
            if not isinstance(entry, CallerPrincipalConfig):
                raise TypeError("principals entries must be CallerPrincipalConfig instances.")
            if entry.principal_id in seen_ids:
                raise ValueError(f"Duplicate caller principal_id {entry.principal_id!r}.")
            for digest in entry.token_sha256_digests:
                if digest in seen_digests:
                    raise ValueError("Duplicate caller token SHA-256 digest configured.")
                seen_digests.add(digest)
            seen_ids.add(entry.principal_id)
            stored.append(entry)

        if not stored and not allow_unauthenticated_dev:
            raise ValueError(
                "AGENT_CALLER_AUTH_PRINCIPALS must be configured outside development/test environments."
            )

        self._principals: tuple[CallerPrincipalConfig, ...] = tuple(stored)
        self._allow_unauthenticated_dev = allow_unauthenticated_dev and not stored
        self._forbidden_digests: frozenset[str] = frozenset(
            hashlib.sha256(secret.get_secret_value().encode("utf-8")).hexdigest()
            for secret in forbidden_tokens
            if secret.get_secret_value()
        )

    @property
    def is_enforced(self) -> bool:
        """Return True when every workflow API request requires a Bearer credential."""
        return not self._allow_unauthenticated_dev

    def authenticate_headers(self, auth_headers: list[str]) -> CallerPrincipal:
        """Authenticate raw ``Authorization`` header values fail-closed."""
        if not auth_headers:
            if self._allow_unauthenticated_dev:
                return CallerPrincipal(
                    principal_id=LOCAL_DEV_OWNER_ID,
                    is_local_dev_fallback=True,
                )
            raise CallerAuthenticationError()

        # Always reject unexpected Authorization headers even in local dev mode.
        if len(auth_headers) != 1 or not self._principals:
            raise CallerAuthenticationError()

        raw_header = auth_headers[0]
        parts = raw_header.split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise CallerAuthenticationError()
        token = parts[1]
        if not token or not token.isascii() or not token.isprintable() or any(ch.isspace() for ch in token):
            raise CallerAuthenticationError()

        candidate_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        for forbidden_digest in self._forbidden_digests:
            if hmac.compare_digest(candidate_digest, forbidden_digest):
                raise CallerAuthenticationError()

        matched_principal_id: str | None = None
        for principal in self._principals:
            for expected_digest in principal.token_sha256_digests:
                if hmac.compare_digest(candidate_digest, expected_digest):
                    matched_principal_id = principal.principal_id

        if matched_principal_id is None:
            raise CallerAuthenticationError()
        return CallerPrincipal(principal_id=matched_principal_id)


def resolve_caller_principal(request: Request) -> CallerPrincipal:
    """FastAPI helper deriving the authenticated caller strictly from app state."""
    verifier: CallerAuthVerifier | None = getattr(request.app.state, "caller_auth", None)
    if verifier is None:
        raise CallerAuthenticationError()
    auth_headers = request.headers.getlist("authorization")
    return verifier.authenticate_headers(auth_headers)
