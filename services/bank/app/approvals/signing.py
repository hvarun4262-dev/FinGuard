"""Canonicalization, key rotation, TTL helpers, and HMAC-SHA256 approval signing.

Implements the finalized Stage 4 Phase 4A approval architecture
(``docs/APPROVAL_MODEL.md`` and ``docs/adr/0010-signed-payload-bound-approvals.md``)
using Python standard-library cryptography exclusively (``hmac`` and ``hashlib``;
no third-party crypto packages).

Explicit Security Limitation (ADR 0010):
    HMAC-SHA256 provides authenticity and integrity within the trusted Bank
    Service boundary. It does **not** independently provide individual human
    cryptographic non-repudiation because the Bank Service itself possesses the
    shared signing secret. The authenticated human identity that requested and
    authorized issuance is established through the server-verified ``Principal``
    and recorded in the append-only, hash-chained ``audit_events`` trail.
    ``signing_algorithm`` and ``key_id`` retain schema-level agility for any
    future owner-approved upgrade to asymmetric Ed25519 signatures.

No signing secrets are ever generated automatically, stored in PostgreSQL,
logged, included in exceptions, or returned in audit records.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
from typing import Annotated, Any, Literal
import uuid

from pydantic import BeforeValidator, ConfigDict, Field, model_validator

from app import clock
from app.auth import Permission, Principal, PrincipalType
from app.config import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    DEFAULT_REVIEW_TTL_SECONDS,
    MIN_SIGNING_KEY_BYTES,
    SUPPORTED_SIGNING_ALGORITHMS,
    ApprovalSigningKeyConfig,
    PositiveTtlSeconds,
    Settings,
    decode_signing_secret,
    validate_approval_keyring_config,
    validate_key_id,
    validate_positive_ttl_seconds,
)
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuthorizationRequiredError,
    ValidationDomainError,
)
from app.models.enums import SigningAlgorithm, SigningKeyStatus
from app.policy.models import StrictAwareDatetime, validate_aware_utc_datetime
from app.schemas.common import (
    NonEmptyTrimmedStr,
    PositiveMinorUnit,
    Sha256HexStr,
    StrictCalendarDate,
    StrictInputModel,
    SupportedCurrency,
)

CANONICAL_VERSION_V1: str = "finguard.approval.v1"
SIGNING_DOMAIN_PREFIX_V1: str = "finguard:approval:v1"
SUPPORTED_CANONICAL_VERSIONS: frozenset[str] = frozenset({CANONICAL_VERSION_V1})

_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_exact_purpose(value: object) -> str | None:
    """Validate canonical payment purpose without silently mutating strings."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("purpose must be a string or null.")
    if not value or value != value.strip():
        raise ValueError(
            "purpose must be null or a non-empty pre-trimmed string."
        )
    if len(value) > 255:
        raise ValueError("purpose must not exceed 255 characters.")
    return value


ExactOptionalPurpose = Annotated[str | None, BeforeValidator(_validate_exact_purpose)]


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a canonical mapping into deterministic compact UTF-8 JSON bytes."""
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValidationDomainError(
            "Canonical approval payload contains unsupported or non-finite values."
        ) from exc


def _require_aware_utc(value: object, *, label: str) -> datetime:
    """Validate that a timestamp is timezone-aware and normalize to UTC."""
    try:
        return validate_aware_utc_datetime(value)
    except ValueError as exc:
        raise ValidationDomainError(
            f"{label} must be a timezone-aware UTC timestamp."
        ) from exc


def compute_approval_expiry(
    *,
    issued_at: datetime,
    approval_ttl_seconds: int,
) -> datetime:
    """Compute UTC approval expiration timestamp from server issuance time and TTL."""
    issued_utc = _require_aware_utc(issued_at, label="issued_at")
    try:
        ttl = validate_positive_ttl_seconds(approval_ttl_seconds)
    except ValueError as exc:
        raise ValidationDomainError(str(exc)) from exc
    return issued_utc + timedelta(seconds=ttl)


def compute_review_expiry(
    *,
    reviewed_at: datetime,
    review_ttl_seconds: int,
    approval_expires_at: datetime | None = None,
) -> datetime:
    """Compute UTC review clearance expiry; Gate B is bounded by ``approval.expires_at``."""
    reviewed_utc = _require_aware_utc(reviewed_at, label="reviewed_at")
    try:
        ttl = validate_positive_ttl_seconds(review_ttl_seconds)
    except ValueError as exc:
        raise ValidationDomainError(str(exc)) from exc

    raw_expiry = reviewed_utc + timedelta(seconds=ttl)
    if approval_expires_at is None:
        return raw_expiry

    approval_expiry_utc = _require_aware_utc(
        approval_expires_at,
        label="approval_expires_at",
    )
    if approval_expiry_utc <= reviewed_utc:
        raise ApprovalExpiredError(
            "Approval is already expired and cannot receive Gate B review clearance."
        )
    return min(raw_expiry, approval_expiry_utc)


def is_expired(*, expires_at: datetime, evaluated_at: datetime) -> bool:
    """Return True when ``evaluated_at >= expires_at`` (strict ``<`` required to be valid)."""
    expires_utc = _require_aware_utc(expires_at, label="expires_at")
    evaluated_utc = _require_aware_utc(evaluated_at, label="evaluated_at")
    return evaluated_utc >= expires_utc


def compute_beneficiary_bank_coordinates_hash(
    *,
    bank_account_number: str,
    bank_name: str,
    currency: SupportedCurrency,
    routing_code: str,
) -> str:
    """Compute SHA-256 over canonical beneficiary bank coordinates (ADR 0010).

    Binds the exact destination bank coordinates without exposing raw account
    numbers or routing codes inside approval payloads, API responses, or audits.
    """
    for label, val in (
        ("bank_account_number", bank_account_number),
        ("bank_name", bank_name),
        ("currency", currency),
        ("routing_code", routing_code),
    ):
        if not isinstance(val, str) or not val.strip():
            raise ValidationDomainError(
                f"{label} must be a non-empty string for bank-coordinate hashing."
            )
    if currency != "INR":
        raise ValidationDomainError(
            f"Unsupported currency {currency!r} for bank-coordinate hashing."
        )

    payload = {
        "bank_account_number": bank_account_number,
        "bank_name": bank_name,
        "currency": currency,
        "routing_code": routing_code,
    }
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


class CanonicalApprovalPayload(StrictInputModel):
    """Exact 27-field canonical payment approval payload (`finguard.approval.v1`)."""

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)

    canonical_version: Literal["finguard.approval.v1"]
    approval_id: uuid.UUID
    payment_id: uuid.UUID
    payment_reference: NonEmptyTrimmedStr = Field(max_length=64)
    payment_idempotency_key: NonEmptyTrimmedStr = Field(max_length=128)
    invoice_id: uuid.UUID
    invoice_number: NonEmptyTrimmedStr = Field(max_length=64)
    invoice_amount_minor: PositiveMinorUnit
    invoice_currency: SupportedCurrency
    invoice_due_date: StrictCalendarDate
    source_account_id: uuid.UUID
    source_account_number: NonEmptyTrimmedStr = Field(max_length=32)
    beneficiary_id: uuid.UUID
    beneficiary_code: NonEmptyTrimmedStr = Field(max_length=32)
    beneficiary_bank_coordinates_hash: Sha256HexStr
    amount_minor: PositiveMinorUnit
    currency: SupportedCurrency
    purpose: ExactOptionalPurpose = None
    proposed_by_type: NonEmptyTrimmedStr = Field(max_length=32)
    proposed_by_id: NonEmptyTrimmedStr = Field(max_length=128)
    gateway_decision_audit_id: uuid.UUID
    gateway_policy_config_version: NonEmptyTrimmedStr = Field(max_length=64)
    gateway_policy_config_hash: Sha256HexStr
    approver_type: Literal["approver"]
    approver_id: NonEmptyTrimmedStr = Field(max_length=128)
    issued_at: StrictAwareDatetime
    expires_at: StrictAwareDatetime

    @model_validator(mode="after")
    def _validate_expiry_window(self) -> "CanonicalApprovalPayload":
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be strictly greater than issued_at.")
        return self

    def to_canonical_dict(self) -> dict[str, Any]:
        """Return a deterministic JSON-safe dictionary preserving exact field semantics."""
        return {
            "amount_minor": self.amount_minor,
            "approval_id": str(self.approval_id),
            "approver_id": self.approver_id,
            "approver_type": self.approver_type,
            "beneficiary_bank_coordinates_hash": self.beneficiary_bank_coordinates_hash,
            "beneficiary_code": self.beneficiary_code,
            "beneficiary_id": str(self.beneficiary_id),
            "canonical_version": self.canonical_version,
            "currency": self.currency,
            "expires_at": self.expires_at.astimezone(timezone.utc).isoformat(),
            "gateway_decision_audit_id": str(self.gateway_decision_audit_id),
            "gateway_policy_config_hash": self.gateway_policy_config_hash,
            "gateway_policy_config_version": self.gateway_policy_config_version,
            "invoice_amount_minor": self.invoice_amount_minor,
            "invoice_currency": self.invoice_currency,
            "invoice_due_date": self.invoice_due_date.isoformat(),
            "invoice_id": str(self.invoice_id),
            "invoice_number": self.invoice_number,
            "issued_at": self.issued_at.astimezone(timezone.utc).isoformat(),
            "payment_id": str(self.payment_id),
            "payment_idempotency_key": self.payment_idempotency_key,
            "payment_reference": self.payment_reference,
            "proposed_by_id": self.proposed_by_id,
            "proposed_by_type": self.proposed_by_type,
            "purpose": self.purpose,
            "source_account_id": str(self.source_account_id),
            "source_account_number": self.source_account_number,
        }


def serialize_canonical_approval_payload(payload: CanonicalApprovalPayload) -> bytes:
    """Serialize a validated ``CanonicalApprovalPayload`` to canonical UTF-8 JSON bytes."""
    if not isinstance(payload, CanonicalApprovalPayload):
        raise ValidationDomainError(
            "Canonical serialization requires a validated CanonicalApprovalPayload."
        )
    return _canonical_json_bytes(payload.to_canonical_dict())


def compute_approval_payload_hash(payload: CanonicalApprovalPayload) -> str:
    """Return the lowercase 64-char SHA-256 hex digest of ``payload``."""
    return hashlib.sha256(serialize_canonical_approval_payload(payload)).hexdigest()


def build_approval_signing_input(
    *,
    canonical_version: str,
    signing_algorithm: str,
    key_id: str,
    payload_hash: str,
) -> bytes:
    """Build domain-separated UTF-8 signing input bytes (ADR 0010)."""
    if canonical_version not in SUPPORTED_CANONICAL_VERSIONS:
        raise ApprovalSignatureError(
            f"Unsupported approval canonical_version {canonical_version!r}."
        )
    if signing_algorithm not in SUPPORTED_SIGNING_ALGORITHMS:
        raise ApprovalSignatureError(
            f"Unsupported approval signing_algorithm {signing_algorithm!r}."
        )
    try:
        validated_key_id = validate_key_id(key_id)
    except ValueError as exc:
        raise ApprovalKeyUnavailableError(str(exc)) from exc
    if not isinstance(payload_hash, str) or not _LOWER_SHA256_RE.fullmatch(payload_hash):
        raise ApprovalSignatureError(
            "payload_hash must be a 64-character lowercase hex SHA-256 digest."
        )

    return (
        f"{SIGNING_DOMAIN_PREFIX_V1}\n"
        f"{signing_algorithm}\n"
        f"{validated_key_id}\n"
        f"{payload_hash}"
    ).encode("utf-8")


# Clean dataclass definition without any accidental repr leakage of secret bytes.
@dataclass(frozen=True, slots=True)
class _KeyringEntry:
    key_id: str
    algorithm: str
    secret_bytes: bytes
    status: SigningKeyStatus
    not_before: datetime | None
    not_after: datetime | None

    def __repr__(self) -> str:
        return (
            f"_KeyringEntry(key_id={self.key_id!r}, algorithm={self.algorithm!r}, "
            f"status={self.status.value!r}, secret_bytes=<redacted>)"
        )


class ApprovalKeyring:
    """Immutable, fail-closed in-memory keyring for HMAC-SHA256 approval keys.

    Secrets reside exclusively in environment-backed configuration — never in
    PostgreSQL, source control, logs, exceptions, or audit events.
    """

    def __init__(
        self,
        key_configs: Sequence[ApprovalSigningKeyConfig],
        *,
        active_key_id: str | None = None,
    ) -> None:
        validated_active_key_id, validated_configs, active_by_algorithm = (
            validate_approval_keyring_config(
                key_configs,
                active_key_id=active_key_id,
            )
        )
        # Explicitly normalize configuration status strings to SigningKeyStatus enum.
        self._entries: dict[str, _KeyringEntry] = {
            key_id: _KeyringEntry(
                key_id=cfg.key_id,
                algorithm=cfg.algorithm,
                secret_bytes=decode_signing_secret(cfg.secret),
                status=SigningKeyStatus(cfg.status),
                not_before=cfg.not_before,
                not_after=cfg.not_after,
            )
            for key_id, cfg in validated_configs.items()
        }
        self._active_key_id = validated_active_key_id
        self._active_by_algorithm = active_by_algorithm

    @classmethod
    def from_settings(cls, settings: Settings) -> "ApprovalKeyring":
        """Build an ``ApprovalKeyring`` from environment-backed ``Settings``."""
        return cls(
            settings.approval_signing_keys,
            active_key_id=settings.approval_signing_active_key_id,
        )

    @property
    def active_key_id(self) -> str | None:
        return self._active_key_id

    @property
    def configured_key_ids(self) -> frozenset[str]:
        return frozenset(self._entries.keys())

    def get_active_signing_key(
        self,
        *,
        algorithm: str = SigningAlgorithm.HMAC_SHA256.value,
        at: datetime,
    ) -> tuple[str, bytes]:
        """Return ``(key_id, secret_bytes)`` for signing, failing closed if unavailable."""
        if algorithm not in SUPPORTED_SIGNING_ALGORITHMS:
            raise ApprovalSignatureError(
                f"Unsupported approval signing_algorithm {algorithm!r}."
            )
        eval_utc = _require_aware_utc(at, label="at")
        if self._active_key_id is None:
            raise ApprovalKeyUnavailableError(
                "No active approval signing key is configured."
            )
        active_id = self._active_by_algorithm.get(algorithm)
        if active_id is None or active_id != self._active_key_id:
            raise ApprovalKeyUnavailableError(
                f"No active signing key is configured for algorithm {algorithm!r}."
            )
        entry = self._entries[active_id]
        if entry.status != SigningKeyStatus.ACTIVE_SIGNING:
            raise ApprovalKeyUnavailableError(
                f"Signing key {entry.key_id!r} is not active for signing."
            )
        if entry.not_before is not None and eval_utc < entry.not_before:
            raise ApprovalKeyUnavailableError(
                f"Signing key {entry.key_id!r} is not yet valid for signing."
            )
        if entry.not_after is not None and eval_utc >= entry.not_after:
            raise ApprovalKeyUnavailableError(
                f"Signing key {entry.key_id!r} has passed its issuance validity window."
            )
        return entry.key_id, entry.secret_bytes

    def get_verification_key(
        self,
        key_id: str,
        *,
        expected_algorithm: str = SigningAlgorithm.HMAC_SHA256.value,
    ) -> bytes:
        """Return verification key bytes for ``active_signing`` or ``verify_only`` keys only."""
        if expected_algorithm not in SUPPORTED_SIGNING_ALGORITHMS:
            raise ApprovalSignatureError(
                f"Unsupported approval signing_algorithm {expected_algorithm!r}."
            )
        try:
            validated_key_id = validate_key_id(key_id)
        except ValueError:
            raise ApprovalKeyUnavailableError("Unknown or invalid signing key_id.") from None

        entry = self._entries.get(validated_key_id)
        if entry is None:
            raise ApprovalKeyUnavailableError(
                f"Unknown signing key_id {validated_key_id!r}."
            )
        if entry.status == SigningKeyStatus.RETIRED_UNTRUSTED:
            raise ApprovalKeyUnavailableError(
                f"Signing key_id {validated_key_id!r} is retired and untrusted."
            )
        if entry.status not in (
            SigningKeyStatus.ACTIVE_SIGNING,
            SigningKeyStatus.VERIFY_ONLY,
        ):
            raise ApprovalKeyUnavailableError(
                f"Signing key_id {validated_key_id!r} is not trusted for verification."
            )
        if entry.algorithm != expected_algorithm:
            raise ApprovalKeyUnavailableError(
                f"Signing key_id {validated_key_id!r} algorithm mismatch."
            )
        return entry.secret_bytes

    def __repr__(self) -> str:
        return (
            f"ApprovalKeyring(active_key_id={self._active_key_id!r}, "
            f"key_ids={sorted(self._entries.keys())!r})"
        )


@dataclass(frozen=True, slots=True)
class SignedApprovalBundle:
    """Server-produced immutable HMAC-SHA256 approval signature metadata."""

    canonical_version: str
    canonical_payload: CanonicalApprovalPayload
    canonical_payload_json: dict[str, Any]
    payload_hash: str
    signing_algorithm: str
    key_id: str
    signature: str
    approver_type: str
    approver_id: str
    issued_at: datetime
    expires_at: datetime


class ApprovalSigner:
    """Server-side HMAC-SHA256 approval signer and independent verifier (ADR 0010)."""

    def __init__(self, keyring: ApprovalKeyring) -> None:
        if not isinstance(keyring, ApprovalKeyring):
            raise ApprovalKeyUnavailableError(
                "ApprovalSigner requires a validated ApprovalKeyring."
            )
        self._keyring = keyring

    def sign_approval(
        self,
        *,
        approver_principal: Principal,
        approval_id: uuid.UUID,
        payment_id: uuid.UUID,
        payment_reference: str,
        payment_idempotency_key: str,
        invoice_id: uuid.UUID,
        invoice_number: str,
        invoice_amount_minor: int,
        invoice_currency: str,
        invoice_due_date: Any,
        source_account_id: uuid.UUID,
        source_account_number: str,
        beneficiary_id: uuid.UUID,
        beneficiary_code: str,
        beneficiary_bank_coordinates_hash: str,
        amount_minor: int,
        currency: str,
        purpose: str | None,
        proposed_by_type: str,
        proposed_by_id: str,
        gateway_decision_audit_id: uuid.UUID,
        gateway_policy_config_version: str,
        gateway_policy_config_hash: str,
        approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
        issued_at: datetime | None = None,
    ) -> SignedApprovalBundle:
        """Sign a canonical approval payload deriving approver identity strictly from Principal.

        Callers cannot supply ``approver_id``, ``approver_type``, ``signature``,
        ``key_id``, or ``payload_hash``.
        """
        if not isinstance(approver_principal, Principal):
            raise AuthorizationRequiredError(
                "Authenticated Principal is required to sign approvals."
            )
        if approver_principal.principal_type != PrincipalType.APPROVER:
            raise AuthorizationRequiredError(
                "Only an 'approver' principal may sign human approvals."
            )
        if Permission.PAYMENTS_APPROVE not in approver_principal.permissions:
            raise AuthorizationRequiredError(
                "Principal lacks required 'payments:approve' permission."
            )

        issued_utc = _require_aware_utc(
            clock.utc_now() if issued_at is None else issued_at,
            label="issued_at",
        )
        expires_utc = compute_approval_expiry(
            issued_at=issued_utc,
            approval_ttl_seconds=approval_ttl_seconds,
        )

        algorithm = SigningAlgorithm.HMAC_SHA256.value
        key_id, secret_bytes = self._keyring.get_active_signing_key(
            algorithm=algorithm,
            at=issued_utc,
        )

        try:
            payload = CanonicalApprovalPayload(
                canonical_version=CANONICAL_VERSION_V1,
                approval_id=approval_id,
                payment_id=payment_id,
                payment_reference=payment_reference,
                payment_idempotency_key=payment_idempotency_key,
                invoice_id=invoice_id,
                invoice_number=invoice_number,
                invoice_amount_minor=invoice_amount_minor,
                invoice_currency=invoice_currency,
                invoice_due_date=invoice_due_date,
                source_account_id=source_account_id,
                source_account_number=source_account_number,
                beneficiary_id=beneficiary_id,
                beneficiary_code=beneficiary_code,
                beneficiary_bank_coordinates_hash=beneficiary_bank_coordinates_hash,
                amount_minor=amount_minor,
                currency=currency,
                purpose=purpose,
                proposed_by_type=proposed_by_type,
                proposed_by_id=proposed_by_id,
                gateway_decision_audit_id=gateway_decision_audit_id,
                gateway_policy_config_version=gateway_policy_config_version,
                gateway_policy_config_hash=gateway_policy_config_hash,
                approver_type=approver_principal.principal_type.value,
                approver_id=approver_principal.principal_id,
                issued_at=issued_utc,
                expires_at=expires_utc,
            )
        except Exception as exc:
            if isinstance(exc, ValidationDomainError):
                raise
            raise ValidationDomainError(
                "Invalid approval payload field values for canonical signing."
            ) from exc

        payload_hash = compute_approval_payload_hash(payload)
        signing_input = build_approval_signing_input(
            canonical_version=payload.canonical_version,
            signing_algorithm=algorithm,
            key_id=key_id,
            payload_hash=payload_hash,
        )
        signature = hmac.new(secret_bytes, signing_input, hashlib.sha256).hexdigest()

        return SignedApprovalBundle(
            canonical_version=payload.canonical_version,
            canonical_payload=payload,
            canonical_payload_json=payload.to_canonical_dict(),
            payload_hash=payload_hash,
            signing_algorithm=algorithm,
            key_id=key_id,
            signature=signature,
            approver_type=payload.approver_type,
            approver_id=payload.approver_id,
            issued_at=issued_utc,
            expires_at=expires_utc,
        )

    def verify_approval(
        self,
        *,
        expected_payload: CanonicalApprovalPayload,
        stored_canonical_version: str,
        stored_payload_hash: str,
        stored_signing_algorithm: str,
        stored_key_id: str,
        stored_signature: str,
        stored_approver_type: str,
        stored_approver_id: str,
        stored_issued_at: datetime,
        stored_expires_at: datetime,
        evaluated_at: datetime | None = None,
    ) -> None:
        """Independently verify version, algorithm, TTL expiry, payload hash, and HMAC."""
        if not isinstance(expected_payload, CanonicalApprovalPayload):
            raise ApprovalSignatureError(
                "Approval verification requires a validated CanonicalApprovalPayload."
            )
        if stored_canonical_version not in SUPPORTED_CANONICAL_VERSIONS:
            raise ApprovalSignatureError(
                f"Unsupported approval canonical_version {stored_canonical_version!r}."
            )
        if stored_canonical_version != expected_payload.canonical_version:
            raise ApprovalSignatureError("Approval canonical_version mismatch.")
        if stored_signing_algorithm not in SUPPORTED_SIGNING_ALGORITHMS:
            raise ApprovalSignatureError(
                f"Unsupported approval signing_algorithm {stored_signing_algorithm!r}."
            )
        if stored_approver_type != PrincipalType.APPROVER.value or (
            stored_approver_type != expected_payload.approver_type
        ):
            raise ApprovalSignatureError("Approval approver_type mismatch.")
        if not isinstance(stored_approver_id, str) or not stored_approver_id.strip():
            raise ApprovalSignatureError("Approval approver_id must be non-empty.")
        if not hmac.compare_digest(stored_approver_id, expected_payload.approver_id):
            raise ApprovalSignatureError("Approval approver_id mismatch.")

        issued_utc = _require_aware_utc(stored_issued_at, label="stored_issued_at")
        expires_utc = _require_aware_utc(stored_expires_at, label="stored_expires_at")
        eval_utc = _require_aware_utc(
            clock.utc_now() if evaluated_at is None else evaluated_at,
            label="evaluated_at",
        )
        if expires_utc <= issued_utc:
            raise ApprovalSignatureError("Approval expiry window is invalid.")
        if issued_utc != expected_payload.issued_at or expires_utc != expected_payload.expires_at:
            raise ApprovalSignatureError("Approval timestamps do not match signed payload.")
        if is_expired(expires_at=expires_utc, evaluated_at=eval_utc):
            raise ApprovalExpiredError("Approval has expired and cannot be used.")

        if not isinstance(stored_payload_hash, str) or not _LOWER_SHA256_RE.fullmatch(
            stored_payload_hash
        ):
            raise ApprovalSignatureError(
                "Stored approval payload_hash is not a valid SHA-256 hex digest."
            )
        recomputed_hash = compute_approval_payload_hash(expected_payload)
        if not hmac.compare_digest(recomputed_hash, stored_payload_hash):
            raise ApprovalSignatureError(
                "Approval payload hash does not match live payment payload."
            )

        if not isinstance(stored_signature, str) or not _LOWER_SHA256_RE.fullmatch(
            stored_signature
        ):
            raise ApprovalSignatureError(
                "Stored approval signature is not a valid HMAC-SHA256 hex digest."
            )

        secret_bytes = self._keyring.get_verification_key(
            stored_key_id,
            expected_algorithm=stored_signing_algorithm,
        )
        signing_input = build_approval_signing_input(
            canonical_version=stored_canonical_version,
            signing_algorithm=stored_signing_algorithm,
            key_id=stored_key_id,
            payload_hash=recomputed_hash,
        )
        expected_signature = hmac.new(
            secret_bytes, signing_input, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_signature, stored_signature):
            raise ApprovalSignatureError("Approval HMAC-SHA256 signature verification failed.")
