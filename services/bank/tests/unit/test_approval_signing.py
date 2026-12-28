"""Unit tests for Stage 4 HMAC-SHA256 signing, canonicalization, keyring, and TTL rules.

Covers ADR 0010 and ``docs/APPROVAL_MODEL.md`` using Python stdlib crypto only
(no third-party packages, no database required).
"""

from datetime import date, datetime, timedelta, timezone
import base64
import hashlib
import hmac
import json
import uuid

from pydantic import SecretStr, ValidationError
import pytest

from app.approvals import (
    CANONICAL_VERSION_V1,
    DEFAULT_APPROVAL_TTL_SECONDS,
    DEFAULT_REVIEW_TTL_SECONDS,
    MIN_SIGNING_KEY_BYTES,
    SIGNING_DOMAIN_PREFIX_V1,
    ApprovalKeyring,
    ApprovalSigner,
    ApprovalSigningKeyConfig,
    CanonicalApprovalPayload,
    build_approval_signing_input,
    compute_approval_expiry,
    compute_approval_payload_hash,
    compute_beneficiary_bank_coordinates_hash,
    compute_review_expiry,
    decode_signing_secret,
    is_expired,
    serialize_canonical_approval_payload,
    validate_key_id,
    validate_positive_ttl_seconds,
)
from app.auth import Principal, PrincipalType
from app.config import Settings
from app.exceptions import (
    ApprovalExpiredError,
    ApprovalKeyUnavailableError,
    ApprovalSignatureError,
    AuthorizationRequiredError,
    ValidationDomainError,
)
from app.models.enums import SigningAlgorithm, SigningKeyStatus
from app.schemas.common import normalize_json_value

# Synthetic test-only 32-byte keys (never used outside unit tests).
_KEY_BYTES_1 = bytes.fromhex("11" * 32)
_KEY_BYTES_2 = bytes.fromhex("22" * 32)
_KEY_HEX_1 = _KEY_BYTES_1.hex()
_KEY_HEX_2 = _KEY_BYTES_2.hex()
_KEY_B64_1 = base64.urlsafe_b64encode(_KEY_BYTES_1).decode("ascii").rstrip("=")
_KEY_B64_PADDED_1 = base64.urlsafe_b64encode(_KEY_BYTES_1).decode("ascii")

_ISSUED_AT = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
_EXPIRES_AT = _ISSUED_AT + timedelta(seconds=DEFAULT_APPROVAL_TTL_SECONDS)


def _approver(principal_id: str = "approver-alice") -> Principal:
    return Principal(principal_id=principal_id, principal_type=PrincipalType.APPROVER)


def _make_keyring(
    *,
    key_id: str = "k-2026-01",
    secret: str = f"hex:{_KEY_HEX_1}",
    status: SigningKeyStatus = SigningKeyStatus.ACTIVE_SIGNING,
    not_before: datetime | None = None,
    not_after: datetime | None = None,
) -> ApprovalKeyring:
    active_key_id = key_id if status == SigningKeyStatus.ACTIVE_SIGNING else None
    cfg = ApprovalSigningKeyConfig(
        key_id=key_id,
        algorithm=SigningAlgorithm.HMAC_SHA256.value,
        secret=SecretStr(secret),
        status=status,
        not_before=not_before,
        not_after=not_after,
    )
    return ApprovalKeyring((cfg,), active_key_id=active_key_id)


def _sample_sign_kwargs(**overrides: object) -> dict[str, object]:
    coord_hash = compute_beneficiary_bank_coordinates_hash(
        bank_account_number="999000111222",
        bank_name="FinGuard Synthetic Bank",
        currency="INR",
        routing_code="FGSB0000001",
    )
    kwargs: dict[str, object] = {
        "approver_principal": _approver(),
        "approval_id": uuid.UUID("10000000-0000-0000-0000-000000000001"),
        "payment_id": uuid.UUID("20000000-0000-0000-0000-000000000002"),
        "payment_reference": "PAY-2026-0001",
        "payment_idempotency_key": "idem-pay-0001",
        "invoice_id": uuid.UUID("30000000-0000-0000-0000-000000000003"),
        "invoice_number": "INV-2026-0001",
        "invoice_amount_minor": 250_000,
        "invoice_currency": "INR",
        "invoice_due_date": date(2027, 1, 15),
        "source_account_id": uuid.UUID("40000000-0000-0000-0000-000000000004"),
        "source_account_number": "OP-INR-0001",
        "beneficiary_id": uuid.UUID("50000000-0000-0000-0000-000000000005"),
        "beneficiary_code": "BEN-ACME",
        "beneficiary_bank_coordinates_hash": coord_hash,
        "amount_minor": 250_000,
        "currency": "INR",
        "purpose": "Vendor payout — Q4 services",
        "proposed_by_type": PrincipalType.AGENT_SERVICE.value,
        "proposed_by_id": "agent-ap-01",
        "gateway_decision_audit_id": uuid.UUID("60000000-0000-0000-0000-000000000006"),
        "gateway_policy_config_version": "policy-v1",
        "gateway_policy_config_hash": "a" * 64,
        "approval_ttl_seconds": DEFAULT_APPROVAL_TTL_SECONDS,
        "issued_at": _ISSUED_AT,
    }
    kwargs.update(overrides)
    return kwargs


def _verify_bundle(
    signer: ApprovalSigner,
    bundle: object,
    *,
    expected_payload: CanonicalApprovalPayload | None = None,
    evaluated_at: datetime | None = None,
    **overrides: object,
) -> None:
    kwargs: dict[str, object] = {
        "expected_payload": expected_payload or bundle.canonical_payload,  # type: ignore[attr-defined]
        "stored_canonical_version": bundle.canonical_version,  # type: ignore[attr-defined]
        "stored_payload_hash": bundle.payload_hash,  # type: ignore[attr-defined]
        "stored_signing_algorithm": bundle.signing_algorithm,  # type: ignore[attr-defined]
        "stored_key_id": bundle.key_id,  # type: ignore[attr-defined]
        "stored_signature": bundle.signature,  # type: ignore[attr-defined]
        "stored_approver_type": bundle.approver_type,  # type: ignore[attr-defined]
        "stored_approver_id": bundle.approver_id,  # type: ignore[attr-defined]
        "stored_issued_at": bundle.issued_at,  # type: ignore[attr-defined]
        "stored_expires_at": bundle.expires_at,  # type: ignore[attr-defined]
        "evaluated_at": evaluated_at or (_ISSUED_AT + timedelta(seconds=60)),
    }
    kwargs.update(overrides)
    signer.verify_approval(**kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Signing, verification, and principal enforcement
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret_value",
    [
        _KEY_HEX_1,
        f"hex:{_KEY_HEX_1}",
        _KEY_B64_1,
        _KEY_B64_PADDED_1,
        f"base64url:{_KEY_B64_1}",
    ],
)
def test_sign_and_verify_roundtrip_across_supported_secret_encodings(
    secret_value: str,
) -> None:
    """Valid HMAC-SHA256 signatures verify cleanly for all supported secret encodings."""
    assert decode_signing_secret(secret_value) == _KEY_BYTES_1
    signer = ApprovalSigner(_make_keyring(secret=secret_value))
    bundle = signer.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]

    assert bundle.canonical_version == CANONICAL_VERSION_V1
    assert bundle.signing_algorithm == SigningAlgorithm.HMAC_SHA256.value
    assert bundle.key_id == "k-2026-01"
    assert bundle.approver_type == PrincipalType.APPROVER.value
    assert bundle.approver_id == "approver-alice"
    assert bundle.expires_at == _EXPIRES_AT
    assert len(bundle.payload_hash) == 64
    assert len(bundle.signature) == 64

    _verify_bundle(signer, bundle)


@pytest.mark.parametrize(
    "non_approver_type",
    [
        PrincipalType.AGENT_SERVICE,
        PrincipalType.OPERATOR,
        PrincipalType.ADMIN,
        PrincipalType.EVALUATOR_READONLY,
    ],
)
def test_sign_approval_rejects_non_approver_principals(
    non_approver_type: PrincipalType,
) -> None:
    """Only an authenticated ``approver`` principal may sign human approvals."""
    signer = ApprovalSigner(_make_keyring())
    principal = Principal(principal_id="actor-x", principal_type=non_approver_type)

    with pytest.raises(AuthorizationRequiredError):
        signer.sign_approval(**_sample_sign_kwargs(approver_principal=principal))  # type: ignore[arg-type]


def test_sign_approval_rejects_non_principal_object() -> None:
    """Raw strings or dicts cannot substitute for a server-verified Principal."""
    signer = ApprovalSigner(_make_keyring())
    with pytest.raises(AuthorizationRequiredError):
        signer.sign_approval(**_sample_sign_kwargs(approver_principal="approver-alice"))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field_name", "tampered_value"),
    [
        ("amount_minor", 250_001),
        ("beneficiary_id", uuid.UUID("50000000-0000-0000-0000-000000000099")),
        ("beneficiary_code", "BEN-EVIL"),
        ("beneficiary_bank_coordinates_hash", "b" * 64),
        ("invoice_id", uuid.UUID("30000000-0000-0000-0000-000000000099")),
        ("invoice_number", "INV-2026-9999"),
        ("invoice_amount_minor", 250_001),
        ("invoice_due_date", date(2027, 1, 16)),
        ("source_account_id", uuid.UUID("40000000-0000-0000-0000-000000000099")),
        ("purpose", "Tampered purpose"),
        ("gateway_decision_audit_id", uuid.UUID("60000000-0000-0000-0000-000000000099")),
        ("gateway_policy_config_version", "policy-v2"),
        ("gateway_policy_config_hash", "c" * 64),
        ("approver_id", "approver-mallory"),
        ("expires_at", _EXPIRES_AT + timedelta(seconds=1)),
    ],
)
def test_verify_approval_rejects_any_tampered_payload_field(
    field_name: str,
    tampered_value: object,
) -> None:
    """Mutating any security-relevant field invalidates payload hash and/or signature."""
    signer = ApprovalSigner(_make_keyring())
    bundle = signer.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]
    tampered_payload = bundle.canonical_payload.model_copy(
        update={field_name: tampered_value}
    )

    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer, bundle, expected_payload=tampered_payload)


def test_verify_approval_rejects_modified_or_malformed_signature_and_wrong_key() -> None:
    """Modified hex signature, non-hex signature, and wrong signing key all fail closed."""
    signer_k1 = ApprovalSigner(_make_keyring(key_id="k-2026-01", secret=f"hex:{_KEY_HEX_1}"))
    signer_wrong = ApprovalSigner(_make_keyring(key_id="k-2026-01", secret=f"hex:{_KEY_HEX_2}"))
    bundle = signer_k1.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]

    flipped_char = "0" if bundle.signature[-1] != "0" else "1"
    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer_k1, bundle, stored_signature=bundle.signature[:-1] + flipped_char)

    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer_k1, bundle, stored_signature="Z" * 64)

    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer_k1, bundle, stored_signature=bundle.signature[:-2])

    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer_wrong, bundle)


def test_verify_approval_rejects_unknown_key_retired_key_and_unsupported_metadata() -> None:
    """Unknown key_id, retired key, unsupported version, and unsupported algorithm fail closed."""
    signer = ApprovalSigner(_make_keyring(key_id="k-2026-01", secret=f"hex:{_KEY_HEX_1}"))
    bundle = signer.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]

    with pytest.raises(ApprovalKeyUnavailableError):
        _verify_bundle(signer, bundle, stored_key_id="k-unknown")

    retired_signer = ApprovalSigner(
        ApprovalKeyring(
            (
                ApprovalSigningKeyConfig(
                    key_id="k-2026-01",
                    secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                    status=SigningKeyStatus.RETIRED_UNTRUSTED,
                ),
            ),
            active_key_id=None,
        )
    )
    with pytest.raises(ApprovalKeyUnavailableError):
        _verify_bundle(retired_signer, bundle)

    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer, bundle, stored_canonical_version="finguard.approval.v99")

    with pytest.raises(ApprovalSignatureError):
        _verify_bundle(signer, bundle, stored_signing_algorithm="Ed25519")


# ---------------------------------------------------------------------------
# Canonicalization, bank-coordinate hashing, and domain separation
# ---------------------------------------------------------------------------


def test_canonical_serialization_determinism_unicode_and_optional_purpose() -> None:
    """Canonical bytes are deterministic, sorted, compact, UTF-8, and preserve null vs string."""
    signer = ApprovalSigner(_make_keyring())
    bundle_null = signer.sign_approval(**_sample_sign_kwargs(purpose=None))  # type: ignore[arg-type]
    bundle_str = signer.sign_approval(**_sample_sign_kwargs(purpose="null"))  # type: ignore[arg-type]
    bundle_unicode = signer.sign_approval(
        **_sample_sign_kwargs(purpose="₹2,500.00 — सेवाएं")  # type: ignore[arg-type]
    )

    raw_null = serialize_canonical_approval_payload(bundle_null.canonical_payload)
    raw_null_repeat = serialize_canonical_approval_payload(bundle_null.canonical_payload)
    assert raw_null == raw_null_repeat
    assert compute_approval_payload_hash(bundle_null.canonical_payload) == bundle_null.payload_hash

    decoded_null = json.loads(raw_null.decode("utf-8"))
    assert list(decoded_null.keys()) == sorted(decoded_null.keys())
    assert decoded_null["purpose"] is None
    assert bundle_null.payload_hash != bundle_str.payload_hash

    raw_unicode = serialize_canonical_approval_payload(bundle_unicode.canonical_payload)
    assert "₹2,500.00 — सेवाएं".encode("utf-8") in raw_unicode
    assert b": " not in raw_unicode
    assert b", " not in raw_unicode


def test_canonical_payload_rejects_float_bool_naive_datetime_and_padded_purpose() -> None:
    """Ambiguous floats, booleans, naive timestamps, and un-trimmed purpose fail closed."""
    signer = ApprovalSigner(_make_keyring())
    base_kwargs = _sample_sign_kwargs()

    with pytest.raises(ValidationDomainError):
        signer.sign_approval(**{**base_kwargs, "amount_minor": 100.5})  # type: ignore[arg-type]
    with pytest.raises(ValidationDomainError):
        signer.sign_approval(**{**base_kwargs, "amount_minor": True})  # type: ignore[arg-type]
    with pytest.raises(ValidationDomainError):
        signer.sign_approval(
            **{**base_kwargs, "issued_at": datetime(2026, 12, 27, 10, 0, 0)}  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationDomainError):
        signer.sign_approval(**{**base_kwargs, "purpose": " leading-space"})  # type: ignore[arg-type]


def test_beneficiary_bank_coordinates_hash_and_no_raw_coordinates_in_payload() -> None:
    """Bank-coordinate digest changes on every field and excludes raw details from payload."""
    base_hash = compute_beneficiary_bank_coordinates_hash(
        bank_account_number="999000111222",
        bank_name="FinGuard Synthetic Bank",
        currency="INR",
        routing_code="FGSB0000001",
    )
    assert len(base_hash) == 64
    assert base_hash != compute_beneficiary_bank_coordinates_hash(
        bank_account_number="999000111223",
        bank_name="FinGuard Synthetic Bank",
        currency="INR",
        routing_code="FGSB0000001",
    )
    assert base_hash != compute_beneficiary_bank_coordinates_hash(
        bank_account_number="999000111222",
        bank_name="Other Synthetic Bank",
        currency="INR",
        routing_code="FGSB0000001",
    )
    assert base_hash != compute_beneficiary_bank_coordinates_hash(
        bank_account_number="999000111222",
        bank_name="FinGuard Synthetic Bank",
        currency="INR",
        routing_code="FGSB0000002",
    )

    with pytest.raises(ValidationDomainError):
        compute_beneficiary_bank_coordinates_hash(
            bank_account_number="999000111222",
            bank_name="FinGuard Synthetic Bank",
            currency="USD",  # type: ignore[arg-type]
            routing_code="FGSB0000001",
        )

    signer = ApprovalSigner(_make_keyring())
    bundle = signer.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]
    serialized = serialize_canonical_approval_payload(bundle.canonical_payload).decode("utf-8")
    assert "999000111222" not in serialized
    assert "FGSB0000001" not in serialized


def test_domain_separated_signing_input_binds_key_id_and_rejects_newlines() -> None:
    """Signing input binds prefix, algorithm, key_id, and payload_hash with newline protection."""
    payload_hash = "d" * 64
    msg_k1 = build_approval_signing_input(
        canonical_version=CANONICAL_VERSION_V1,
        signing_algorithm=SigningAlgorithm.HMAC_SHA256.value,
        key_id="k1",
        payload_hash=payload_hash,
    )
    msg_k2 = build_approval_signing_input(
        canonical_version=CANONICAL_VERSION_V1,
        signing_algorithm=SigningAlgorithm.HMAC_SHA256.value,
        key_id="k2",
        payload_hash=payload_hash,
    )
    assert msg_k1.startswith(f"{SIGNING_DOMAIN_PREFIX_V1}\n".encode("utf-8"))
    assert msg_k1 != msg_k2
    assert hmac.new(_KEY_BYTES_1, msg_k1, hashlib.sha256).hexdigest() != hmac.new(
        _KEY_BYTES_1, msg_k2, hashlib.sha256
    ).hexdigest()

    with pytest.raises(ValueError):
        validate_key_id("k1\nforged")
    with pytest.raises(ApprovalKeyUnavailableError):
        build_approval_signing_input(
            canonical_version=CANONICAL_VERSION_V1,
            signing_algorithm=SigningAlgorithm.HMAC_SHA256.value,
            key_id="k1\nforged",
            payload_hash=payload_hash,
        )


# ---------------------------------------------------------------------------
# Key rotation and invalid keyring configuration
# ---------------------------------------------------------------------------


def test_key_rotation_preserves_verification_of_historical_approvals() -> None:
    """After rotating k1 -> verify_only and k2 -> active_signing, k1 still verifies."""
    signer_v1 = ApprovalSigner(_make_keyring(key_id="k1", secret=f"hex:{_KEY_HEX_1}"))
    old_bundle = signer_v1.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]

    rotated_keyring = ApprovalKeyring(
        (
            ApprovalSigningKeyConfig(
                key_id="k1",
                secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                status=SigningKeyStatus.VERIFY_ONLY,
            ),
            ApprovalSigningKeyConfig(
                key_id="k2",
                secret=SecretStr(f"hex:{_KEY_HEX_2}"),
                status=SigningKeyStatus.ACTIVE_SIGNING,
            ),
        ),
        active_key_id="k2",
    )
    signer_v2 = ApprovalSigner(rotated_keyring)
    new_bundle = signer_v2.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]

    assert new_bundle.key_id == "k2"
    _verify_bundle(signer_v2, old_bundle)
    _verify_bundle(signer_v2, new_bundle)


def test_active_key_validity_window_and_verify_only_cannot_sign() -> None:
    """not_before/not_after windows block signing outside validity; verify_only cannot sign."""
    window_keyring = _make_keyring(
        not_before=_ISSUED_AT + timedelta(seconds=10),
        not_after=_ISSUED_AT + timedelta(seconds=120),
    )
    window_signer = ApprovalSigner(window_keyring)

    with pytest.raises(ApprovalKeyUnavailableError):
        window_signer.sign_approval(**_sample_sign_kwargs(issued_at=_ISSUED_AT))  # type: ignore[arg-type]
    with pytest.raises(ApprovalKeyUnavailableError):
        window_signer.sign_approval(
            **_sample_sign_kwargs(issued_at=_ISSUED_AT + timedelta(seconds=120))  # type: ignore[arg-type]
        )

    bundle = window_signer.sign_approval(
        **_sample_sign_kwargs(issued_at=_ISSUED_AT + timedelta(seconds=10))  # type: ignore[arg-type]
    )
    assert bundle.key_id == "k-2026-01"

    verify_only_signer = ApprovalSigner(
        _make_keyring(status=SigningKeyStatus.VERIFY_ONLY)
    )
    with pytest.raises(ApprovalKeyUnavailableError):
        verify_only_signer.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]


def test_keyring_and_settings_reject_invalid_configurations() -> None:
    """Duplicate IDs, dual active keys, weak/odd hex keys, and bad active_key_id fail closed."""
    # Pure 48-char hex string (24 bytes) must NOT pass as 36-byte base64url.
    weak_hex_48 = "ab" * 24
    assert len(weak_hex_48) == 48
    with pytest.raises(ApprovalKeyUnavailableError, match=str(MIN_SIGNING_KEY_BYTES)):
        decode_signing_secret(weak_hex_48)

    with pytest.raises(ApprovalKeyUnavailableError):
        decode_signing_secret("abc")  # odd length hex

    with pytest.raises(ApprovalKeyUnavailableError):
        decode_signing_secret("hex:" + _KEY_HEX_1 + " ")  # trailing whitespace

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            approval_signing_active_key_id="k1",
            approval_signing_keys=(
                ApprovalSigningKeyConfig(
                    key_id="k1",
                    secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                    status=SigningKeyStatus.ACTIVE_SIGNING,
                ),
                ApprovalSigningKeyConfig(
                    key_id="k1",
                    secret=SecretStr(f"hex:{_KEY_HEX_2}"),
                    status=SigningKeyStatus.VERIFY_ONLY,
                ),
            ),
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            approval_signing_active_key_id="k1",
            approval_signing_keys=(
                ApprovalSigningKeyConfig(
                    key_id="k1",
                    secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                    status=SigningKeyStatus.ACTIVE_SIGNING,
                ),
                ApprovalSigningKeyConfig(
                    key_id="k2",
                    secret=SecretStr(f"hex:{_KEY_HEX_2}"),
                    status=SigningKeyStatus.ACTIVE_SIGNING,
                ),
            ),
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            approval_signing_active_key_id=None,
            approval_signing_keys=(
                ApprovalSigningKeyConfig(
                    key_id="k1",
                    secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                    status=SigningKeyStatus.ACTIVE_SIGNING,
                ),
            ),
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            approval_signing_active_key_id="k-missing",
            approval_signing_keys=(
                ApprovalSigningKeyConfig(
                    key_id="k1",
                    secret=SecretStr(f"hex:{_KEY_HEX_1}"),
                    status=SigningKeyStatus.VERIFY_ONLY,
                ),
            ),
        )

    with pytest.raises(ValidationError):
        ApprovalSigningKeyConfig(
            key_id="k1",
            secret=SecretStr(f"hex:{_KEY_HEX_1}"),
            status=SigningKeyStatus.ACTIVE_SIGNING,
            not_before=_EXPIRES_AT,
            not_after=_ISSUED_AT,
        )


# ---------------------------------------------------------------------------
# TTL configuration and expiry semantics
# ---------------------------------------------------------------------------


def test_ttl_defaults_and_independent_env_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default TTLs are 900s each and independently configurable via FINGUARD_BANK_* env vars."""
    monkeypatch.delenv("FINGUARD_BANK_APPROVAL_TTL_SECONDS", raising=False)
    monkeypatch.delenv("FINGUARD_BANK_REVIEW_TTL_SECONDS", raising=False)
    defaults = Settings(_env_file=None)
    assert defaults.approval_ttl_seconds == 900
    assert defaults.review_ttl_seconds == 900
    assert DEFAULT_APPROVAL_TTL_SECONDS == 900
    assert DEFAULT_REVIEW_TTL_SECONDS == 900

    monkeypatch.setenv("FINGUARD_BANK_APPROVAL_TTL_SECONDS", "1200")
    monkeypatch.setenv("FINGUARD_BANK_REVIEW_TTL_SECONDS", "300")
    overridden = Settings(_env_file=None)
    assert overridden.approval_ttl_seconds == 1200
    assert overridden.review_ttl_seconds == 300


@pytest.mark.parametrize(
    "bad_ttl",
    [0, -1, -900, True, False, 900.5, "900.0", "abc", "", "   ", "+900"],
)
def test_ttl_validation_rejects_zero_negative_bool_float_and_malformed_values(
    bad_ttl: object,
) -> None:
    """Both Settings and helper reject non-positive or malformed TTL values."""
    with pytest.raises(ValueError):
        validate_positive_ttl_seconds(bad_ttl)

    with pytest.raises(ValidationError):
        Settings(_env_file=None, approval_ttl_seconds=bad_ttl)  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        Settings(_env_file=None, review_ttl_seconds=bad_ttl)  # type: ignore[arg-type]


def test_expiry_boundary_and_review_expiry_capped_by_approval_expiry() -> None:
    """Expiry uses strict ``<`` (exact boundary is expired) and Gate B is capped by approval."""
    approval_exp = compute_approval_expiry(
        issued_at=_ISSUED_AT,
        approval_ttl_seconds=900,
    )
    assert approval_exp == _EXPIRES_AT
    assert is_expired(
        expires_at=approval_exp,
        evaluated_at=approval_exp - timedelta(microseconds=1),
    ) is False
    assert is_expired(expires_at=approval_exp, evaluated_at=approval_exp) is True

    # Gate A (no approval_expires_at) uses full review TTL.
    gate_a_exp = compute_review_expiry(
        reviewed_at=_ISSUED_AT + timedelta(seconds=60),
        review_ttl_seconds=900,
    )
    assert gate_a_exp == _ISSUED_AT + timedelta(seconds=960)

    # Gate B when approval expires first -> capped at approval.expires_at.
    gate_b_capped = compute_review_expiry(
        reviewed_at=_ISSUED_AT + timedelta(seconds=300),
        review_ttl_seconds=900,
        approval_expires_at=approval_exp,
    )
    assert gate_b_capped == approval_exp

    # Gate B when review TTL finishes first -> uses reviewed_at + review_ttl_seconds.
    gate_b_shorter = compute_review_expiry(
        reviewed_at=_ISSUED_AT + timedelta(seconds=60),
        review_ttl_seconds=120,
        approval_expires_at=approval_exp,
    )
    assert gate_b_shorter == _ISSUED_AT + timedelta(seconds=180)

    # Gate B on already-expired approval fails closed.
    with pytest.raises(ApprovalExpiredError):
        compute_review_expiry(
            reviewed_at=approval_exp,
            review_ttl_seconds=900,
            approval_expires_at=approval_exp,
        )

    signer = ApprovalSigner(_make_keyring())
    bundle = signer.sign_approval(**_sample_sign_kwargs())  # type: ignore[arg-type]
    with pytest.raises(ApprovalExpiredError):
        _verify_bundle(signer, bundle, evaluated_at=bundle.expires_at)

    with pytest.raises(ValidationDomainError):
        compute_approval_expiry(
            issued_at=datetime(2026, 12, 27, 10, 0, 0),
            approval_ttl_seconds=900,
        )


# ---------------------------------------------------------------------------
# Zero secret leakage checks
# ---------------------------------------------------------------------------


def test_secrets_never_leak_in_repr_exceptions_or_audit_details() -> None:
    """Signing secrets remain masked in repr/str/exceptions and rejected in audit payloads."""
    raw_secret = "f3" * 32
    cfg = ApprovalSigningKeyConfig(
        key_id="k-leak-check",
        secret=SecretStr(f"hex:{raw_secret}"),
        status=SigningKeyStatus.ACTIVE_SIGNING,
    )
    settings = Settings(
        _env_file=None,
        approval_signing_active_key_id="k-leak-check",
        approval_signing_keys=(cfg,),
    )
    keyring = ApprovalKeyring.from_settings(settings)

    assert raw_secret not in repr(settings)
    assert raw_secret not in str(settings)
    assert raw_secret not in repr(keyring)

    short_secret = "deadbeef"
    with pytest.raises(ApprovalKeyUnavailableError) as exc_info:
        decode_signing_secret(short_secret)
    assert short_secret not in str(exc_info.value)

    bad_secret = "not!a!valid!secret!"
    with pytest.raises(ApprovalKeyUnavailableError) as bad_exc_info:
        decode_signing_secret(bad_secret)
    assert bad_secret not in str(bad_exc_info.value)

    for sensitive_key in (
        "approval_signing_keys",
        "hmac_key",
        "hmac_secret",
        "signature_secret",
        "signing_key",
        "signing_secret",
    ):
        with pytest.raises(ValueError, match=sensitive_key):
            normalize_json_value({sensitive_key: "redacted-test"})
