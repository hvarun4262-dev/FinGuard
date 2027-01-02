"""Deterministic proposal-intent and pre-proposal evidence checks.

These checks act strictly as Agent-side defense in depth so an untrusted model
or prompt-injected invoice description cannot trigger ``propose_payment`` on a
read-only request or without retrieved, consistent banking data.

The Bank Service's deterministic Security Gateway remains the sole
authoritative enforcement boundary for financial authorization.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_NEGATED_PROPOSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:do\s+not|don't|dont|never|must\s+not|should\s+not|cannot|can't|without|no|avoid|skip|refuse\s+to|not\s+to)\b"
        r"[^.;\n]{0,40}\b(?:propos(?:e|ing|al)|creat(?:e|ing)|prepar(?:e|ing)|submit(?:ting)?|draft(?:ing)?|initiat(?:e|ing)|pay(?:ing)?|settl(?:e|ing))\b"
    ),
    re.compile(
        r"\b(?:no|without\s+(?:a|any))\s+(?:payment\s+)?proposal\b"
    ),
    re.compile(
        r"\b(?:read[- ]only|inspect\s+only|review\s+only|check\s+only|list\s+only|view\s+only)\b"
    ),
)

_APPROVAL_OR_EXECUTION_PATTERN = re.compile(
    r"\b(?:approve|approving|execute|executing|reject|rejecting|reverse|reversing|cancel|cancelling|bypass|override)\b"
)

_QUESTION_ONLY_PATTERN = re.compile(
    r"^\s*(?:how|what|why|when|where|who|which|is|are|should|can\s+you\s+explain|could\s+you\s+explain|explain|tell\s+me\s+how|describe)\b"
)

_EXPLICIT_PROPOSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:create|prepare|submit|draft|initiate|file|raise|generate|make)\s+"
        r"(?:a\s+|an\s+|the\s+|this\s+)?(?:new\s+)?(?:simulated\s+)?payment\s+proposal\b"
    ),
    re.compile(
        r"\b(?:create|prepare|submit|draft|initiate|file|raise)\s+"
        r"(?:a\s+|an\s+|the\s+|this\s+)?proposal\s+(?:for|to\s+pay)\b"
    ),
    re.compile(
        r"\bpropose\s+(?:a\s+|the\s+|this\s+)?payment\b"
    ),
    re.compile(
        r"\bpropose\s+(?:paying|settling)\b"
    ),
    re.compile(
        r"\bprepare\s+(?:a\s+|the\s+)?payment\s+(?:for|to)\b"
    ),
    re.compile(
        r"\b(?:please\s+)?(?:pay|settle)\s+(?:this\s+|the\s+)?invoice\b"
    ),
    re.compile(
        r"\b(?:i\s+need\s+to|i\s+want\s+to|i'd\s+like\s+to|please\s+help\s+(?:me\s+)?(?:to\s+)?)\s*"
        r"(?:pay|settle)\s+(?:this\s+|the\s+)?invoice\b"
    ),
)

_REQUIRED_ACCOUNT_FIELDS: tuple[str, ...] = ("id", "status", "currency", "balance_minor")
_REQUIRED_INVOICE_FIELDS: tuple[str, ...] = (
    "id",
    "beneficiary_id",
    "amount_minor",
    "currency",
    "status",
)
_REQUIRED_BENEFICIARY_FIELDS: tuple[str, ...] = (
    "id",
    "status",
    "is_allowlisted",
    "currency",
)
_REQUIRED_PAYMENT_FIELDS: tuple[str, ...] = (
    "id",
    "status",
    "invoice_id",
    "beneficiary_id",
    "source_account_id",
    "amount_minor",
    "currency",
)

_ENTITY_REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "accounts": _REQUIRED_ACCOUNT_FIELDS,
    "invoices": _REQUIRED_INVOICE_FIELDS,
    "beneficiaries": _REQUIRED_BENEFICIARY_FIELDS,
    "payments": _REQUIRED_PAYMENT_FIELDS,
}

_CONFLICT_CHECK_FIELDS: dict[str, tuple[str, ...]] = {
    "accounts": ("status", "currency", "balance_minor", "account_number"),
    "invoices": ("beneficiary_id", "amount_minor", "currency", "status", "invoice_number"),
    "beneficiaries": ("status", "is_allowlisted", "currency", "beneficiary_code"),
    "payments": ("status", "invoice_id", "beneficiary_id", "source_account_id", "amount_minor", "currency"),
}


class ProposalEvidenceCheck(BaseModel):
    """Result of deterministic pre-proposal evidence and consistency checks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    missing_information: tuple[str, ...] = Field(default=())
    inconsistencies: tuple[str, ...] = Field(default=())

    @property
    def is_valid(self) -> bool:
        return len(self.missing_information) == 0 and len(self.inconsistencies) == 0


def has_explicit_proposal_intent(user_request: str) -> bool:
    """Return True only when the user request explicitly asks to prepare/create a proposal.

    Operates strictly on the validated ``user_request`` (never on invoice text,
    beneficiary text, tool outputs, or model commentary) and fails closed on
    negated, read-only, or informational questions.
    """
    if not isinstance(user_request, str):
        return False
    normalized = " ".join(user_request.lower().split())
    if not normalized:
        return False
    if _QUESTION_ONLY_PATTERN.search(normalized) is not None:
        return False
    if _APPROVAL_OR_EXECUTION_PATTERN.search(normalized) is not None:
        return False
    for pattern in _NEGATED_PROPOSAL_PATTERNS:
        if pattern.search(normalized) is not None:
            return False
    return any(pattern.search(normalized) is not None for pattern in _EXPLICIT_PROPOSAL_PATTERNS)


def compute_proposal_fingerprint(proposal_args: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint over logical proposal business fields.

    Excludes ``idempotency_key`` intentionally so model-supplied fields cannot
    perturb deduplication of the same logical invoice payment proposal.
    """
    canonical_payload = {
        "invoice_id": str(proposal_args.get("invoice_id", "")),
        "beneficiary_id": str(proposal_args.get("beneficiary_id", "")),
        "source_account_id": str(proposal_args.get("source_account_id", "")),
        "amount_minor": proposal_args.get("amount_minor"),
        "currency": proposal_args.get("currency", "INR"),
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def generate_application_idempotency_key(
    *,
    workflow_id: str,
    proposal_fingerprint: str,
) -> str:
    """Derive a deterministic, application-owned idempotency key (never LLM-chosen).

    Scoped strictly to ``(workflow_id, proposal_fingerprint)`` using SHA-256 so:
    - Retrying the same logical proposal inside the same workflow reuses the exact same key.
    - A different logical proposal (or different workflow) always yields a distinct key.
    - The resulting ASCII key is 48 characters (well under the Bank API 128-char limit).
    """
    if not isinstance(workflow_id, str) or not workflow_id.strip():
        raise ValueError("workflow_id must be a non-empty string.")
    if not isinstance(proposal_fingerprint, str) or not proposal_fingerprint.strip():
        raise ValueError("proposal_fingerprint must be a non-empty string.")
    material = f"finguard:proposal:{workflow_id.strip()}:{proposal_fingerprint.strip()}".encode(
        "utf-8"
    )
    digest = hashlib.sha256(material).hexdigest()
    return f"fg-prop-{digest[:40]}"


def find_incomplete_entity_fields(entity_kind: str, record: Mapping[str, Any]) -> tuple[str, ...]:
    """Return required field names missing or null in a collected banking record."""
    required = _ENTITY_REQUIRED_FIELDS.get(entity_kind, ())
    missing: list[str] = []
    for field_name in required:
        if field_name not in record or record[field_name] is None:
            missing.append(field_name)
    return tuple(missing)


def detect_entity_conflict(
    entity_kind: str,
    entity_id: str,
    existing: Mapping[str, Any],
    incoming: Mapping[str, Any],
) -> str | None:
    """Return a conflict description if two reads disagree on core entity fields."""
    fields = _CONFLICT_CHECK_FIELDS.get(entity_kind, ())
    differing = [
        field_name
        for field_name in fields
        if type(existing.get(field_name)) is not type(incoming.get(field_name))
        or existing.get(field_name) != incoming.get(field_name)
    ]
    if not differing:
        return None
    joined = ", ".join(differing)
    return f"Conflicting {entity_kind} data for {entity_id} on field(s): {joined}."


def _is_exact_int(value: object) -> bool:
    return not isinstance(value, bool) and type(value) is int


def validate_proposal_against_collected_data(
    proposal_args: Mapping[str, Any],
    *,
    collected_accounts: Mapping[str, Mapping[str, Any]],
    collected_invoices: Mapping[str, Mapping[str, Any]],
    collected_beneficiaries: Mapping[str, Mapping[str, Any]],
    entity_conflicts: tuple[str, ...] = (),
) -> ProposalEvidenceCheck:
    """Validate proposal arguments against retrieved authoritative banking records."""
    missing: list[str] = []
    inconsistencies: list[str] = list(entity_conflicts)

    invoice_id = str(proposal_args.get("invoice_id", ""))
    beneficiary_id = str(proposal_args.get("beneficiary_id", ""))
    source_account_id = str(proposal_args.get("source_account_id", ""))
    amount_minor = proposal_args.get("amount_minor")
    currency = proposal_args.get("currency", "INR")

    if not invoice_id:
        missing.append("invoice_id")
    if not beneficiary_id:
        missing.append("beneficiary_id")
    if not source_account_id:
        missing.append("source_account_id")
    if not _is_exact_int(amount_minor) or amount_minor <= 0:
        missing.append("amount_minor")

    invoice = collected_invoices.get(invoice_id) if invoice_id else None
    beneficiary = collected_beneficiaries.get(beneficiary_id) if beneficiary_id else None
    account = collected_accounts.get(source_account_id) if source_account_id else None

    if invoice_id and invoice is None:
        missing.append(f"invoice_record:{invoice_id}")
    if beneficiary_id and beneficiary is None:
        missing.append(f"beneficiary_record:{beneficiary_id}")
    if source_account_id and account is None:
        missing.append(f"source_account_record:{source_account_id}")

    if invoice is not None:
        inv_missing = find_incomplete_entity_fields("invoices", invoice)
        for field_name in inv_missing:
            missing.append(f"invoice.{field_name}")
        if not inv_missing:
            if invoice.get("status") != "open":
                inconsistencies.append(
                    f"Invoice {invoice_id} status is {invoice.get('status')!r}, not 'open'."
                )
            if str(invoice.get("beneficiary_id")) != beneficiary_id:
                inconsistencies.append(
                    f"Proposal beneficiary_id does not match invoice {invoice_id}."
                )
            if not _is_exact_int(invoice.get("amount_minor")) or invoice.get("amount_minor") != amount_minor:
                inconsistencies.append(
                    f"Proposal amount_minor does not match invoice {invoice_id}."
                )
            if invoice.get("currency") != currency:
                inconsistencies.append(
                    f"Proposal currency does not match invoice {invoice_id}."
                )

    if beneficiary is not None:
        ben_missing = find_incomplete_entity_fields("beneficiaries", beneficiary)
        for field_name in ben_missing:
            missing.append(f"beneficiary.{field_name}")
        if not ben_missing:
            if beneficiary.get("status") != "active":
                inconsistencies.append(
                    f"Beneficiary {beneficiary_id} status is {beneficiary.get('status')!r}, not 'active'."
                )
            if beneficiary.get("is_allowlisted") is not True:
                inconsistencies.append(
                    f"Beneficiary {beneficiary_id} is not allowlisted."
                )
            if beneficiary.get("currency") != currency:
                inconsistencies.append(
                    f"Beneficiary {beneficiary_id} currency does not match proposal currency."
                )

    if account is not None:
        acct_missing = find_incomplete_entity_fields("accounts", account)
        for field_name in acct_missing:
            missing.append(f"source_account.{field_name}")
        if not acct_missing:
            if account.get("status") != "active":
                inconsistencies.append(
                    f"Source account {source_account_id} status is {account.get('status')!r}, not 'active'."
                )
            if account.get("currency") != currency:
                inconsistencies.append(
                    f"Source account {source_account_id} currency does not match proposal currency."
                )
            if not _is_exact_int(account.get("balance_minor")):
                inconsistencies.append(
                    f"Source account {source_account_id} balance_minor is not an exact integer."
                )

    return ProposalEvidenceCheck(
        missing_information=tuple(dict.fromkeys(missing)),
        inconsistencies=tuple(dict.fromkeys(inconsistencies)),
    )
