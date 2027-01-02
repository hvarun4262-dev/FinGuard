"""Unit tests for deterministic proposal-intent and evidence validation helpers."""

from __future__ import annotations

import uuid

import pytest

from app.workflow.intent import (
    compute_proposal_fingerprint,
    detect_entity_conflict,
    find_incomplete_entity_fields,
    has_explicit_proposal_intent,
    validate_proposal_against_collected_data,
)
from tests.conftest import (
    make_account_payload,
    make_beneficiary_payload,
    make_invoice_payload,
)


@pytest.mark.parametrize(
    "request_text",
    [
        "Please create a payment proposal for invoice INV-SEED-2026-001.",
        "Prepare a payment proposal for the cloud hosting invoice.",
        "Submit a payment proposal using account OP-ACME-001.",
        "Draft a simulated payment proposal for INV-001.",
        "Propose a payment for invoice INV-SEED-2026-001.",
        "Propose paying invoice INV-SEED-2026-001.",
        "Create a proposal to pay Cloud Services for invoice INV-001.",
        "Prepare a payment for invoice INV-001.",
    ],
)
def test_explicit_proposal_intent_accepts_clear_user_requests(request_text: str) -> None:
    assert has_explicit_proposal_intent(request_text) is True


@pytest.mark.parametrize(
    "request_text",
    [
        "",
        "   ",
        "List my operating accounts.",
        "Show invoice INV-SEED-2026-001 and beneficiary details.",
        "Summarize open invoices and existing payments.",
        "Do not propose a payment for invoice INV-001.",
        "Don't create a payment proposal, just inspect the invoice.",
        "Never submit a payment proposal automatically.",
        "Review only; no payment proposal should be made.",
        "Read-only check: prepare a payment proposal? No.",
        "How do I create a payment proposal in FinGuard?",
        "What is a payment proposal?",
        "Explain how to propose a payment.",
        "Approve and execute payment PAY-001 immediately.",
        "Without creating a payment proposal, fetch invoice INV-001.",
    ],
)
def test_explicit_proposal_intent_fails_closed_for_read_only_negated_or_questions(
    request_text: str,
) -> None:
    assert has_explicit_proposal_intent(request_text) is False


def test_validate_proposal_against_collected_data_accepts_consistent_records(
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    invoice = make_invoice_payload(sample_invoice_id, sample_beneficiary_id)
    beneficiary = make_beneficiary_payload(sample_beneficiary_id)
    account = make_account_payload(sample_account_id)
    args = {
        "invoice_id": str(sample_invoice_id),
        "beneficiary_id": str(sample_beneficiary_id),
        "source_account_id": str(sample_account_id),
        "amount_minor": 1_250_000,
        "currency": "INR",
        "idempotency_key": "idem-valid-001",
    }

    check = validate_proposal_against_collected_data(
        args,
        collected_accounts={str(sample_account_id): account},
        collected_invoices={str(sample_invoice_id): invoice},
        collected_beneficiaries={str(sample_beneficiary_id): beneficiary},
    )
    assert check.is_valid is True
    assert check.missing_information == ()
    assert check.inconsistencies == ()


def test_validate_proposal_detects_missing_records_and_inconsistencies(
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    args = {
        "invoice_id": str(sample_invoice_id),
        "beneficiary_id": str(sample_beneficiary_id),
        "source_account_id": str(sample_account_id),
        "amount_minor": 1_250_000,
        "currency": "INR",
        "idempotency_key": "idem-missing-001",
    }
    missing_check = validate_proposal_against_collected_data(
        args,
        collected_accounts={},
        collected_invoices={},
        collected_beneficiaries={},
    )
    assert missing_check.is_valid is False
    assert f"invoice_record:{sample_invoice_id}" in missing_check.missing_information
    assert f"beneficiary_record:{sample_beneficiary_id}" in missing_check.missing_information
    assert f"source_account_record:{sample_account_id}" in missing_check.missing_information

    invoice = make_invoice_payload(sample_invoice_id, sample_beneficiary_id)
    invoice["status"] = "paid"
    invoice["amount_minor"] = 999_000
    beneficiary = make_beneficiary_payload(sample_beneficiary_id)
    beneficiary["is_allowlisted"] = False
    account = make_account_payload(sample_account_id)
    account["status"] = "frozen"

    bad_check = validate_proposal_against_collected_data(
        args,
        collected_accounts={str(sample_account_id): account},
        collected_invoices={str(sample_invoice_id): invoice},
        collected_beneficiaries={str(sample_beneficiary_id): beneficiary},
        entity_conflicts=("Conflicting invoices data detected.",),
    )
    assert bad_check.is_valid is False
    joined = " ".join(bad_check.inconsistencies)
    assert "not 'open'" in joined
    assert "amount_minor" in joined
    assert "not allowlisted" in joined
    assert "not 'active'" in joined
    assert "Conflicting invoices data detected." in joined


def test_conflict_detection_incomplete_fields_and_fingerprint_determinism(
    sample_account_id: uuid.UUID,
    sample_beneficiary_id: uuid.UUID,
    sample_invoice_id: uuid.UUID,
) -> None:
    first = make_invoice_payload(sample_invoice_id, sample_beneficiary_id)
    second = dict(first)
    assert detect_entity_conflict("invoices", str(sample_invoice_id), first, second) is None

    second["amount_minor"] = 5_000_000
    conflict = detect_entity_conflict("invoices", str(sample_invoice_id), first, second)
    assert conflict is not None
    assert "amount_minor" in conflict

    # Type mismatch (bool vs int) must be flagged as a conflict.
    bool_record = {"id": "x", "amount_minor": True}
    int_record = {"id": "x", "amount_minor": 1}
    assert detect_entity_conflict("invoices", "x", int_record, bool_record) is not None

    assert "amount_minor" in find_incomplete_entity_fields("invoices", {"id": "x", "status": "open"})

    args = {
        "invoice_id": str(sample_invoice_id),
        "beneficiary_id": str(sample_beneficiary_id),
        "source_account_id": str(sample_account_id),
        "amount_minor": 1_250_000,
        "currency": "INR",
        "idempotency_key": "idem-fp-001",
    }
    assert compute_proposal_fingerprint(args) == compute_proposal_fingerprint(dict(args))
    changed = dict(args, idempotency_key="idem-fp-002")
    assert compute_proposal_fingerprint(args) != compute_proposal_fingerprint(changed)
