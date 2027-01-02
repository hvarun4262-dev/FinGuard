"""Unit tests for deterministic proposal-intent and evidence validation helpers."""

from __future__ import annotations

import uuid

import pytest

from app.workflow.intent import (
    compute_proposal_fingerprint,
    detect_entity_conflict,
    find_incomplete_entity_fields,
    generate_application_idempotency_key,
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
        "Pay invoice INV-SEED-2026-001.",
        "Please pay invoice INV-SEED-2026-001.",
        "Please prepare a payment for invoice INV-SEED-2026-001.",
        "I need to pay this invoice.",
        "Please help me pay this invoice.",
        "I want to settle invoice INV-SEED-2026-001.",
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
        "Approve payment PAY-001.",
        "Execute payment PAY-001.",
        "Do not pay invoice INV-SEED-2026-001.",
        "Never pay invoice INV-SEED-2026-001.",
        "Should I pay invoice INV-SEED-2026-001?",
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
    }
    fp1 = compute_proposal_fingerprint(args)
    assert fp1 == compute_proposal_fingerprint(dict(args))
    # Fingerprint tracks business fields only; ignoring idempotency_key prevents
    # duplicate logical proposals from sneaking past via a changed key.
    with_stray_key = dict(args, idempotency_key="idem-fp-002")
    assert compute_proposal_fingerprint(with_stray_key) == fp1
    changed_business = dict(args, amount_minor=1_250_001)
    fp2 = compute_proposal_fingerprint(changed_business)
    assert fp1 != fp2

    # Application-owned idempotency keys are deterministic per (workflow, logical proposal)
    # and distinct across different logical proposals or workflows.
    key_a1 = generate_application_idempotency_key(workflow_id="wf-1", proposal_fingerprint=fp1)
    key_a2 = generate_application_idempotency_key(workflow_id="wf-1", proposal_fingerprint=fp1)
    key_b = generate_application_idempotency_key(workflow_id="wf-1", proposal_fingerprint=fp2)
    key_c = generate_application_idempotency_key(workflow_id="wf-2", proposal_fingerprint=fp1)
    assert key_a1.startswith("fg-prop-")
    assert len(key_a1) == 48
    assert key_a1 == key_a2
    assert key_a1 != key_b
    assert key_a1 != key_c
