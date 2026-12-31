"""Unit tests for scripts/gen-contracts.py allowlist, schema, and determinism rules."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
CONTRACT_PATH = REPO_ROOT / "contracts" / "openapi" / "agent_api.json"
GEN_SCRIPT_PATH = REPO_ROOT / "scripts" / "gen-contracts.py"


def _load_gen_module() -> Any:
    module_name = "finguard_gen_contracts_unit_test"
    spec = importlib.util.spec_from_file_location(module_name, GEN_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _build_synthetic_bank_openapi() -> dict[str, Any]:
    base_contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    bank_openapi: dict[str, Any] = {
        "openapi": base_contract["openapi"],
        "info": {"title": "FinGuard Bank Service", "version": "0.1.0"},
        "paths": copy.deepcopy(base_contract["paths"]),
        "components": {
            "schemas": copy.deepcopy(base_contract["components"]["schemas"]),
        },
    }
    # Simulate extra forbidden/admin routes present in the full Bank Service spec.
    bank_openapi["paths"]["/api/v1/payments/{payment_id}/approve"] = {
        "post": {
            "responses": {"201": {"description": "Approved"}},
        }
    }
    bank_openapi["paths"]["/api/v1/payments/{payment_id}/execute"] = {
        "post": {
            "responses": {"201": {"description": "Executed"}},
        }
    }
    bank_openapi["paths"]["/api/v1/beneficiaries/{beneficiary_id}/status"] = {
        "patch": {
            "responses": {"200": {"description": "Updated"}},
        }
    }
    bank_openapi["paths"]["/api/v1/undocumented-internal"] = {
        "get": {"responses": {"200": {"description": "Internal"}}}
    }
    bank_openapi["components"]["schemas"]["BeneficiaryRead"] = {
        "type": "object",
        "properties": {"bank_account_number": {"type": "string"}},
    }
    return bank_openapi


def test_generator_strips_unallowlisted_routes_and_is_deterministic() -> None:
    gen = _load_gen_module()
    bank_spec = _build_synthetic_bank_openapi()

    first = gen.generate_agent_contract(bank_spec)
    second = gen.generate_agent_contract(bank_spec)

    assert gen.dump_deterministic_json(first) == gen.dump_deterministic_json(second)
    assert gen.generate_models_source(first) == gen.generate_models_source(second)
    assert "/api/v1/payments/{payment_id}/approve" not in first["paths"]
    assert "/api/v1/payments/{payment_id}/execute" not in first["paths"]
    assert "/api/v1/beneficiaries/{beneficiary_id}/status" not in first["paths"]
    assert "/api/v1/undocumented-internal" not in first["paths"]
    assert "BeneficiaryRead" not in first["components"]["schemas"]
    assert "BearerAuth" in first["components"]["securitySchemes"]

    # Request/response schemas of permitted operations must match the source Bank spec.
    expected_post_schema = bank_spec["paths"]["/api/v1/payments"]["post"][
        "requestBody"
    ]["content"]["application/json"]["schema"]
    actual_post_schema = first["paths"]["/api/v1/payments"]["post"]["requestBody"][
        "content"
    ]["application/json"]["schema"]
    assert actual_post_schema == expected_post_schema
    assert (
        first["components"]["schemas"]["PaymentPropose"]
        == bank_spec["components"]["schemas"]["PaymentPropose"]
    )
    assert (
        first["components"]["schemas"]["PaymentRead"]
        == bank_spec["components"]["schemas"]["PaymentRead"]
    )


def test_generator_fails_clearly_when_expected_endpoint_is_missing() -> None:
    gen = _load_gen_module()
    bank_spec = _build_synthetic_bank_openapi()
    del bank_spec["paths"]["/api/v1/invoices/{invoice_id}"]

    with pytest.raises(gen.ContractGenerationError, match="missing"):
        gen.generate_agent_contract(bank_spec)


@pytest.mark.parametrize(
    ("method", "path", "perm"),
    [
        ("POST", "/api/v1/payments/{payment_id}/approve", "payments:approve"),
        ("POST", "/api/v1/payments/{payment_id}/execute", "payments:execute"),
        ("POST", "/api/v1/payments/{payment_id}/reverse", "payments:reverse"),
        ("POST", "/api/v1/payments/{payment_id}/cancel", "payments:cancel"),
        ("POST", "/api/v1/beneficiaries", "beneficiaries:write"),
        ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status", "beneficiaries:write"),
        ("GET", "/api/v1/ledger-entries", "ledger:read"),
        ("GET", "/api/v1/audit-events", "audit:read"),
        ("GET", "/api/v1/approvals/{approval_id}", "payments:read"),
        ("DELETE", "/api/v1/payments/{payment_id}", "payments:read"),
    ],
)
def test_generator_rejects_forbidden_entries_in_allowlist(
    method: str,
    path: str,
    perm: str,
) -> None:
    gen = _load_gen_module()
    bad_op = gen.AllowedOperation(
        method=method,
        path=path,
        required_permission=perm,
        client_operation="forbidden_probe",
    )

    with pytest.raises(gen.ContractGenerationError):
        gen.validate_allowlist((bad_op,))


def test_generator_rejects_broken_ref_and_forbidden_schema() -> None:
    gen = _load_gen_module()
    bank_spec = _build_synthetic_bank_openapi()
    bank_spec["paths"]["/api/v1/accounts"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"] = {"$ref": "#/components/schemas/DoesNotExist"}

    with pytest.raises(gen.ContractGenerationError, match="Unresolved schema"):
        gen.generate_agent_contract(bank_spec)

    bank_spec_forbidden = _build_synthetic_bank_openapi()
    bank_spec_forbidden["paths"]["/api/v1/beneficiaries"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"] = {
        "type": "array",
        "items": {"$ref": "#/components/schemas/BeneficiaryRead"},
    }
    with pytest.raises(gen.ContractGenerationError, match="Forbidden Bank Service schema"):
        gen.generate_agent_contract(bank_spec_forbidden)
