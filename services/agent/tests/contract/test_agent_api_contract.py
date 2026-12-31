"""Tests verifying contracts/openapi/agent_api.json and generated models."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

from app.bank_client.generated import ALLOWED_OPERATION_KEYS

REPO_ROOT = Path(__file__).resolve().parents[4]
CONTRACT_PATH = REPO_ROOT / "contracts" / "openapi" / "agent_api.json"
GEN_SCRIPT_PATH = REPO_ROOT / "scripts" / "gen-contracts.py"
GENERATED_DIR = REPO_ROOT / "services" / "agent" / "app" / "bank_client" / "generated"


def _load_gen_module() -> Any:
    module_name = "finguard_gen_contracts_contract_test"
    spec = importlib.util.spec_from_file_location(module_name, GEN_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _load_contract() -> dict[str, Any]:
    assert CONTRACT_PATH.is_file(), f"Missing contract file: {CONTRACT_PATH}"
    return json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))


def _collect_refs(node: Any, out: set[str]) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            out.add(ref)
        for value in node.values():
            _collect_refs(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, out)


def test_contract_is_valid_openapi_and_matches_generated_allowlist() -> None:
    gen = _load_gen_module()
    contract = _load_contract()

    assert str(contract["openapi"]).startswith("3.")
    assert contract["info"]["title"] == "FinGuard Agent-Facing Bank API"
    assert contract["components"]["securitySchemes"]["BearerAuth"] == {
        "type": "http",
        "scheme": "bearer",
        "description": contract["components"]["securitySchemes"]["BearerAuth"]["description"],
    }

    actual_ops: set[tuple[str, str]] = set()
    for path, path_item in contract["paths"].items():
        for method, operation in path_item.items():
            key = (method.upper(), path)
            actual_ops.add(key)
            assert operation["security"] == [{"BearerAuth": []}]
            assert (
                operation["x-finguard-required-permission"]
                in gen.PERMITTED_AGENT_PERMISSIONS
            )
            assert "401" in operation["responses"]
            assert "403" in operation["responses"]
            assert "500" in operation["responses"]

    expected_ops = {(op.normalized_method, op.path) for op in gen.ALLOWED_OPERATIONS}
    assert actual_ops == expected_ops
    assert actual_ops == ALLOWED_OPERATION_KEYS


def test_contract_excludes_all_forbidden_operations_and_schemas() -> None:
    gen = _load_gen_module()
    contract = _load_contract()

    actual_ops = {
        (method.upper(), path)
        for path, path_item in contract["paths"].items()
        for method in path_item
    }
    assert actual_ops.isdisjoint(gen.FORBIDDEN_OPERATIONS)

    for method, path in actual_ops:
        assert method in {"GET", "POST"}
        if method == "POST":
            assert path == "/api/v1/payments"
        segments = {seg.lower() for seg in path.split("/") if seg}
        assert segments.isdisjoint(gen.FORBIDDEN_PATH_SEGMENTS)

    schemas = contract["components"]["schemas"]
    assert set(schemas.keys()).isdisjoint(gen.FORBIDDEN_SCHEMA_NAMES)
    assert "BeneficiaryRead" not in schemas

    beneficiary_props = set(schemas["BeneficiarySummaryRead"]["properties"].keys())
    assert "bank_account_number" not in beneficiary_props
    assert "routing_code" not in beneficiary_props
    assert "masked_bank_account_number" in beneficiary_props


def test_contract_refs_resolve_and_proposal_schema_is_strict() -> None:
    contract = _load_contract()
    schemas = contract["components"]["schemas"]

    refs: set[str] = set()
    _collect_refs(contract, refs)
    prefix = "#/components/schemas/"
    for ref in refs:
        assert ref.startswith(prefix), f"Unexpected external ref: {ref}"
        assert ref[len(prefix) :] in schemas, f"Broken ref: {ref}"

    propose_schema = schemas["PaymentPropose"]
    assert propose_schema["additionalProperties"] is False
    assert set(propose_schema["required"]) == {
        "idempotency_key",
        "invoice_id",
        "beneficiary_id",
        "source_account_id",
        "amount_minor",
    }

    post_responses = contract["paths"]["/api/v1/payments"]["post"]["responses"]
    for code in ("201", "401", "403", "404", "409", "422", "429", "500", "503"):
        assert code in post_responses


def test_generated_models_match_contract_deterministically() -> None:
    gen = _load_gen_module()
    contract = _load_contract()

    expected_models = gen.generate_models_source(contract)
    expected_init = gen.generate_models_init_source(contract)
    assert (GENERATED_DIR / "models.py").read_text(encoding="utf-8") == expected_models
    assert (GENERATED_DIR / "__init__.py").read_text(encoding="utf-8") == expected_init
