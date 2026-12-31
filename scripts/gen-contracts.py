"""Generate the restricted Agent-facing OpenAPI contract and Pydantic client models.

Reads the live FinGuard Bank Service FastAPI OpenAPI schema (without opening any
database connection), enforces an explicit allowlist and defense-in-depth denylist,
injects the Bank Service's actual ``BearerAuth`` scheme metadata, prunes unused
``$ref`` schemas deterministically, and emits:

- ``contracts/openapi/agent_api.json``
- ``services/agent/app/bank_client/generated/models.py``
- ``services/agent/app/bank_client/generated/__init__.py``

Usage (run from repository root):
    python scripts/gen-contracts.py
    python scripts/gen-contracts.py --check
"""

from __future__ import annotations

import argparse
import copy
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
BANK_SERVICE_DIR = REPO_ROOT / "services" / "bank"
DEFAULT_CONTRACT_PATH = REPO_ROOT / "contracts" / "openapi" / "agent_api.json"
DEFAULT_MODELS_DIR = (
    REPO_ROOT / "services" / "agent" / "app" / "bank_client" / "generated"
)

SCHEMA_REF_PREFIX = "#/components/schemas/"
BEARER_SCHEME_NAME = "BearerAuth"

# Error response schema injected alongside FastAPI's generated 2xx/422 responses
# to reflect services/bank/app/auth.py and services/bank/app/api/errors.py.
ERROR_RESPONSE_SCHEMA: dict[str, Any] = {
    "properties": {
        "detail": {
            "title": "Detail",
            "type": "string",
        }
    },
    "required": ["detail"],
    "title": "ErrorResponse",
    "type": "object",
}

_ERROR_SCHEMA_REF = f"{SCHEMA_REF_PREFIX}ErrorResponse"
_NON_MODEL_SCHEMAS: frozenset[str] = frozenset(
    {"ErrorResponse", "HTTPValidationError", "ValidationError"}
)

# Forbidden Bank Service schemas that must never appear in the restricted contract.
FORBIDDEN_SCHEMA_NAMES: frozenset[str] = frozenset(
    {
        "AccountCreate",
        "AccountStatusUpdate",
        "ApprovalRead",
        "ApprovalRevokeRequest",
        "ApprovalRevokeResponse",
        "AuditChainVerificationResult",
        "AuditEventRead",
        "BeneficiaryCreate",
        "BeneficiaryRead",
        "BeneficiaryUpdate",
        "GateAReviewResponse",
        "GateBReviewResponse",
        "InvoiceCreate",
        "InvoiceStatusUpdate",
        "LedgerEntryRead",
        "PaymentApprovalResponse",
        "PaymentApproveRequest",
        "PaymentCancel",
        "PaymentExecuteRequest",
        "PaymentExecuteResponse",
        "PaymentReconcileRequest",
        "PaymentReconcileResponse",
        "PaymentRejectRequest",
        "PaymentReverseRequest",
        "PaymentReverseResponse",
        "PaymentReviewRequest",
        "ReviewClearanceRead",
        "ReviewPackageRead",
        "TransactionRead",
        "TransactionReverseRequest",
        "TransactionReverseResponse",
    }
)


class ContractGenerationError(RuntimeError):
    """Raised when contract allowlist, security, or schema validation fails."""


@dataclass(frozen=True, slots=True)
class AllowedOperation:
    """Explicitly allowlisted Bank Service operation exposed to the Agent Service."""

    method: str
    path: str
    required_permission: str
    client_operation: str
    has_not_found: bool = False
    is_proposal_submit: bool = False

    @property
    def normalized_method(self) -> str:
        return self.method.upper()


# Explicit, reviewable Stage 5A allowlist covering categories A-D only:
# accounts (read), beneficiaries (masked read), invoices (read), payments (read + propose).
# Excluded intentionally even though some exist in Bank RBAC:
# - GET /health (unauthenticated liveness, not a financial API operation)
# - GET /api/v1/approvals/{approval_id} (approval/signing metadata; least privilege)
# - GET /api/v1/transactions{,/{transaction_id}} (not required for Stage 5A A-D)
ALLOWED_OPERATIONS: tuple[AllowedOperation, ...] = (
    AllowedOperation(
        method="GET",
        path="/api/v1/accounts",
        required_permission="accounts:read",
        client_operation="list_accounts",
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/accounts/{account_id}",
        required_permission="accounts:read",
        client_operation="get_account",
        has_not_found=True,
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/beneficiaries",
        required_permission="beneficiaries:read",
        client_operation="list_beneficiaries",
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/beneficiaries/{beneficiary_id}",
        required_permission="beneficiaries:read",
        client_operation="get_beneficiary",
        has_not_found=True,
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/invoices",
        required_permission="invoices:read",
        client_operation="list_invoices",
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/invoices/{invoice_id}",
        required_permission="invoices:read",
        client_operation="get_invoice",
        has_not_found=True,
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/payments",
        required_permission="payments:read",
        client_operation="list_payments",
    ),
    AllowedOperation(
        method="GET",
        path="/api/v1/payments/{payment_id}",
        required_permission="payments:read",
        client_operation="get_payment",
        has_not_found=True,
    ),
    AllowedOperation(
        method="POST",
        path="/api/v1/payments",
        required_permission="payments:propose",
        client_operation="submit_payment_proposal",
        has_not_found=True,
        is_proposal_submit=True,
    ),
)

PERMITTED_AGENT_PERMISSIONS: frozenset[str] = frozenset(
    {
        "accounts:read",
        "beneficiaries:read",
        "invoices:read",
        "payments:read",
        "payments:propose",
    }
)

FORBIDDEN_PERMISSIONS: frozenset[str] = frozenset(
    {
        "accounts:write",
        "beneficiaries:write",
        "invoices:write",
        "payments:cancel",
        "payments:approve",
        "payments:review",
        "payments:execute",
        "payments:reverse",
        "transactions:execute_internal",
        "ledger:read",
        "audit:read",
    }
)

FORBIDDEN_OPERATIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/api/v1/accounts"),
        ("PATCH", "/api/v1/accounts/{account_id}/status"),
        ("POST", "/api/v1/beneficiaries"),
        ("PATCH", "/api/v1/beneficiaries/{beneficiary_id}/status"),
        ("POST", "/api/v1/invoices"),
        ("PATCH", "/api/v1/invoices/{invoice_id}/status"),
        ("POST", "/api/v1/payments/{payment_id}/cancel"),
        ("POST", "/api/v1/payments/{payment_id}/approve"),
        ("POST", "/api/v1/payments/{payment_id}/reject"),
        ("GET", "/api/v1/payments/{payment_id}/review-package"),
        ("POST", "/api/v1/payments/{payment_id}/review"),
        ("GET", "/api/v1/approvals/{approval_id}"),
        ("POST", "/api/v1/approvals/{approval_id}/revoke"),
        ("POST", "/api/v1/payments/{payment_id}/execute"),
        ("POST", "/api/v1/payments/{payment_id}/reconcile"),
        ("POST", "/api/v1/payments/{payment_id}/reverse"),
        ("POST", "/api/v1/transactions/internal-transfers"),
        ("POST", "/api/v1/transactions/{transaction_id}/reverse"),
        ("GET", "/api/v1/ledger-entries"),
        ("GET", "/api/v1/audit-events"),
        ("GET", "/api/v1/audit-events/verify"),
    }
)

FORBIDDEN_PATH_SEGMENTS: frozenset[str] = frozenset(
    {
        "admin",
        "approvals",
        "approve",
        "audit-events",
        "cancel",
        "config",
        "database",
        "db",
        "execute",
        "internal",
        "internal-transfers",
        "keys",
        "ledger-entries",
        "policy",
        "reconcile",
        "reject",
        "reverse",
        "review",
        "review-package",
        "revoke",
        "signing",
        "tokens",
        "users",
    }
)

ALLOWED_POST_PATHS: frozenset[str] = frozenset({"/api/v1/payments"})
_PERMITTED_HTTP_METHODS: frozenset[str] = frozenset({"GET", "POST"})
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SCHEMA_NAME_ORDER_HINT = (
    "AccountType",
    "NormalBalance",
    "AccountStatus",
    "BeneficiaryStatus",
    "InvoiceStatus",
    "PaymentStatus",
    "AccountRead",
    "BeneficiarySummaryRead",
    "InvoiceRead",
    "PaymentRead",
    "PaymentPropose",
)


def validate_allowlist(allowlist: tuple[AllowedOperation, ...]) -> None:
    """Reject empty, duplicate, forbidden, or over-privileged allowlist entries."""
    if not allowlist:
        raise ContractGenerationError("Allowlist must contain at least one operation.")

    seen_routes: set[tuple[str, str]] = set()
    seen_names: set[str] = set()
    for op in allowlist:
        method = op.normalized_method
        key = (method, op.path)
        if key in seen_routes:
            raise ContractGenerationError(
                f"Duplicate allowlist entry for {method} {op.path}."
            )
        seen_routes.add(key)

        if op.client_operation in seen_names:
            raise ContractGenerationError(
                f"Duplicate client_operation name {op.client_operation!r}."
            )
        seen_names.add(op.client_operation)

        if key in FORBIDDEN_OPERATIONS:
            raise ContractGenerationError(
                f"Forbidden operation {method} {op.path} cannot enter Agent API allowlist."
            )

        if method not in _PERMITTED_HTTP_METHODS:
            raise ContractGenerationError(
                f"HTTP method {method} is forbidden in Agent API allowlist ({op.path})."
            )

        if method == "POST" and op.path not in ALLOWED_POST_PATHS:
            raise ContractGenerationError(
                f"POST is only permitted for {sorted(ALLOWED_POST_PATHS)}, got {op.path}."
            )

        segments = {seg.lower() for seg in op.path.split("/") if seg}
        forbidden_hits = sorted(segments & FORBIDDEN_PATH_SEGMENTS)
        if forbidden_hits:
            raise ContractGenerationError(
                f"Path {op.path} contains forbidden segment(s): {forbidden_hits}."
            )

        if op.required_permission in FORBIDDEN_PERMISSIONS:
            raise ContractGenerationError(
                f"Forbidden permission {op.required_permission!r} on {method} {op.path}."
            )
        if op.required_permission not in PERMITTED_AGENT_PERMISSIONS:
            raise ContractGenerationError(
                f"Permission {op.required_permission!r} is not approved for Agent API "
                f"contract ({method} {op.path})."
            )


def _collect_refs(node: Any, refs: set[str]) -> None:
    """Recursively collect every JSON Pointer ``$ref`` string under ``node``."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str):
            refs.add(ref)
        for value in node.values():
            _collect_refs(value, refs)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, refs)


def _resolve_schema_ref(ref: str) -> str:
    """Extract schema name from ``#/components/schemas/<Name>`` or fail closed."""
    if not ref.startswith(SCHEMA_REF_PREFIX):
        raise ContractGenerationError(f"Unsupported external or unknown $ref: {ref!r}.")
    schema_name = ref[len(SCHEMA_REF_PREFIX) :]
    if not schema_name or "/" in schema_name:
        raise ContractGenerationError(f"Invalid component schema $ref: {ref!r}.")
    return schema_name


def _error_response_entry(description: str) -> dict[str, Any]:
    return {
        "content": {
            "application/json": {
                "schema": {"$ref": _ERROR_SCHEMA_REF},
            }
        },
        "description": description,
    }


def _annotate_error_responses(
    responses: dict[str, Any],
    op: AllowedOperation,
) -> dict[str, Any]:
    """Attach standard Bank Service JSON error responses without altering 2xx/422."""
    annotated = copy.deepcopy(responses)
    annotated.setdefault(
        "401",
        _error_response_entry(
            "Authentication required (missing, malformed, duplicate, or invalid Bearer token)."
        ),
    )
    annotated.setdefault(
        "403",
        _error_response_entry(
            "Insufficient permissions for the authenticated agent_service principal."
        ),
    )
    if op.has_not_found:
        annotated.setdefault(
            "404",
            _error_response_entry(
                "Requested resource was not found or source account is not accessible to this principal."
            ),
        )
    if op.is_proposal_submit:
        annotated.setdefault(
            "409",
            _error_response_entry(
                "Idempotency key conflict or duplicate active/executed payment for invoice."
            ),
        )
        annotated.setdefault(
            "429",
            {
                **_error_response_entry(
                    "Per-principal proposal attempt limit exceeded; inspect Retry-After header."
                ),
                "headers": {
                    "Retry-After": {
                        "description": "Minimum wait time in seconds before retrying.",
                        "schema": {"type": "string"},
                    }
                },
            },
        )
        annotated.setdefault(
            "503",
            _error_response_entry(
                "Proposal rate-limit configuration or service prerequisite unavailable (fail-closed)."
            ),
        )
    annotated.setdefault(
        "500",
        _error_response_entry(
            "Internal Bank Service persistence failure (sanitized response)."
        ),
    )
    return annotated


def _validate_all_refs_resolve(contract: dict[str, Any]) -> None:
    """Verify every ``$ref`` in the final restricted contract resolves internally."""
    schemas = contract.get("components", {}).get("schemas", {})
    refs: set[str] = set()
    _collect_refs(contract, refs)
    missing = sorted(
        ref for ref in refs if _resolve_schema_ref(ref) not in schemas
    )
    if missing:
        raise ContractGenerationError(
            f"Restricted contract contains broken $ref reference(s): {missing}."
        )


def generate_agent_contract(
    bank_openapi: dict[str, Any],
    *,
    allowlist: tuple[AllowedOperation, ...] = ALLOWED_OPERATIONS,
) -> dict[str, Any]:
    """Build the restricted, deterministic Agent-facing OpenAPI document."""
    validate_allowlist(allowlist)

    bank_paths = bank_openapi.get("paths")
    bank_schemas = bank_openapi.get("components", {}).get("schemas")
    if not isinstance(bank_paths, dict) or not isinstance(bank_schemas, dict):
        raise ContractGenerationError(
            "Bank OpenAPI document must define dict 'paths' and 'components.schemas'."
        )

    restricted_paths: dict[str, dict[str, Any]] = {}
    referenced_schemas: set[str] = set()

    for op in sorted(allowlist, key=lambda item: (item.path, item.normalized_method)):
        path_item = bank_paths.get(op.path)
        if not isinstance(path_item, dict):
            raise ContractGenerationError(
                f"Allowlisted path missing from Bank OpenAPI spec: {op.path}."
            )
        method_key = op.normalized_method.lower()
        raw_operation = path_item.get(method_key)
        if not isinstance(raw_operation, dict):
            raise ContractGenerationError(
                f"Allowlisted operation missing from Bank OpenAPI spec: "
                f"{op.normalized_method} {op.path}."
            )

        operation = copy.deepcopy(raw_operation)
        operation["security"] = [{BEARER_SCHEME_NAME: []}]
        operation["x-finguard-required-permission"] = op.required_permission
        operation["x-finguard-client-operation"] = op.client_operation

        raw_responses = operation.get("responses")
        if not isinstance(raw_responses, dict):
            raise ContractGenerationError(
                f"Operation {op.normalized_method} {op.path} is missing 'responses'."
            )
        operation["responses"] = _annotate_error_responses(raw_responses, op)

        op_refs: set[str] = set()
        _collect_refs(operation, op_refs)
        for ref in op_refs:
            schema_name = _resolve_schema_ref(ref)
            if schema_name == "ErrorResponse":
                continue
            if schema_name not in bank_schemas:
                raise ContractGenerationError(
                    f"Unresolved schema $ref {ref!r} referenced by "
                    f"{op.normalized_method} {op.path}."
                )
            referenced_schemas.add(schema_name)

        restricted_paths.setdefault(op.path, {})[method_key] = operation

    # Transitively collect all nested component schema dependencies.
    pruned_schemas: dict[str, Any] = {
        "ErrorResponse": copy.deepcopy(ERROR_RESPONSE_SCHEMA)
    }
    queue = sorted(referenced_schemas)
    seen: set[str] = set()
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        if name in FORBIDDEN_SCHEMA_NAMES:
            raise ContractGenerationError(
                f"Forbidden Bank Service schema {name!r} was pulled into Agent API contract."
            )
        schema_obj = bank_schemas.get(name)
        if not isinstance(schema_obj, dict):
            raise ContractGenerationError(
                f"Missing component schema {name!r} referenced by contract."
            )
        pruned_schemas[name] = copy.deepcopy(schema_obj)
        nested_refs: set[str] = set()
        _collect_refs(schema_obj, nested_refs)
        for ref in sorted(nested_refs):
            nested_name = _resolve_schema_ref(ref)
            if nested_name not in seen:
                queue.append(nested_name)

    forbidden_present = sorted(set(pruned_schemas.keys()) & FORBIDDEN_SCHEMA_NAMES)
    if forbidden_present:
        raise ContractGenerationError(
            f"Forbidden schema(s) present in restricted contract: {forbidden_present}."
        )

    bank_info = bank_openapi.get("info", {})
    contract: dict[str, Any] = {
        "openapi": str(bank_openapi.get("openapi", "3.1.0")),
        "info": {
            "title": "FinGuard Agent-Facing Bank API",
            "version": str(bank_info.get("version", "0.1.0")),
            "description": (
                "Restricted allowlisted OpenAPI subset of the FinGuard Bank Service API "
                "for the isolated Stage 5 Agent Service (principal_type='agent_service'). "
                "This contract is a client-side security boundary only and never replaces "
                "Bank Service authentication, RBAC, account ACLs, or the deterministic "
                "Security Gateway. Bank Service routes enforce opaque Bearer token auth "
                "via request headers in app.auth.get_current_principal."
            ),
            "x-finguard-source-service": str(
                bank_info.get("title", "FinGuard Bank Service")
            ),
        },
        "paths": restricted_paths,
        "components": {
            "securitySchemes": {
                BEARER_SCHEME_NAME: {
                    "type": "http",
                    "scheme": "bearer",
                    "description": (
                        "Opaque high-entropy Bearer token (>= 32 random bytes) verified "
                        "server-side via SHA-256 digest and hmac.compare_digest against "
                        "FINGUARD_BANK_AUTH_PRINCIPALS (PrincipalType.AGENT_SERVICE). "
                        "Supplied to the Agent Service via BANK_API_TOKEN."
                    ),
                }
            },
            "schemas": pruned_schemas,
        },
    }

    _validate_all_refs_resolve(contract)
    return contract


def dump_deterministic_json(document: dict[str, Any]) -> str:
    """Serialize an OpenAPI dictionary deterministically with trailing newline."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _enum_member_name(value: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").upper()
    if not ident or ident[0].isdigit():
        ident = f"VALUE_{ident}"
    return ident


def _schema_sort_key(name: str) -> tuple[int, int, str]:
    if name in _SCHEMA_NAME_ORDER_HINT:
        return (0, _SCHEMA_NAME_ORDER_HINT.index(name), name)
    return (1, 0, name)


def _render_type_expr(
    schema: dict[str, Any],
    *,
    prop_name: str,
    model_name: str,
    is_input_model: bool,
) -> str:
    """Render a deterministic Python type annotation from an OpenAPI schema fragment."""
    if "$ref" in schema:
        return _resolve_schema_ref(schema["$ref"])

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        parts: list[str] = []
        has_null = False
        for branch in schema["anyOf"]:
            if isinstance(branch, dict) and branch.get("type") == "null":
                has_null = True
                continue
            if not isinstance(branch, dict):
                raise ContractGenerationError(
                    f"Unsupported anyOf branch in {model_name}.{prop_name}: {branch!r}."
                )
            parts.append(
                _render_type_expr(
                    branch,
                    prop_name=prop_name,
                    model_name=model_name,
                    is_input_model=is_input_model,
                )
            )
        if not parts:
            return "None"
        if is_input_model and prop_name == "purpose" and parts == ["str"] and has_null:
            return "OptionalTrimmedStr"
        expr = " | ".join(parts)
        return f"{expr} | None" if has_null else expr

    if is_input_model and prop_name == "currency":
        return "SupportedCurrency"
    if prop_name == "amount_minor":
        return "ExactPositiveInt64"
    if prop_name == "balance_minor":
        return "ExactNonNegativeInt64"
    if is_input_model and prop_name == "idempotency_key":
        return "NonEmptyTrimmedStr"

    schema_type = schema.get("type")
    schema_format = schema.get("format")
    if schema_type == "string":
        if schema_format == "uuid":
            return "uuid.UUID"
        if schema_format == "date-time":
            return "datetime"
        if schema_format == "date":
            return "date"
        return "str"
    if schema_type == "integer":
        return "int"
    if schema_type == "boolean":
        return "bool"
    if schema_type == "null":
        return "None"
    if schema_type == "array":
        items = schema.get("items")
        if not isinstance(items, dict):
            raise ContractGenerationError(
                f"Array schema {model_name}.{prop_name} missing dict 'items'."
            )
        item_expr = _render_type_expr(
            items,
            prop_name=prop_name,
            model_name=model_name,
            is_input_model=is_input_model,
        )
        return f"list[{item_expr}]"
    raise ContractGenerationError(
        f"Unsupported OpenAPI schema for {model_name}.{prop_name}: {schema!r}."
    )


def _extract_max_length(schema: dict[str, Any]) -> int | None:
    if isinstance(schema.get("maxLength"), int) and not isinstance(
        schema.get("maxLength"), bool
    ):
        return schema["maxLength"]
    if isinstance(schema.get("anyOf"), list):
        for branch in schema["anyOf"]:
            if isinstance(branch, dict) and isinstance(branch.get("maxLength"), int):
                return branch["maxLength"]
    return None


def _is_nullable(schema: dict[str, Any]) -> bool:
    if schema.get("type") == "null":
        return True
    if isinstance(schema.get("anyOf"), list):
        return any(
            isinstance(branch, dict) and branch.get("type") == "null"
            for branch in schema["anyOf"]
        )
    return False


def generate_models_source(contract: dict[str, Any]) -> str:
    """Generate strict, frozen Pydantic v2 models from the restricted OpenAPI contract."""
    schemas = contract.get("components", {}).get("schemas", {})
    if not isinstance(schemas, dict):
        raise ContractGenerationError("Contract missing 'components.schemas'.")

    enum_names: list[str] = []
    model_names: list[str] = []
    for name in sorted(schemas.keys(), key=_schema_sort_key):
        if name in _NON_MODEL_SCHEMAS:
            continue
        if not _SAFE_IDENT_RE.fullmatch(name):
            raise ContractGenerationError(f"Unsafe schema identifier: {name!r}.")
        obj = schemas[name]
        if not isinstance(obj, dict):
            raise ContractGenerationError(f"Schema {name!r} must be a dict.")
        if obj.get("type") == "string" and isinstance(obj.get("enum"), list):
            enum_names.append(name)
        elif obj.get("type") == "object" and isinstance(obj.get("properties"), dict):
            model_names.append(name)
        else:
            raise ContractGenerationError(
                f"Unsupported component schema shape for {name!r}."
            )

    operations: list[tuple[str, str, str, str]] = []
    for path in sorted(contract.get("paths", {}).keys()):
        path_item = contract["paths"][path]
        for method in sorted(path_item.keys()):
            op_obj = path_item[method]
            operations.append(
                (
                    method.upper(),
                    path,
                    str(op_obj["x-finguard-required-permission"]),
                    str(op_obj["x-finguard-client-operation"]),
                )
            )

    lines: list[str] = [
        '"""AUTO-GENERATED BY scripts/gen-contracts.py — DO NOT EDIT MANUALLY.',
        "",
        "Strict Pydantic v2 models and explicit allowlist metadata derived strictly from",
        "``contracts/openapi/agent_api.json``.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass",
        "from datetime import date, datetime",
        "from enum import Enum",
        "from typing import Annotated",
        "import uuid",
        "",
        "from pydantic import BaseModel, BeforeValidator, ConfigDict, Field",
        "",
        "INT64_MAX: int = (1 << 63) - 1",
        'SUPPORTED_CURRENCIES: tuple[str, ...] = ("INR",)',
        "",
        "",
        "def _validate_positive_int64(value: object) -> int:",
        '    """Validate exact positive signed 64-bit integer minor units (no bool/float/str)."""',
        "    if isinstance(value, bool) or not isinstance(value, int):",
        '        raise ValueError("Minor-unit amount must be an exact integer.")',
        "    if value <= 0 or value > INT64_MAX:",
        '        raise ValueError("Minor-unit amount must be in range [1, INT64_MAX].")',
        "    return value",
        "",
        "",
        "def _validate_non_negative_int64(value: object) -> int:",
        '    """Validate exact non-negative signed 64-bit integer minor units (no bool/float/str)."""',
        "    if isinstance(value, bool) or not isinstance(value, int):",
        '        raise ValueError("Minor-unit balance must be an exact integer.")',
        "    if value < 0 or value > INT64_MAX:",
        '        raise ValueError("Minor-unit balance must be in range [0, INT64_MAX].")',
        "    return value",
        "",
        "",
        "def _validate_supported_currency(value: object) -> str:",
        '    """Validate exact supported ISO-4217 currency code (ADR 0003)."""',
        "    if not isinstance(value, str) or value not in SUPPORTED_CURRENCIES:",
        '        raise ValueError(f"Unsupported currency {value!r}; supported: {SUPPORTED_CURRENCIES}.")',
        "    return value",
        "",
        "",
        "def _validate_non_empty_trimmed_str(value: object) -> str:",
        '    """Trim surrounding whitespace and reject non-string or blank values."""',
        "    if not isinstance(value, str):",
        '        raise ValueError("Value must be a string.")',
        "    stripped = value.strip()",
        "    if not stripped:",
        '        raise ValueError("Value must not be empty or whitespace-only.")',
        "    return stripped",
        "",
        "",
        "def _validate_optional_trimmed_str(value: object) -> str | None:",
        '    """Trim optional string values and normalize empty/whitespace to None."""',
        "    if value is None:",
        "        return None",
        "    if not isinstance(value, str):",
        '        raise ValueError("Value must be a string or null.")',
        "    stripped = value.strip()",
        "    return stripped if stripped else None",
        "",
        "",
        "ExactPositiveInt64 = Annotated[int, BeforeValidator(_validate_positive_int64)]",
        "ExactNonNegativeInt64 = Annotated[int, BeforeValidator(_validate_non_negative_int64)]",
        "SupportedCurrency = Annotated[str, BeforeValidator(_validate_supported_currency)]",
        "NonEmptyTrimmedStr = Annotated[str, BeforeValidator(_validate_non_empty_trimmed_str)]",
        "OptionalTrimmedStr = Annotated[str | None, BeforeValidator(_validate_optional_trimmed_str)]",
        "",
        "",
        "@dataclass(frozen=True, slots=True)",
        "class OperationSpec:",
        '    """Immutable metadata for a single allowlisted Bank API operation."""',
        "",
        "    method: str",
        "    path_template: str",
        "    required_permission: str",
        "    client_operation: str",
        "",
        "",
        "ALLOWED_OPERATIONS: tuple[OperationSpec, ...] = (",
    ]

    for method, path, perm, client_op in operations:
        lines.extend(
            [
                "    OperationSpec(",
                f'        method="{method}",',
                f'        path_template="{path}",',
                f'        required_permission="{perm}",',
                f'        client_operation="{client_op}",',
                "    ),",
            ]
        )

    lines.extend(
        [
            ")",
            "",
            "ALLOWED_OPERATION_KEYS: frozenset[tuple[str, str]] = frozenset(",
            "    (op.method, op.path_template) for op in ALLOWED_OPERATIONS",
            ")",
            "",
            "",
            "class _ContractModel(BaseModel):",
            '    """Immutable strict base model rejecting undeclared fields."""',
            "",
            '    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)',
        ]
    )

    for enum_name in enum_names:
        values = schemas[enum_name]["enum"]
        lines.extend(["", "", f"class {enum_name}(str, Enum):"])
        for raw_val in values:
            if not isinstance(raw_val, str):
                raise ContractGenerationError(
                    f"Enum {enum_name} contains non-string member {raw_val!r}."
                )
            lines.append(f'    {_enum_member_name(raw_val)} = "{raw_val}"')

    for model_name in model_names:
        obj = schemas[model_name]
        properties: dict[str, Any] = obj["properties"]
        required_fields: set[str] = set(obj.get("required", ()))
        is_input_model = not model_name.endswith("Read")
        lines.extend(["", "", f"class {model_name}(_ContractModel):"])
        if not properties:
            lines.append("    pass")
            continue

        ordered_props = sorted(
            properties.items(),
            key=lambda item: (0 if item[0] in required_fields else 1, item[0]),
        )
        for prop_name, prop_schema in ordered_props:
            if not _SAFE_IDENT_RE.fullmatch(prop_name):
                raise ContractGenerationError(
                    f"Unsafe property name {prop_name!r} on {model_name}."
                )
            type_expr = _render_type_expr(
                prop_schema,
                prop_name=prop_name,
                model_name=model_name,
                is_input_model=is_input_model,
            )
            max_len = _extract_max_length(prop_schema) if is_input_model else None
            has_default = "default" in prop_schema
            default_repr = repr(prop_schema["default"]) if has_default else None

            if prop_name in required_fields:
                if max_len is not None:
                    lines.append(f"    {prop_name}: {type_expr} = Field(max_length={max_len})")
                else:
                    lines.append(f"    {prop_name}: {type_expr}")
            elif has_default:
                if max_len is not None:
                    lines.append(
                        f"    {prop_name}: {type_expr} = Field(default={default_repr}, max_length={max_len})"
                    )
                else:
                    lines.append(f"    {prop_name}: {type_expr} = {default_repr}")
            elif _is_nullable(prop_schema):
                if max_len is not None:
                    lines.append(
                        f"    {prop_name}: {type_expr} = Field(default=None, max_length={max_len})"
                    )
                else:
                    lines.append(f"    {prop_name}: {type_expr} = None")
            else:
                lines.append(f"    {prop_name}: {type_expr}")

    lines.append("")
    return "\n".join(lines)


def generate_models_init_source(contract: dict[str, Any]) -> str:
    """Generate deterministic ``generated/__init__.py`` re-exports."""
    schemas = contract.get("components", {}).get("schemas", {})
    export_names = [
        "ALLOWED_OPERATIONS",
        "ALLOWED_OPERATION_KEYS",
        "ExactNonNegativeInt64",
        "ExactPositiveInt64",
        "INT64_MAX",
        "NonEmptyTrimmedStr",
        "OperationSpec",
        "OptionalTrimmedStr",
        "SUPPORTED_CURRENCIES",
        "SupportedCurrency",
    ]
    for name in sorted(schemas.keys(), key=_schema_sort_key):
        if name not in _NON_MODEL_SCHEMAS:
            export_names.append(name)

    sorted_exports = sorted(export_names)
    lines = [
        '"""AUTO-GENERATED BY scripts/gen-contracts.py — DO NOT EDIT MANUALLY."""',
        "",
        "from app.bank_client.generated.models import (",
    ]
    for name in sorted_exports:
        lines.append(f"    {name},")
    lines.extend([")", "", "__all__ = ["])
    for name in sorted_exports:
        lines.append(f'    "{name}",')
    lines.extend(["]", ""])
    return "\n".join(lines)


def _verify_live_bank_permissions(bank_app: Any, allowlist: tuple[AllowedOperation, ...]) -> None:
    """Cross-check every allowlisted operation against Bank Service route permissions."""
    from fastapi import routing as fastapi_routing
    from fastapi.dependencies.models import Dependant
    from fastapi.routing import APIRoute

    from app.auth import (
        PRINCIPAL_TYPE_PERMISSIONS,
        Permission,
        PrincipalType,
        get_current_principal,
    )

    def _iter_dependants(dep: Dependant):
        yield dep
        for sub in dep.dependencies:
            yield from _iter_dependants(sub)

    route_map: dict[tuple[str, str], Any] = {}
    iter_contexts = getattr(fastapi_routing, "iter_route_contexts", None)
    if callable(iter_contexts):
        for ctx in iter_contexts(bank_app.routes):
            original = getattr(ctx, "original_route", ctx)
            if isinstance(original, APIRoute):
                for method in ctx.methods or ():
                    route_map[(method.upper(), ctx.path)] = ctx
    else:
        for route in bank_app.routes:
            if isinstance(route, APIRoute):
                for method in route.methods or ():
                    route_map[(method.upper(), route.path)] = route

    agent_permissions = PRINCIPAL_TYPE_PERMISSIONS[PrincipalType.AGENT_SERVICE]
    for op in allowlist:
        key = (op.normalized_method, op.path)
        route = route_map.get(key)
        if route is None:
            raise ContractGenerationError(
                f"Allowlisted route missing from live Bank FastAPI app: {key!r}."
            )
        dependants = list(_iter_dependants(route.dependant))
        has_auth = any(dep.call is get_current_principal for dep in dependants)
        if not has_auth:
            raise ContractGenerationError(
                f"Allowlisted route {key!r} is missing get_current_principal auth dependency."
            )
        declared_perms = {
            getattr(dep.call, "_required_permission")
            for dep in dependants
            if getattr(dep.call, "_required_permission", None) is not None
        }
        expected_perm = Permission(op.required_permission)
        if declared_perms != {expected_perm}:
            raise ContractGenerationError(
                f"Allowlisted route {key!r} declared permissions {declared_perms!r}, "
                f"expected {{{expected_perm!r}}}."
            )
        if expected_perm not in agent_permissions:
            raise ContractGenerationError(
                f"Permission {expected_perm.value!r} on {key!r} is NOT granted to "
                f"PrincipalType.AGENT_SERVICE in Bank Service auth.py."
            )


def load_bank_openapi_from_app() -> dict[str, Any]:
    """Import Bank Service ``create_app`` safely (no DB connection) and dump OpenAPI."""
    existing_app = sys.modules.get("app")
    if existing_app is not None:
        existing_file = getattr(existing_app, "__file__", "") or ""
        if str(BANK_SERVICE_DIR) not in str(Path(existing_file).resolve()):
            raise ContractGenerationError(
                "A different 'app' package is already loaded in sys.modules. "
                "Run scripts/gen-contracts.py in its own Python process."
            )

    bank_path_str = str(BANK_SERVICE_DIR)
    inserted = False
    if bank_path_str not in sys.path:
        sys.path.insert(0, bank_path_str)
        inserted = True

    try:
        from app.config import Settings
        from app.main import create_app

        settings = Settings(
            environment="test",
            database_url=None,
            migration_database_url=None,
            auth_principals=(),
            approval_signing_active_key_id=None,
            approval_signing_keys=(),
            _env_file=None,
        )
        bank_app = create_app(
            settings=settings,
            policy_config=None,
            approval_keyring=None,
        )
        _verify_live_bank_permissions(bank_app, ALLOWED_OPERATIONS)
        return bank_app.openapi()
    finally:
        if inserted and bank_path_str in sys.path:
            sys.path.remove(bank_path_str)


def _write_or_check(path: Path, expected_content: str, *, check_only: bool) -> list[str]:
    if check_only:
        if not path.is_file():
            return [f"Missing generated file: {path}"]
        actual = path.read_text(encoding="utf-8")
        if actual != expected_content:
            return [f"Generated file is out of date: {path}"]
        return []
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(expected_content, encoding="utf-8", newline="\n")
    return []


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate restricted FinGuard Agent API OpenAPI contract and client models."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed contract and generated files match without modifying disk.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_CONTRACT_PATH,
        help=f"Output OpenAPI JSON path (default: {DEFAULT_CONTRACT_PATH}).",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=DEFAULT_MODELS_DIR,
        help=f"Output directory for generated models (default: {DEFAULT_MODELS_DIR}).",
    )
    parser.add_argument(
        "--bank-openapi-json",
        type=Path,
        default=None,
        help="Optional pre-exported Bank OpenAPI JSON file (skips importing Bank Service).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        if args.bank_openapi_json is not None:
            bank_openapi = json.loads(
                args.bank_openapi_json.read_text(encoding="utf-8")
            )
        else:
            bank_openapi = load_bank_openapi_from_app()

        contract = generate_agent_contract(bank_openapi)
        contract_json = dump_deterministic_json(contract)
        models_py = generate_models_source(contract)
        models_init_py = generate_models_init_source(contract)

        errors: list[str] = []
        errors.extend(_write_or_check(args.output, contract_json, check_only=args.check))
        errors.extend(
            _write_or_check(
                args.models_dir / "models.py", models_py, check_only=args.check
            )
        )
        errors.extend(
            _write_or_check(
                args.models_dir / "__init__.py", models_init_py, check_only=args.check
            )
        )
        if errors:
            for err in errors:
                print(err, file=sys.stderr)
            return 1
    except ContractGenerationError as exc:
        print(f"Contract generation failed: {exc}", file=sys.stderr)
        return 1

    action = "Verified" if args.check else "Generated"
    print(f"{action} restricted Agent API contract: {args.output}")
    print(f"{action} generated client models: {args.models_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
