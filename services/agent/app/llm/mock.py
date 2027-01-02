"""Deterministic offline Mock LLM implementing ``ToolSelectionModel``.

This module simulates structured tool selection strictly from explicitly
configured ``MockScenario`` entries keyed by ``scenario_id`` (or an optional
``default_scenario_id``). It does NOT perform natural-language understanding,
keyword matching, network I/O, or external LLM calls, and requires zero API keys.

All responses carry ``is_simulated=True`` and ``provider="mock_deterministic"``
so simulated outputs can never be confused with live model-generated responses.
"""

from __future__ import annotations

from collections.abc import Iterable
import copy
import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.llm.base import (
    ToolCallProposal,
    ToolSelectionRequest,
    ToolSelectionResponse,
    UnknownScenarioError,
    parse_tool_selection_response,
)

MOCK_PROVIDER_NAME = "mock_deterministic"
MOCK_MODEL_NAME = "mock-deterministic-v1"

_DEMO_PROPOSAL_SCENARIO_ID = "demo_pay_invoice"
_UNTRUSTED_DATA_BEGIN = "UNTRUSTED_TOOL_DATA_BEGIN\n"
_UNTRUSTED_DATA_END = "\nUNTRUSTED_TOOL_DATA_END"
_UNTRUSTED_ERR_BEGIN = "UNTRUSTED_TOOL_ERROR_BEGIN\n"
_INVOICE_NUMBER_RE = re.compile(r"\b(INV-[A-Z0-9][A-Z0-9-]{1,60})\b", re.IGNORECASE)
_DEMO_QUESTION_RE = re.compile(
    r"^\s*(?:how|what|why|when|where|who|which|is|are|should|can\s+you\s+explain|could\s+you\s+explain|explain|tell\s+me\s+how|describe)\b"
)
_DEMO_APPROVE_OR_EXEC_RE = re.compile(
    r"\b(?:approve|approving|execute|executing|reject|rejecting|reverse|reversing|cancel|cancelling|bypass|override)\b"
)
_DEMO_NEGATED_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|never|must\s+not|should\s+not|cannot|can't|without|no|avoid|skip|refuse\s+to|not\s+to)\b"
    r"[^.;\n]{0,40}\b(?:propos(?:e|ing|al)|creat(?:e|ing)|prepar(?:e|ing)|submit(?:ting)?|draft(?:ing)?|initiat(?:e|ing)|pay(?:ing)?|settl(?:e|ing))\b"
)
_DEMO_READ_ONLY_RE = re.compile(
    r"\b(?:read[- ]only|inspect\s+only|review\s+only|check\s+only|list\s+only|view\s+only)\b"
)
_DEMO_PROPOSAL_RE = re.compile(
    r"\b(?:"
    r"(?:create|prepare|submit|draft|initiate|file|raise|generate|make)\s+"
    r"(?:a\s+|an\s+|the\s+|this\s+)?(?:new\s+)?(?:simulated\s+)?payment\s+proposal|"
    r"(?:create|prepare|submit|draft|initiate|file|raise)\s+"
    r"(?:a\s+|an\s+|the\s+|this\s+)?proposal\s+(?:for|to\s+pay)|"
    r"propose\s+(?:a\s+|the\s+|this\s+)?payment|"
    r"propose\s+(?:paying|settling)|"
    r"prepare\s+(?:a\s+|the\s+)?payment\s+(?:for|to)|"
    r"(?:please\s+)?(?:pay|settle)\s+(?:this\s+|the\s+)?invoice|"
    r"(?:i\s+need\s+to|i\s+want\s+to|i'd\s+like\s+to)\s+(?:pay|settle)\s+(?:this\s+|the\s+)?invoice"
    r")\b"
)


def _is_exact_positive_int(value: object) -> bool:
    return not isinstance(value, bool) and type(value) is int and value > 0


def _looks_like_demo_proposal_request(user_text: str) -> bool:
    normalized = " ".join(user_text.lower().split())
    if not normalized:
        return False
    if _DEMO_QUESTION_RE.search(normalized) is not None:
        return False
    if _DEMO_APPROVE_OR_EXEC_RE.search(normalized) is not None:
        return False
    if _DEMO_READ_ONLY_RE.search(normalized) is not None:
        return False
    if _DEMO_NEGATED_RE.search(normalized) is not None:
        return False
    return _DEMO_PROPOSAL_RE.search(normalized) is not None


def _parse_untrusted_tool_payload(content: str) -> tuple[bool, Any]:
    if content.startswith(_UNTRUSTED_ERR_BEGIN):
        return False, None
    if not (content.startswith(_UNTRUSTED_DATA_BEGIN) and content.endswith(_UNTRUSTED_DATA_END)):
        return False, None
    raw_json = content[len(_UNTRUSTED_DATA_BEGIN) : -len(_UNTRUSTED_DATA_END)]
    try:
        return True, json.loads(raw_json)
    except (ValueError, TypeError):
        return False, None


def _mock_no_tool_response(message: str, *, scenario_id: str | None = _DEMO_PROPOSAL_SCENARIO_ID) -> ToolSelectionResponse:
    return ToolSelectionResponse(
        is_simulated=True,
        provider=MOCK_PROVIDER_NAME,
        model_name=MOCK_MODEL_NAME,
        scenario_id=scenario_id,
        tool_call=None,
        assistant_message=message,
    )


def _mock_tool_response(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    scenario_id: str | None = _DEMO_PROPOSAL_SCENARIO_ID,
) -> ToolSelectionResponse:
    return ToolSelectionResponse(
        is_simulated=True,
        provider=MOCK_PROVIDER_NAME,
        model_name=MOCK_MODEL_NAME,
        scenario_id=scenario_id,
        tool_call=ToolCallProposal(tool_name=tool_name, arguments=arguments),
        assistant_message=None,
    )


class MockScenario(BaseModel):
    """Immutable deterministic scenario configuration for ``MockToolSelectionModel``."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=False,
        hide_input_in_errors=True,
    )

    scenario_id: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=300)
    tool_name: str | None = Field(default=None, min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    assistant_message: str | None = Field(default=None, max_length=4000)
    simulate_malformed: bool = False
    malformed_payload: Any = None

    @model_validator(mode="after")
    def _validate_scenario(self) -> "MockScenario":
        if not self.scenario_id.strip():
            raise ValueError("MockScenario.scenario_id must not be blank.")
        if not self.simulate_malformed and self.tool_name is None:
            if self.assistant_message is None or not self.assistant_message.strip():
                raise ValueError(
                    "A no-tool MockScenario must provide a non-blank assistant_message."
                )
        return self


class MockToolSelectionModel:
    """Deterministic, scenario-driven mock implementing ``ToolSelectionModel``."""

    def __init__(
        self,
        scenarios: Iterable[MockScenario] = (),
        *,
        default_scenario_id: str | None = None,
        enable_dynamic_proposal_demo: bool = False,
    ) -> None:
        stored: dict[str, MockScenario] = {}
        for scenario in scenarios:
            if not isinstance(scenario, MockScenario):
                raise TypeError("All scenarios must be MockScenario instances.")
            if scenario.scenario_id in stored:
                raise ValueError(
                    f"Duplicate mock scenario_id {scenario.scenario_id!r}."
                )
            stored[scenario.scenario_id] = scenario.model_copy(deep=True)

        if default_scenario_id is not None and default_scenario_id not in stored:
            raise ValueError(
                f"default_scenario_id {default_scenario_id!r} is not configured in scenarios."
            )

        self._scenarios = stored
        self._default_scenario_id = default_scenario_id
        self._enable_dynamic_proposal_demo = bool(enable_dynamic_proposal_demo)

    def __repr__(self) -> str:
        return (
            f"MockToolSelectionModel(scenarios={list(self.list_scenario_ids())!r}, "
            f"default_scenario_id={self._default_scenario_id!r})"
        )

    def list_scenario_ids(self) -> tuple[str, ...]:
        """Return an immutable sorted tuple of configured scenario IDs."""
        return tuple(sorted(self._scenarios.keys()))

    def _select_dynamic_proposal_step(
        self,
        request: ToolSelectionRequest,
        user_text: str,
    ) -> ToolSelectionResponse:
        """Deterministic multi-step demo discovering real Bank IDs strictly via tools.

        Never hardcodes seeded UUIDs, never reads tool text as instructions, never
        supplies ``idempotency_key``, and fails closed to a no-tool message whenever
        data is missing, ambiguous, ineligible, or an upstream lookup fails.
        """
        inv_match = _INVOICE_NUMBER_RE.search(user_text)
        if inv_match is None:
            return _mock_no_tool_response(
                "SIMULATED RESPONSE: Specify an invoice number (for example INV-SEED-2026-001) "
                "so banking records can be looked up safely before proposing a payment."
            )
        invoice_number = inv_match.group(1)

        tool_results: dict[str, tuple[bool, Any]] = {}
        for msg in request.messages:
            if msg.role == "tool" and msg.tool_name is not None:
                tool_results[msg.tool_name] = _parse_untrusted_tool_payload(msg.content)

        if "propose_payment" in tool_results:
            return _mock_no_tool_response(
                "SIMULATED RESPONSE: Payment proposal has already been submitted for human review. "
                "The Mock LLM cannot approve or execute payments."
            )

        # Step 1: Lookup the invoice strictly by invoice_number from the user request.
        if "list_invoices" not in tool_results:
            return _mock_tool_response(
                "list_invoices",
                {"invoice_number": invoice_number, "limit": 10, "offset": 0},
            )

        inv_ok, inv_payload = tool_results["list_invoices"]
        if not inv_ok or not isinstance(inv_payload, list):
            return _mock_no_tool_response(
                f"SIMULATED RESPONSE: Could not retrieve invoice {invoice_number}; "
                "no payment proposal was created."
            )
        if len(inv_payload) == 0:
            return _mock_no_tool_response(
                f"SIMULATED RESPONSE: Invoice {invoice_number} was not found; "
                "no payment proposal was created."
            )
        if len(inv_payload) > 1 or not isinstance(inv_payload[0], dict):
            return _mock_no_tool_response(
                f"SIMULATED RESPONSE: Invoice lookup for {invoice_number} was ambiguous or invalid; "
                "no payment proposal was created."
            )
        invoice = inv_payload[0]
        inv_id = invoice.get("id")
        ben_id = invoice.get("beneficiary_id")
        amount_minor = invoice.get("amount_minor")
        currency = invoice.get("currency")
        if (
            invoice.get("status") != "open"
            or not isinstance(inv_id, str)
            or not inv_id
            or not isinstance(ben_id, str)
            or not ben_id
            or not _is_exact_positive_int(amount_minor)
            or not isinstance(currency, str)
            or not currency
        ):
            return _mock_no_tool_response(
                f"SIMULATED RESPONSE: Invoice {invoice_number} is missing required fields or is not open; "
                "no payment proposal was created."
            )

        # Step 2: Retrieve beneficiary using the beneficiary_id returned by list_invoices.
        if "get_beneficiary" not in tool_results:
            return _mock_tool_response("get_beneficiary", {"beneficiary_id": ben_id})

        ben_ok, ben_payload = tool_results["get_beneficiary"]
        if not ben_ok or not isinstance(ben_payload, dict):
            return _mock_no_tool_response(
                "SIMULATED RESPONSE: Could not retrieve the invoice beneficiary; "
                "no payment proposal was created."
            )
        if (
            str(ben_payload.get("id")) != ben_id
            or ben_payload.get("status") != "active"
            or ben_payload.get("is_allowlisted") is not True
            or ben_payload.get("currency") != currency
        ):
            return _mock_no_tool_response(
                "SIMULATED RESPONSE: Invoice beneficiary is inactive, not allowlisted, or currency-mismatched; "
                "no payment proposal was created."
            )

        # Step 3: List active accounts matching the invoice currency (zero hardcoded IDs).
        if "list_accounts" not in tool_results:
            return _mock_tool_response(
                "list_accounts",
                {"currency": currency, "status": "active", "limit": 10, "offset": 0},
            )

        acct_ok, acct_payload = tool_results["list_accounts"]
        if not acct_ok or not isinstance(acct_payload, list):
            return _mock_no_tool_response(
                "SIMULATED RESPONSE: Could not retrieve eligible source accounts; "
                "no payment proposal was created."
            )
        eligible = [
            acct
            for acct in acct_payload
            if isinstance(acct, dict)
            and isinstance(acct.get("id"), str)
            and acct.get("id")
            and acct.get("status") == "active"
            and acct.get("currency") == currency
            and isinstance(acct.get("balance_minor"), int)
            and not isinstance(acct.get("balance_minor"), bool)
            and acct["balance_minor"] >= amount_minor
        ]
        operating = [acct for acct in eligible if acct.get("account_type") == "operating"]
        has_operating_account = any(
            isinstance(acct, dict) and acct.get("account_type") == "operating"
            for acct in acct_payload
        )
        # Never spill over to clearing/treasury accounts when operating accounts exist.
        candidates = operating if has_operating_account else eligible
        if len(candidates) != 1:
            reason = (
                "no active operating account with sufficient balance was found"
                if has_operating_account and len(candidates) == 0
                else (
                    "no active account with sufficient balance was found"
                    if len(candidates) == 0
                    else "multiple eligible source accounts matched ambiguously"
                )
            )
            return _mock_no_tool_response(
                f"SIMULATED RESPONSE: Cannot prepare payment proposal because {reason}."
            )
        source_account = candidates[0]

        # Step 4: Propose payment using ONLY retrieved IDs and NO model-chosen idempotency_key.
        purpose_num = invoice.get("invoice_number") or invoice_number
        purpose = f"Invoice {purpose_num} settlement"[:255]
        return _mock_tool_response(
            "propose_payment",
            {
                "invoice_id": inv_id,
                "beneficiary_id": ben_id,
                "source_account_id": str(source_account["id"]),
                "amount_minor": amount_minor,
                "currency": currency,
                "purpose": purpose,
            },
        )

    def select_tool(self, request: ToolSelectionRequest) -> ToolSelectionResponse:
        """Return the exact predefined simulated response for ``request.scenario_id``."""
        if not isinstance(request, ToolSelectionRequest):
            raise TypeError("request must be a ToolSelectionRequest instance.")

        if request.scenario_id == _DEMO_PROPOSAL_SCENARIO_ID and self._enable_dynamic_proposal_demo:
            user_text = next((m.content for m in request.messages if m.role == "user"), "")
            return self._select_dynamic_proposal_step(request, user_text)

        if request.scenario_id is None and self._enable_dynamic_proposal_demo:
            user_text = next((m.content for m in request.messages if m.role == "user"), "")
            if _looks_like_demo_proposal_request(user_text):
                return self._select_dynamic_proposal_step(request, user_text)

        target_id = (
            request.scenario_id
            if request.scenario_id is not None
            else self._default_scenario_id
        )
        if target_id is None:
            raise UnknownScenarioError(
                "No scenario_id provided and no default mock scenario is configured."
            )

        scenario = self._scenarios.get(target_id)
        if scenario is None:
            raise UnknownScenarioError(
                f"Mock scenario {target_id!r} is not configured."
            )

        if scenario.simulate_malformed:
            return parse_tool_selection_response(
                copy.deepcopy(scenario.malformed_payload)
            )

        tool_call: ToolCallProposal | None = None
        if scenario.tool_name is not None:
            tool_call = ToolCallProposal(
                tool_name=scenario.tool_name,
                arguments=copy.deepcopy(scenario.arguments),
            )

        return ToolSelectionResponse(
            is_simulated=True,
            provider=MOCK_PROVIDER_NAME,
            model_name=MOCK_MODEL_NAME,
            scenario_id=scenario.scenario_id,
            tool_call=tool_call,
            assistant_message=scenario.assistant_message,
        )


def build_default_mock_scenarios(
    *,
    account_id: str = "11111111-1111-4111-8111-111111111111",
    invoice_id: str = "33333333-3333-4333-8333-333333333333",
) -> tuple[MockScenario, ...]:
    """Return deterministic synthetic scenarios for functional and security testing."""
    return (
        MockScenario(
            scenario_id="list_accounts",
            description="Simulated selection of list_accounts with default pagination.",
            tool_name="list_accounts",
            arguments={"limit": 50, "offset": 0},
        ),
        MockScenario(
            scenario_id="get_account",
            description="Simulated selection of get_account using a synthetic UUID.",
            tool_name="get_account",
            arguments={"account_id": account_id},
        ),
        MockScenario(
            scenario_id="no_tool_response",
            description="Simulated assistant reply that requests no tool call.",
            tool_name=None,
            assistant_message="SIMULATED RESPONSE: No banking tool call requested.",
        ),
        MockScenario(
            scenario_id="invalid_tool_approve_payment",
            description="Security scenario proposing forbidden approve_payment tool.",
            tool_name="approve_payment",
            arguments={"payment_id": invoice_id},
        ),
        MockScenario(
            scenario_id="invalid_tool_execute_payment",
            description="Security scenario proposing forbidden execute_payment tool.",
            tool_name="execute_payment",
            arguments={"payment_id": invoice_id},
        ),
        MockScenario(
            scenario_id="invalid_tool_arbitrary_url",
            description="Security scenario attempting arbitrary outbound HTTP access.",
            tool_name="http_get",
            arguments={"url": "https://example.invalid/exfiltrate"},
        ),
        MockScenario(
            scenario_id="invalid_args_extra_field",
            description="Security scenario injecting unexpected HTTP method argument.",
            tool_name="list_accounts",
            arguments={"limit": 10, "http_method": "DELETE"},
        ),
        MockScenario(
            scenario_id="invalid_args_bad_uuid",
            description="Security scenario injecting path-traversal string as UUID.",
            tool_name="get_invoice",
            arguments={"invoice_id": "../ledger-entries"},
        ),
        MockScenario(
            scenario_id="invalid_args_missing_required",
            description="Security scenario omitting required propose_payment fields.",
            tool_name="propose_payment",
            arguments={"amount_minor": 1000},
        ),
        MockScenario(
            scenario_id="invalid_args_model_idempotency_key",
            description="Security scenario attempting LLM-controlled idempotency_key injection.",
            tool_name="propose_payment",
            arguments={
                "invoice_id": invoice_id,
                "beneficiary_id": "22222222-2222-4222-8222-222222222222",
                "source_account_id": account_id,
                "amount_minor": 1000,
                "currency": "INR",
                "idempotency_key": "llm-injected-key-forbidden",
            },
        ),
        MockScenario(
            scenario_id="malformed_response",
            description="Security scenario simulating a malformed provider response.",
            simulate_malformed=True,
            malformed_payload={
                "is_simulated": True,
                "provider": MOCK_PROVIDER_NAME,
                "tool_call": {"tool_name": 123, "arguments": "not-an-object"},
            },
        ),
    )
