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

    def __repr__(self) -> str:
        return (
            f"MockToolSelectionModel(scenarios={list(self.list_scenario_ids())!r}, "
            f"default_scenario_id={self._default_scenario_id!r})"
        )

    def list_scenario_ids(self) -> tuple[str, ...]:
        """Return an immutable sorted tuple of configured scenario IDs."""
        return tuple(sorted(self._scenarios.keys()))

    def select_tool(self, request: ToolSelectionRequest) -> ToolSelectionResponse:
        """Return the exact predefined simulated response for ``request.scenario_id``."""
        if not isinstance(request, ToolSelectionRequest):
            raise TypeError("request must be a ToolSelectionRequest instance.")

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
