# ADR 0009: Deterministic Policy Engine Design

- **Status:** Accepted for Stage 3D Implementation (`services/bank/app/policy/`)
- **Date:** 2026-12-19

## Context

[ADR 0007](0007-fail-closed-gateway.md) specifies separating pure deterministic policy evaluation (`app/policy/`) from database row locking, reservation writes, and audit persistence (`app/gateway/`). Before implementing the Stage 3E Security Gateway, Stage 3D requires an independently unit-testable, deterministic Policy Engine that evaluates `POL-001`–`POL-007` without inventing unresolved business thresholds (`U1`–`U9`).

## Decision

1. **Pure Evaluation Boundary (`app/policy/`):**
   - Implement the Policy Engine as an isolated Python/Pydantic package with zero imports of FastAPI, SQLAlchemy sessions/ORM tables, Alembic, HTTP clients, LangGraph, or Gemini SDKs.
   - Require an explicit timezone-aware UTC `evaluated_at` timestamp in `PolicyEvaluationContext` rather than reading wall-clock time implicitly inside rules, ensuring bitwise-identical repeated evaluations.
   - Permanently constrain `PolicyEvaluationResult.authorizes_execution` to `Literal[False]`.
2. **No Invented Defaults for `U2`–`U9`:**
   - Represent unresolved business thresholds (`U2`–`U9`) as explicit `None` fields on immutable `PolicyConfiguration`.
   - When a rule requires an unconfigured (`None`) setting, the rule emits `RuleFindingStatus.CONFIGURATION_UNAVAILABLE` with `PolicyVerdict.DENY`, and the engine fails closed (`PolicyEvaluationOutcome.CONFIGURATION_UNAVAILABLE`, `gateway_verdict=PolicyVerdict.DENY`).
3. **Complete Non-Short-Circuiting Rule Evaluation & Precedence:**
   - Execute all seven required rules (`POL-001`–`POL-007`) in canonical order, catching any unexpected rule exception or malformed return value and converting it into `RuleFindingStatus.EXECUTION_ERROR` (`PolicyVerdict.DENY`) without leaking internal exception strings.
   - Combine verdicts strictly via [ADR 0008](0008-decision-precedence-and-reservations.md) (`DENY > REVIEW > ALLOW`).
4. **Reuse Existing Domain Primitives:**
   - Reuse `app.money.Money` (exact int64 minor units), `app.models.enums`, `app.schemas.common` validators and `normalize_json_value`, `app.exceptions.ValidationDomainError`, and Stage 3C `AccountSpendUsageSummary` (via `SpendUsageContext.from_usage_summary`).

## Consequences

### Positive
- Exhaustive pure unit testing (normal, boundary, fault-injection, determinism, and AST isolation) runs in milliseconds without PostgreSQL, Docker, or LLMs.
- Unresolved owner decisions `U2`–`U9` cannot accidentally ship with silent arbitrary defaults.
- Clean adapter boundary prepares Stage 3E Security Gateway integration without coupling rule logic to SQLAlchemy sessions.

### Negative / Trade-Offs
- Stage 3E Security Gateway must assemble complete, row-locked `PolicyEvaluationContext` snapshots and map `PolicyEvaluationResult` to `Payment` transitions, `payment_reservations`, and `AuditService.append_event()`.

## Related Documents

- [POLICY_ENGINE.md](../POLICY_ENGINE.md)
- [POLICY_RULES.md](../POLICY_RULES.md)
- [ADR 0007: Fail-Closed Deterministic Security Gateway](0007-fail-closed-gateway.md)
- [ADR 0008: Decision Precedence and Reservations](0008-decision-precedence-and-reservations.md)
