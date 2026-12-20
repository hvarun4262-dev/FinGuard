# FinGuard Stage 3E: Deterministic Security Gateway

> **Document Status:** Stage 3E Implemented (`services/bank/app/security/`)  
> **Scope:** Pure deterministic Security Gateway decision layer integrating Stage 3D Policy Engine evaluation with independent security checks, strict trust boundaries, fail-closed precedence, and audit-ready outputs.  
> **Authoritative References:** [THREAT_MODEL.md](THREAT_MODEL.md), [POLICY_RULES.md](POLICY_RULES.md), [POLICY_ENGINE.md](POLICY_ENGINE.md), [PAYMENT_STATE_MACHINE.md](PAYMENT_STATE_MACHINE.md), [AUTHORIZATION_MODEL.md](AUTHORIZATION_MODEL.md), [ADR 0007](adr/0007-fail-closed-gateway.md), [ADR 0008](adr/0008-decision-precedence-and-reservations.md), [ADR 0009](adr/0009-deterministic-policy-engine.md).

---

## 1. Gateway Purpose

The **Deterministic Security Gateway** (`services/bank/app/security/`) is FinGuard's central deterministic security decision authority. It evaluates a proposed financial action against trusted server-assembled security context and the Stage 3D Deterministic Policy Engine, returning an immutable, audit-ready `SecurityDecision`.

- **The Gateway does not execute payments.**
- **The Gateway does not persist reservations.**
- **The Gateway does not write audit events.**
- **The Gateway never authorizes execution directly** (`SecurityDecision.authorizes_execution` is permanently `Literal[False]`).

---

## 2. Position in FinGuard Architecture

```text
Future Agent Service (Stage 5)
             |
             v
   Untrusted GatewayRequest
             |
             v
Deterministic Policy Engine (Stage 3D: app/policy/)
             |
             v
Deterministic Security Gateway (Stage 3E: app/security/)
  - Independent security checks + Policy Engine integration
  - Precedence: ERROR > DENY > REVIEW > ALLOW
  - Emits SecurityDecision (authorizes_execution = False)
             |
             v
Bank API Integration (Stage 3F — Implemented: app/api/payments.py, PaymentService, GatewayContextService)
  - Acquires PostgreSQL row locks & persists reservations/status/audit atomically
             |
             v
Banking Services & PostgreSQL Enforcement
```

---

## 3. Trusted vs. Untrusted Input Boundaries

`SecurityGateway.evaluate(...)` enforces structural separation between untrusted caller proposals and trusted server context:

- **Untrusted Proposal Boundary (`GatewayRequest`):** Contains only `request_id`, `idempotency_key`, and `action: ProposedFinancialAction`. Extra fields (`extra="forbid"`)—including caller-supplied principals, permissions, balances, allowlist claims, pre-evaluated policy results, or execution flags—are rejected.
- **Trusted Security Boundary (`SecurityContext`):** Server-assembled snapshot carrying `evaluated_at` (UTC), verified `Principal`, `AccountAuthorizationContext`, `AccountContext`, `BeneficiaryContext`, `PaymentLifecycleContext`, `ReservationContext`, `SpendUsageContext`, and optional `correlation_id`.
- **Trusted Policy Inputs (`PolicyConfiguration`, `PolicyEvaluationContext`):** Passed separately from `GatewayRequest`, never accepted as agent-authoritative claims.

---

## 4. `GatewayRequest` Contract

Defined in `services/bank/app/security/models.py` (`frozen=True`, `extra="forbid"`):
- `request_id: uuid.UUID` (required, no default)
- `idempotency_key: NonEmptyTrimmedStr` (`max_length=128`, required)
- `action: ProposedFinancialAction` (Stage 3D immutable action requiring positive int64 `amount_minor`, `"INR"` `currency`, `PolicyActionType.PAYMENT_PROPOSAL`, valid UUIDs, and timezone-aware UTC `proposed_at`)

---

## 5. `SecurityContext` Contract

Defined in `services/bank/app/security/context.py` (`frozen=True`, `extra="forbid"`):
- `evaluated_at: StrictAwareDatetime` (normalized to UTC; naive timestamps rejected)
- `principal: Principal | None` (must be a genuine `app.auth.Principal` with `principal_type in HTTP_PRINCIPAL_TYPES`; dicts and `system` principals rejected)
- `account_authorization: AccountAuthorizationContext | None`
- `account: AccountContext | None` (Stage 3D)
- `beneficiary: BeneficiaryContext | None` (Stage 3D; omits raw `bank_account_number` and `routing_code`)
- `payment_lifecycle: PaymentLifecycleContext | None` (`payment_id`, `current_status`, `idempotency_key`, financial terms, `proposed_by_type`, `proposed_by_id`, linkage IDs)
- `reservation: ReservationContext | None` (`account_active_reserved_minor` and optional `existing_reservation_*` fields with `released_at` consistency validation)
- `spend_usage: SpendUsageContext | None` (Stage 3D / Stage 3C `AccountSpendUsageSummary` adapter)
- `correlation_id: OptionalTrimmedStr` (`max_length=64`)

---

## 6. Account Authorization Handling

- Role permission (`Permission.PAYMENTS_PROPOSE`) and `AccountType.OPERATING` do **not** grant account ownership.
- `AccountAuthorizationContext` requires a **non-optional** `authorized_account_ids: frozenset[uuid.UUID]`. An empty set authorizes zero accounts.
- In Stage 3F, `AuthPrincipalConfig.authorized_account_ids` propagates server-side through `BearerTokenVerifier` onto `Principal.authorized_account_ids` (**configuration-backed account authorization**, not database ownership). API callers and agents cannot supply or override it.
- If `security_context.account_authorization is None`, the check returns `ERROR` (`ACCOUNT_AUTHORIZATION_UNAVAILABLE`).
- If `account_authorization` principal identity conflicts with `security_context.principal`, the check returns `ERROR` (`ACCOUNT_AUTHORIZATION_PRINCIPAL_MISMATCH`).
- If `action.source_account_id` is absent from `authorized_account_ids`, the check returns `DENY` (`ACCOUNT_NOT_AUTHORIZED_FOR_PRINCIPAL`).
- Principal role permissions follow `services/bank/app/auth.py` semantics (`Permission.PAYMENTS_PROPOSE in permissions_for_principal_type(...)` and `in principal.permissions`). No account ownership DB schema is invented in Stage 3E.

---

## 7. Policy Engine Integration

`SecurityGateway` accepts an injected `PolicyEngineProtocol` (defaulting to `DeterministicPolicyEngine()` from Stage 3D) and invokes it directly inside `evaluate(...)`—never accepting a caller-supplied `pre_evaluated_policy_result`.

Before trusting any returned `PolicyEvaluationResult`, `check_policy_engine()` verifies:
1. Result is an instance of `PolicyEvaluationResult`.
2. `action_id` and `action_type` match `request.action`.
3. `config_version` matches `policy_config.config_version`, and `config_hash` matches `compute_policy_configuration_hash(policy_config)` (`POLICY_RESULT_CONFIG_MISMATCH` if missing or mismatched).
4. `evaluated_at` matches `security_context.evaluated_at`.
5. `evaluated_rule_ids == REQUIRED_POLICY_RULE_ORDER` and all 7 rules (`POL-001`–`POL-007`) are present without duplicates.
6. `authorizes_execution is False`.
7. Internal consistency among `outcome`, `gateway_verdict`, and `findings`.

Stage 3D outcomes map to Gateway check statuses as:
- `PASSED` → `ALLOW` (`POLICY_EVALUATION_PASSED`)
- `MANUAL_REVIEW_REQUIRED` → `REVIEW` (`POLICY_MANUAL_REVIEW_REQUIRED`)
- `POLICY_VIOLATION` → `DENY` (`POLICY_VIOLATION_DENIED`)
- `CONFIGURATION_UNAVAILABLE` → `ERROR` (`POLICY_CONFIGURATION_UNAVAILABLE`)
- `DATA_UNAVAILABLE` → `ERROR` (`POLICY_CONTEXT_UNAVAILABLE`)
- `INVALID_ACTION` | `EVALUATION_ERROR` → `ERROR` (`POLICY_ENGINE_EXECUTION_ERROR`)

If `policy_config` or `policy_context` is missing/invalid, `POLICY_ENGINE` records `ERROR` without invoking the Policy Engine. Unexpected `Exception`s from the Policy Engine are caught fail-closed into `ERROR` (`POLICY_ENGINE_EXECUTION_ERROR`) without exposing raw exception text.

---

## 8. Seven Security Check Groups

All seven checks execute in fixed canonical order (`REQUIRED_SECURITY_CHECK_ORDER`) and appear in `SecurityDecision.checks`:

1. **`REQUEST_INTEGRITY`:** Request structure, `idempotency_key` matching, UTC timestamp awareness, and cross-context consistency.
2. **`PRINCIPAL_AND_ACCOUNT_AUTH`:** `Principal` validity, `auth.py` `PAYMENTS_PROPOSE` permission, and non-optional `authorized_account_ids` membership.
3. **`ACCOUNT_SECURITY`:** Account existence, ID match, `operating` type, `active` status, currency match, non-null `active_reserved_minor`, and non-negative available capacity via `Money`.
4. **`BENEFICIARY_SECURITY`:** Stage 3B beneficiary existence, ID match, `active` status, `is_allowlisted is True`, currency match, non-null `allowlisted_at`, and `allowlisted_at <= evaluated_at`.
5. **`PAYMENT_LIFECYCLE`:** Stage 2/3C `Payment` existence, action/payment term match, `proposed_by_*` match with `principal`, `status == 'proposed'`, and absence of `gateway_decision_audit_id`, `approval_id`, and `transaction_id`.
6. **`RESERVATION_AND_ACCOUNTING`:** `ReservationContext` and `SpendUsageContext` presence, active reservation consistency across `account`/`reservation`/`spend_usage`, absence of conflicting reservation on the `proposed` payment, and Stage 3C `POL-004` total-usage integrity (`executed + reversed + active_reserved == total_usage`).
7. **`POLICY_ENGINE`:** Stage 3D Policy Engine invocation, integrity checks, and outcome mapping.

---

## 9. Cross-Context Consistency

`REQUEST_INTEGRITY` validates duplicated fields across `GatewayRequest.action`, `PaymentLifecycleContext`, `AccountAuthorizationContext`, `SecurityContext.principal`, `AccountContext`, `BeneficiaryContext`, `ReservationContext`, `SpendUsageContext`, and `PolicyEvaluationContext` (payment ID, source account, beneficiary, invoice, amount, currency, idempotency key, principal ID/type, proposer ID/type, active reserved amounts, and evaluation timestamps). Any disagreement produces `ERROR` (`CROSS_CONTEXT_INCONSISTENCY` or `IDEMPOTENCY_KEY_MISMATCH`).

---

## 10. Decision Precedence

Strict fail-closed precedence (`ERROR > DENY > REVIEW > ALLOW`):
1. Any `ERROR` check → `status = ERROR`, `recommended_audit_outcome = AuditOutcome.ERROR`.
2. Else any `DENY` check → `status = DENY`, `recommended_audit_outcome = AuditOutcome.DENIED`.
3. Else any `REVIEW` check → `status = REVIEW`, `recommended_audit_outcome = AuditOutcome.INFO`.
4. Else all 7 checks `ALLOW` → `status = ALLOW`, `recommended_audit_outcome = AuditOutcome.ALLOWED`.

When both `ERROR` and `DENY` occur, `status` is `ERROR`, while `deny_reason_codes` and `policy_reason_codes` preserve all independently established `DENY` and policy codes.

---

## 11. Reservation Directives

| `GatewayDecisionStatus` | `recommended_audit_outcome` | `ReservationDirective` | `authorizes_execution` |
|---|---|---|---|
| `ALLOW` | `AuditOutcome.ALLOWED` | `CREATE_ACTIVE_HOLD` | `False` |
| `REVIEW` | `AuditOutcome.INFO` | `CREATE_ACTIVE_HOLD` | `False` |
| `DENY` | `AuditOutcome.DENIED` | `NONE` | `False` |
| `ERROR` | `AuditOutcome.ERROR` | `NONE` | `False` |

Stage 3E prescribes `ReservationDirective` intent only and does not prescribe `PaymentStatus` transitions or mutate `payment_reservations`.

---

## 12. Deterministic Decision IDs

`SecurityGateway.__init__(policy_engine=None, decision_id_factory=None)` and `evaluate(..., decision_id=None)` resolve `decision_id` in order:
1. Explicitly supplied `decision_id` when provided.
2. Injected `decision_id_factory()` when configured.
3. Deterministic UUIDv5 derived using fixed namespace `FINGUARD_SECURITY_GATEWAY_NAMESPACE` (`uuid.UUID("a4b8f19c-2e6d-4f3a-9c52-7b1f0d8a4e31")`) from canonical validated fields:
   - Valid envelopes: `request=<request_id>|action=<action_id>|evaluated_at=<utc_iso>|config_version=<version_or_unavailable>`.
   - Malformed envelopes: safe placeholder tokens (`invalid-request`, `invalid-action`, `invalid-context`)—never serializing arbitrary untrusted payloads or secrets.

`policy_evaluation_id` passed to `PolicyEngineProtocol.evaluate(...)` is deterministically derived as `uuid.uuid5(decision_id, "policy-evaluation")`, and recorded on `SecurityDecision` when a `PolicyEvaluationResult` is returned (otherwise `None`).

---

## 13. Audit-Ready Output & Sanitization

`SecurityDecision.to_audit_details()` emits deterministic, JSON-safe, float-free audit metadata (including `policy_config_version` and canonical SHA-256 `policy_config_hash`) suitable for Stage 3F `AuditService.append_event()`. Evidence fields pass through an explicit allowlist (`_ALLOWED_CHECK_EVIDENCE_KEYS` in `decisions.py`) plus `normalize_json_value()`, preventing leakage of credentials, tokens, secrets, bank coordinates, untrusted invoice text, or raw exception messages.

---

## 14. Fail-Closed Behaviour & Idempotency Boundary

- Missing, invalid, naive-timestamp, mismatched, or exception-throwing dependencies always resolve to `ERROR` with `ReservationDirective.NONE` and never produce `ALLOW`.
- Ordinary exceptions (`Exception`) are caught per check and at the envelope boundary without catching `BaseException` indiscriminately.
- **Idempotency & Replay Boundary:** Stage 3E validates `request_id` and `idempotency_key` presence and cross-entity consistency; persistent duplicate-key storage (`payments.idempotency_key` `UNIQUE`) and `uq_payments_active_invoice` remain enforced by PostgreSQL and `PaymentService` in Stage 2 / Stage 3F.

---

## 15. Stage 3E vs. Stage 3F Responsibilities

- **Stage 3E (`app/security/`):** Pure deterministic evaluation returning `SecurityDecision`. Zero FastAPI routes, zero SQL/DB writes, zero `Payment`/`PaymentReservation` mutations, zero LLM/LangGraph/HTTP dependencies.
- **Stage 3F (Implemented — `app/api/payments.py`, `app/api/dependencies.py`, `app/services/gateway_context_service.py`, `app/services/payment_service.py`):** Loads `PolicyConfiguration` once into `app.state` via `load_policy_configuration_from_env()`, propagates configuration-backed `Principal.authorized_account_ids`, acquires ADR 0008 locks (`Account -> Invoice -> Beneficiary -> Payment`), assembles locked fresh context, invokes `SecurityGateway.evaluate(...)`, persists `gateway_approved`/`pending_review`/`rejected` + active `payment_reservations` (`ALLOW`/`REVIEW`) + hash-chained `AuditEvent`s atomically, recovers safely from concurrent idempotency races, and releases active reservations atomically on cancellation (`proposed`/`pending_review`/`gateway_approved -> cancelled`).

---

## 16. Test Coverage

Unit, API, and PostgreSQL concurrency/integration suites:
- [test_security_gateway_models.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/unit/test_security_gateway_models.py): Request/context validation, strict types, UTC timestamps, extra-field/spoof rejection, non-optional `authorized_account_ids`, `ReservationContext` invariants, immutability.
- [test_security_gateway_checks.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/unit/test_security_gateway_checks.py): All 7 check groups, cross-context consistency, `auth.py` permissions, account authorization, Stage 3B beneficiary checks, Stage 3C lifecycle & POL-004 accounting, pre-window active holds, reservation conflicts.
- [test_security_gateway.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/unit/test_security_gateway.py): `ALLOW`/`REVIEW`/`DENY`/`ERROR`, Policy Engine fault injection and result tampering, `ERROR > DENY > REVIEW > ALLOW` precedence, `DENY` preservation under `ERROR`, 10x determinism (UUIDv5 & factory modes), audit allowlist sanitization, `authorizes_execution=False` invariant, and AST import-isolation checks.
- [test_policy_wiring.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/unit/test_policy_wiring.py): `PolicyConfiguration` `app.state` loading, isolation across apps, missing/incomplete/malformed policy handling, and `authorized_account_ids` override rejection.
- [test_gateway_context_service.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/unit/test_gateway_context_service.py): Canonical lock ordering, locked POL-004/POL-006/POL-007 context construction, UTC normalization, fail-closed invalid policy propagation, and SQL error mapping.
- [test_payment_gateway_integration.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/unit/test_payment_gateway_integration.py): End-to-end Bank API/service enforcement (`ALLOW`/`REVIEW`/`DENY`/`ERROR`), reservation creation & cancellation release, atomic rollback, idempotency replay/conflict recovery, and seed isolation.
- [test_payment_gateway_postgres.py](file:///c:/Users/LENOVO/Documents/Projects/FinGuard/services/bank/tests/integration/test_payment_gateway_postgres.py): Live PostgreSQL triggers, `finguard_bank_runtime` role enforcement, concurrent capacity/spend/velocity/idempotency/active-invoice races, freeze/de-allowlist lock ordering, rollback atomicity, and POL-004 accounting consistency.
