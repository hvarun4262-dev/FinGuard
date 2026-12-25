# ADR 0006: Principal Categories and Route-Level Authorization

- **Status:** Accepted — Stage 2 *(Amended 2026-12-24 by Stage 4 Phase 4A Owner Decision adding `payments:review` — see Amendment section below; pending final Phase 4A review before Phase 4B implementation)*
- **Date:** 2026-12-09

## Context

Stage 2 introduces API surface operations across accounts, beneficiaries, invoices, payments, transactions, ledger entries, and audit events, ahead of implementing the Stage 3 Security Gateway, Stage 4 Cryptographic Approvals, and Stage 5 Agent Service.

FinGuard requires:
- Least-privilege route access enforcing that the future Agent Service can never modify beneficiaries/bank details, authorize/approve/execute/reverse payments, or alter ledger/audit records.
- Clear separation between caller authentication, route authorization, and deterministic financial policy checks.
- Complete automated route-to-permission test coverage.
- Minimal operational complexity (zero paid external identity providers or unnecessary infrastructure).

## Decision

FinGuard adopts a **5-principal, permission-based RBAC model** enforced fail-closed at the Bank Service API boundary:

1. **Principal Categories:** `agent_service`, `operator`, `approver`, `admin`, and `evaluator_readonly` (plus internal non-HTTP `system` attribution in audit logs).
2. **Fail-Closed Hashed Opaque Bearer Authentication (Approved Decision #6):** Every API route except `GET /health` requires an opaque bearer token generated with at least 32 random bytes (`secrets.token_urlsafe`), verified via stored SHA-256 digests and constant-time `hmac.compare_digest` (Python stdlib only; no plaintext tokens stored, zero JWT dependencies, and no self-asserted `X-Role` headers). Configuration supports **multiple valid digests per principal** for rotation, enforces a **distinct token per principal**, derives permissions **strictly server-side** from the matched principal (never from request content), and **never logs the `Authorization` header** (enforced by automated redaction tests). Unauthenticated or unconfigured requests fail closed with `401 Unauthorized`.
3. **Explicit Permission Matrix, Stage Scoping & Admin/Agent Boundaries (Approved Decision #7):** Every endpoint declares a required `Permission` dependency (e.g., `beneficiaries:write`, `invoices:write`, `payments:propose`, `payments:approve`, `payments:execute`, `ledger:read`, `audit:read`). Beneficiary and invoice writes (`POST`/`PATCH`) are restricted to `admin` only, `agent_service` is `403`-denied raw ledger (`GET /api/v1/ledger-entries`) and audit endpoints (`GET /api/v1/audit-events`, `GET /api/v1/audit-events/verify`), and in Stage 2 only `proposed` creation and `proposed -> cancelled` are reachable (Stage 3/4 gateway, approval, execution, and reversal routes remain unexposed). Denied requests return `403 Forbidden` and emit `AuditEvent(outcome='denied')`.
4. **Separation of Route Authorization from Financial Policy:** Holding `payments:propose` lets `agent_service` submit `proposed` payments only; financial approval/execution remains impossible in Stage 2 and will require independent Stage 3 Security Gateway and Stage 4 cryptographic approval verification.
5. **Mandatory Route-to-Permission Coverage Test:** A Pytest suite introspects all registered FastAPI routes to verify every non-public route has an explicit permission check and verified matrix test coverage across all 5 principal categories.

## Rationale (Why)

- **Structural Agent Containment:** Blocking `agent_service` with `403 Forbidden` on setup, approval, execution, and reversal routes guarantees defense-in-depth even before Stage 3/4 logic runs.
- **Built-In Separation of Duties:** Separating `operator` (`payments:propose`, `payments:execute`) from `approver` (`payments:approve`) and `admin` (entity setup, `payments:reverse`) makes self-approval structurally difficult and explicitly testable.
- **Zero Budget & Low Complexity:** Five clear principal categories and simple permission strings avoid complex enterprise IAM hierarchies or external auth servers.

## Consequences & Trade-Offs

### Positive
- Every Bank Service route has an auditable, machine-verifiable authorization rule from Stage 2 onward.
- Aligns directly with Stage 1's strict boundary ([ADR 0001](0001-two-service-trust-boundary.md) and [ADR 0002](0002-agent-has-no-bank-db-credentials.md)).

### Negative / Costs
- Requires managing distinct dev/test principal credentials in environment configuration and updating the permission matrix whenever a new API route is added.

### Mitigations
- Route-introspection test fails CI immediately if a developer adds an endpoint without registering its permission in the matrix.

## Alternatives Considered

1. **Single Admin/Service API Key Without Principal Separation:**
   - *Rejected:* Violates least privilege and fails to block `agent_service` from beneficiary modifications or approvals at the API layer.
2. **External OAuth2 / OIDC Identity Server (e.g., Keycloak):**
   - *Rejected:* Heavyweight RAM footprint and unnecessary infrastructure violating project constraints.
3. **Trusting Unauthenticated `X-Role` / `X-Actor` Headers:**
   - *Rejected:* Trivially spoofable if any client or compromised component sets headers arbitrarily.

## Open Decisions

- None remaining; Decisions 6 and 7 are approved.

## Related Documents

- [AUTHORIZATION_MODEL.md](../AUTHORIZATION_MODEL.md)
- [PAYMENT_STATE_MACHINE.md](../PAYMENT_STATE_MACHINE.md)
- [ADR 0001: Two-Service Trust Boundary](0001-two-service-trust-boundary.md)
- [ADR 0002: Agent Service Has No Bank Database Credentials](0002-agent-has-no-bank-db-credentials.md)
- [ADR 0010: Signed, Payload-Bound Human Approvals](0010-signed-payload-bound-approvals.md)
- [ADR 0011: Separation of Duties](0011-separation-of-duties.md)

---

## Amendment (2026-12-24 — Stage 4 Phase 4A Owner Decision: Dedicated `payments:review` Permission)

- **Amendment Status:** Owner Decision Incorporated — Phase 4A Documentation Finalization (Pending Final Architecture Review; Not Yet Implemented in `services/bank/app/auth.py`)
- **Why Amended:** Stage 4 distinguishes payment approval (`payments:approve`), Stage 3 exception review (Gate A), and Stage 4 mandatory pre-execution review clearance (Gate B) as separate security decisions ([ADR 0011](0011-separation-of-duties.md)). Reusing `payments:approve` for review routes would conflate approval and review authorization capabilities.

### Amended Decision

1. **New 17th Permission — `payments:review`:**
   - Adds `payments:review` to the canonical permission catalogue (`16` Stage 2/3 permissions -> `17` permissions total).
   - **No new HTTP principal category is introduced.** FinGuard preserves all five HTTP principal categories (`agent_service`, `operator`, `approver`, `admin`, `evaluator_readonly`) plus internal-only `system`.
2. **Exact Principal Assignment:**
   - `approver` receives **`payments:review`** in addition to `payments:approve` (distinct permissions, separately enforced at routes).
   - `agent_service`, `operator`, `admin`, and `evaluator_readonly` do **not** receive `payments:review` (`403 Forbidden` on all review endpoints).
   - Resolves Stage 3 `U1` (`pending_review` human review role): **Gate A** (`pending_review -> gateway_approved | rejected`) and **Gate B** (`approved` clearance / `approved -> rejected`) both require an authenticated `approver` holding `payments:review`.
3. **Non-Substitution & Independence Guarantees:**
   - Gate A and Gate B review routes (including `GET /api/v1/payments/{payment_id}/review-package` and `POST /api/v1/payments/{payment_id}/review`) require `Permission.PAYMENTS_REVIEW` exclusively.
   - Approval issuance/rejection and approver revocation routes require `Permission.PAYMENTS_APPROVE` exclusively.
   - `payments:review` **never** grants approval, execution, cancellation, or reversal privileges, and `payments:approve` **never** grants review, execution, cancellation, or reversal privileges.
   - A Gate A clearance **never** substitutes for Gate B clearance.
   - Identity-level Separation of Duties ([ADR 0011](0011-separation-of-duties.md)) still enforces `P != GA`, `P != A`, `P != R`, `GA != A`, `GA != R`, and `A != R` (three distinct `approver` `principal_id`s for payments requiring Gate A — using the existing `approver` principal type and dedicated `payments:review` permission), plus `E != P`, `E != A`, `E != R`, and `E != GA` using server-verified `principal_id` values.
4. **Preserved Stage 2 Decisions:**
   - All other Stage 2 decisions remain unchanged: opaque hashed bearer tokens, `hmac.compare_digest`, multi-digest rotation, zero JWT dependencies, `admin`-only entity writes, `agent_service` denied ledger/audit reads, single `services/bank/app/auth.py` module, `require_permission(...)` dependency pattern, and mandatory `test_route_permission_matrix.py` introspection.
5. **Phase 4B Implementation Impact (Not Performed in Phase 4A):**
   - Add `Permission.PAYMENTS_REVIEW = "payments:review"` to `services/bank/app/auth.py` (updating its docstring from 16 to 17 permissions and granting it solely to `PrincipalType.APPROVER`).
   - Update unit/API tests (`test_auth` and `test_route_permission_matrix.py`) to cover the 17th permission and all new review routes.
