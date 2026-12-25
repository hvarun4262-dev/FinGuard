# ADR 0011: Separation of Duties

- **Status:** Owner Decisions Incorporated — Stage 4 Phase 4A Finalization (Pending Final Architecture Review; No Code/Migrations Implemented)
- **Date:** 2026-12-24
- **Related Documents:** [AUTHORIZATION_MODEL.md](../AUTHORIZATION_MODEL.md), [APPROVAL_MODEL.md](../APPROVAL_MODEL.md), [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md), [ADR 0006](0006-principal-authorization.md)
- **Related Migrations (Planned):** `0013_approvals_and_reviews`, `0014_execution_fingerprint`, `0015_payment_execution_transitions`, `0016_approval_grants` (chained from verified head `0012_proposal_attempt_windows`; see [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md) §8)

## Context

In Stage 2, [ADR 0006](0006-principal-authorization.md) established five HTTP principal categories (`agent_service`, `operator`, `approver`, `admin`, `evaluator_readonly`, plus non-HTTP internal `system`) and 16 explicit `Permission` grants enforced fail-closed at FastAPI routes (`services/bank/app/auth.py`).

Stage 3 introduced the internal Deterministic Security Gateway (`ActorContext.system(actor_id="bank-gateway")`), which evaluates payment proposals independently of any HTTP caller or AI agent.

Stage 4 introduces human approval, independent pre-execution review clearance, execution, and reversal. Without explicit Separation of Duties (SoD) rules enforced across **both** principal roles (`principal_type`) **and** individual identities (`principal_id`), a single compromised credential or colluding insider could push a fraudulent payment from proposal to settlement — or execute and immediately conceal/reverse a transfer without independent oversight.

Existing repository inspection also highlights an important nuance:
- `operator` currently holds `payments:propose`, `payments:cancel`, and `payments:execute`.
- `admin` currently holds setup writes (`accounts:write`, `beneficiaries:write`, `invoices:write`), `payments:cancel`, `payments:execute`, `payments:reverse`, and `transactions:execute_internal`.
- `approver` currently holds `payments:approve` only (no separate `reviewer` principal type exists in `services/bank/app/auth.py`). Per the owner's Stage 4 Phase 4A decision ([ADR 0006](0006-principal-authorization.md) Amendment), **`payments:review` is added as the 17th permission** on the existing `approver` principal type — without introducing a new HTTP principal category.
- Stage 3 `U1` (`pending_review` human review role) is resolved: Gate A and Gate B review both require `approver` with `payments:review` (`admin` does **not** hold `payments:review`).

## Considered Alternatives

1. **Role-Only Separation (`principal_type` checks without `principal_id` checks):**
   - *Rejected:* Fails to prevent an `approver` from reviewing their own approval (Gate B), an `admin` who executed a payment from reversing it, or an `operator` who proposed a payment from executing it when multiple humans share a role category.
2. **Adding Multiple New Principal Categories Immediately (e.g., `proposer`, `reviewer`, `executor`, `reverser`):**
   - *Rejected Without Owner Approval:* Would amend Accepted [ADR 0006](0006-principal-authorization.md) and require restructuring `HTTP_PRINCIPAL_TYPES` and existing `PRINCIPAL_TYPE_PERMISSIONS` tests. Instead, the owner approved adding the single dedicated 17th permission `payments:review` on the existing `approver` principal type (no new principal type, no 18th permission).
3. **Trusting Client-Supplied Actor Claims or Agent Attestations:**
   - *Rejected:* Violates [ADR 0001](0001-two-service-trust-boundary.md) and [ADR 0006](0006-principal-authorization.md); headers like `X-Actor-Id` or body fields like `approver_id` / `reviewer_id` are trivially spoofable.
4. **Role + Individual `principal_id` Separation Within Existing Principal Model (Selected):**
   - *Selected:* Preserves ADR 0006's five HTTP principal categories, strictly enforces distinct server-verified `principal_id`s across every incompatible duty pair (at domain service, approval/review verification, AND PostgreSQL trigger layers), permanently denies `agent_service` all financial authorization/review/execution/reversal actions, and cleanly separates Gateway authorization from human approval, review clearance, and execution authorization.

## Decision

FinGuard establishes **five distinct Stage 4 human/agent responsibilities** plus the internal non-HTTP **Security Gateway**, enforcing Separation of Duties at **three independent layers**: FastAPI RBAC (`require_permission`), domain-service identity comparison on server-verified `Principal.principal_id`, and PostgreSQL `BEFORE INSERT` / `BEFORE UPDATE` triggers.

### 1. Distinct Security Decisions (Never Interchangeable)

| Decision | Authority | Meaning | Authorizes Execution Alone? |
|---|---|---|---|
| **Gateway Authorization** | Internal Stage 3 Security Gateway (`system` / `bank-gateway`) | Payment satisfies deterministic `POL-001`–`POL-007` and live banking checks | **No** (`authorizes_execution = False`) |
| **Human Approval** | Authenticated human `approver` (`payments:approve`) | Cryptographically binds approval to exact canonical payment payload | **No** (requires independent review + execution recheck) |
| **Independent Review Clearance** | Authenticated human `approver` holding **`payments:review`** (`Gate A` for `pending_review`; `Gate B` mandatory for **every** `approved` payment prior to execution) | Verifies evidence, policy/gateway decision, invoice, beneficiary, and signed approval integrity | **No** (cannot issue approval or execute payout) |
| **Execution Authorization** | Authenticated human `operator` or `admin` (`payments:execute`) + Execution Engine | Triggers Transaction 1 only when Gateway invariants, active signed approval, active Gate B review clearance, and reservation ALL hold simultaneously | Triggers settlement **only when all gates pass** |
| **Reversal Authorization** | Authenticated human `admin` (`payments:reverse`) *(+ independent second-person approval for high-value reversals once owner configures threshold; fail-closed if unconfigured)* | Authorizes a separate compensating `Transaction(transaction_type='reversal')` against an `executed` payment | **No** (never modifies/deletes original entries) |

### 2. Actor Responsibilities & Permitted Roles

| Responsibility | Permitted `principal_type` & Permission | Explicitly Forbidden `principal_type` | Identity Recorded |
|---|---|---|---|
| **Payment Proposer (`P`)** | `agent_service`, `operator` (`payments:propose`) | `approver`, `admin`, `evaluator_readonly`, `system` (HTTP) | `payments.proposed_by_type`, `payments.proposed_by_id` |
| **Gate A Reviewer (`GA`)** (`pending_review -> gateway_approved \| rejected`) | `approver` ONLY (**`payments:review`**) | `agent_service`, `operator`, `admin`, `evaluator_readonly` | `review_clearances.reviewer_type`, `reviewer_id` (`review_phase = 'gateway_exception_review'`) |
| **Payment Approver (`A`)** (`gateway_approved -> approved \| rejected`) | `approver` ONLY (`payments:approve`, distinct `principal_id` from `P` and any `GA`) | `agent_service`, `operator`, `admin`, `evaluator_readonly` | `approvals.approver_type`, `approvals.approver_id` |
| **Gate B Independent Reviewer (`R`)** (mandatory on **every** `approved` payment: clearance or `approved -> rejected`) | `approver` ONLY (**`payments:review`**, distinct `principal_id` from `P`, `A`, and any `GA`) | `agent_service`, `operator`, `admin`, `evaluator_readonly` | `review_clearances.reviewer_type`, `reviewer_id` (`review_phase = 'pre_execution_review'`) |
| **Execution Actor (`E`)** (`approved -> executed`) | `operator`, `admin` (`payments:execute`) | `agent_service`, `approver`, `evaluator_readonly` | `payment_executions.executor_type`, `executor_id`; `transactions.initiated_by` |
| **Reversal Actor (`Rev`)** (`executed -> reversed` via compensating tx) | `admin` ONLY (`payments:reverse`) *(high-value dual-control policy in [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md) §6.2)* | `agent_service`, `operator`, `approver`, `evaluator_readonly` | `transactions.initiated_by` (reversal tx); `AuditEvent.actor_*` |
| **Approval Revoker** (revoke `active` approval on unexecuted payment) | `approver` (issuing `approver` or peer `approver`, `POST /api/v1/approvals/{approval_id}/revoke`, `payments:approve`); **`admin` emergency revocation ONLY via existing `POST /api/v1/payments/{payment_id}/cancel` (`payments:cancel`)** — mandatory non-empty reason, `payment.approval.emergency_revoked`, `revocation_kind = 'admin_emergency'` (no 18th permission, no separate endpoint) | `agent_service`, `operator` *(on `/approvals/{id}/revoke`)*, `evaluator_readonly` | `approvals.revocation_reason` + `AuditEvent.actor_*` (`revocation_kind`) |

### 3. Mandatory Forbidden Actor Combinations (Enforced by `principal_id`)

Let `P` = proposer, `GA` = Gate A reviewer (if payment entered `pending_review`), `A` = approver, `R` = Gate B independent pre-execution reviewer, `E` = execution actor, `Rev` = reversal actor:

1. **AI Agent isolation:** `agent_service` MUST NEVER perform `GA`, `A`, `R`, `cancel`, `E`, `revoke`, or `Rev` (`403 Forbidden` + DB trigger rejection if `*_type = 'agent_service'`).
2. **Core mandatory inequalities (Owner Decision):**
   - **`P != A`** — proposer cannot approve their own payment.
   - **`A != R`** — approver cannot review their own approval at Gate B.
   - **`E != P`** — proposer cannot execute their own payment (mandatory; zero exceptions).
   - **`E != A`** — approver cannot execute the payment they approved.
   - **`E != R`** — Gate B reviewer cannot execute the payment they cleared.
3. **Strict Gate A & Gate B independence inequalities (Confirmed Owner Decision):**
   For payments requiring Gate A, all three `approver` identities (`GA`, `A`, `R`) must be distinct, enforced on server-verified `Principal.principal_id` using the existing `approver` principal type and dedicated `payments:review` permission (no new principal type):
   - **`P != GA`** — proposer cannot clear their own Stage 3 exception review at Gate A.
   - **`P != A`** — proposer cannot approve their own payment.
   - **`P != R`** — proposer cannot perform Gate B review on their own payment.
   - **`GA != A`** — Gate A reviewer cannot approve the same payment they cleared from `pending_review`.
   - **`GA != R`** — Gate A reviewer cannot perform Gate B review on the same payment they cleared from `pending_review`.
   - **`A != R`** — approver cannot review their own approval at Gate B.
   - **`E != GA`** — Gate A reviewer cannot execute the payment they cleared from `pending_review`.
   - **Gate A cannot substitute for Gate B or Approval:** A `gateway_exception_review` row never satisfies `pre_execution_review` or `approvals` checks (enforced by `review_phase`, `approval_id` nullability `CHECK`, and execution `Tx1` lookup).
   - *Operational requirement:* Payments requiring Gate A therefore require **three distinct `approver` `principal_id`s** (`GA`, `A`, `R`); standard payments skipping Gate A require **two** (`A`, `R`).
4. **Reversal independence inequalities:**
   - **`Rev != E`** — execution actor cannot reverse the same payment they executed.
   - **`Rev != P`**, **`Rev != A`**, **`Rev != R`**, **`Rev != GA`** — reversal actor must not have participated in proposing, approving, reviewing, or executing the payment.
   - High-value reversals additionally require an independent second-person authorizer distinct from `Rev` (and from `P`, `GA`, `A`, `R`, `E`); threshold and workflow remain unconfigured/unimplemented owner-approval items (fail-closed until configured — never silently bypassed).

### 4. Trusted Identity & Fail-Closed Handling

- **Identity source:** Actor identity comes exclusively from `get_current_principal` → `BearerTokenVerifier` (`services/bank/app/auth.py`, SHA-256 token digest + `hmac.compare_digest` → immutable `Principal(principal_id, principal_type, authorized_account_ids)`).
- **Per-principal token isolation:** Existing `Settings._validate_unique_principals_and_digests` guarantees unique `principal_id` and unique token digests across configured principals. Multiple human identities require distinct configured `AuthPrincipalConfig` entries (e.g., `op-alice`, `op-carol`, `appr-bob`, `appr-dave`, `admin-root`, `admin-rev`).
- **Missing / invalid / ambiguous identity:** Fails closed immediately (`401 Unauthorized` on auth failure, `403 Forbidden` on missing permission or SoD violation, `422`/`409` on malformed or mismatched persisted actor records). Never defaults to a fallback actor or skips SoD checks when an actor column is null or empty.
- **Anti-Sybil limitation (honest note):** FinGuard's config-backed bearer-token authentication prevents accidental or single-credential SoD bypass, **but cannot detect a single human administrator who controls multiple distinct configured principal tokens** (out-of-band IAM/SSO identity proofing and MFA are outside FinGuard's zero-budget scope).

### 5. Independence from Agent Behavior & Audit Attribution

- SoD enforcement lives strictly inside the Bank Service and PostgreSQL — **never** in LangGraph prompts, tool descriptions, or LLM reasoning.
- Every SoD decision (allowed and denied) writes a hash-chained `AuditEvent` via `AuditService.append_event()` with `payment_id`, verified `actor_type`, `actor_id`, `correlation_id`, and (for denials) `event_type = 'payment.sod.denied'` (`outcome = 'denied'`) naming the violated rule code (e.g., `SOD_PROPOSER_SELF_APPROVAL`, `SOD_APPROVER_SELF_REVIEW`, `SOD_REVIEWER_CANNOT_EXECUTE`, `SOD_EXECUTOR_CANNOT_REVERSE`).
- PostgreSQL `BEFORE INSERT` / `BEFORE UPDATE` triggers independently verify non-empty actor fields, `approver`-only types on `approvals` and `review_clearances` (non-`agent_service` on `payment_executions`), and `principal_id` inequalities (`approver_id <> payment.proposed_by_id`, `approver_id <> Gate A review.reviewer_id` when Gate A exists, `reviewer_id <> payment.proposed_by_id`, `reviewer_id <> approval.approver_id`, `reviewer_id <> Gate A review.reviewer_id` when `pre_execution_review` and Gate A exists, `executor_id <> payment.proposed_by_id`, `executor_id <> approval.approver_id`, `executor_id <> review.reviewer_id`).

## Consequences & Trade-Offs

### Positive
- Eliminates single-actor fraud paths across proposal, approval, review, execution, and reversal.
- Preserves [ADR 0006](0006-principal-authorization.md) principal categories (adding only the 17th permission `payments:review`).
- Enforces SoD independently at API RBAC, domain service, and PostgreSQL trigger layers.
- Produces complete multi-actor attribution across the tamper-evident audit hash chain.

### Negative / Costs
- Requires configuring multiple distinct human principal tokens in dev/test environments (at least **two** distinct `approver` identities for standard payments `A != R` and **three** distinct `approver` identities `GA`, `A`, `R` for payments requiring Gate A; **two** `operator` or `operator`+`admin` identities for `E != P`; and a separate `admin` identity for `Rev != E`).
- Increases operational workflow steps (mandatory 4-actor separation `P`, `A`, `R`, `E` on standard vendor payouts; 5-actor separation `P`, `GA`, `A`, `R`, `E` when Gate A applies; separate `Rev` for reversal).

### Mitigations
- Provide clear local setup documentation with distinct synthetic principal IDs (`agent-langgraph-1`, `op-alice`, `op-carol`, `appr-ga`, `appr-bob`, `appr-dave`, `admin-ops`, `admin-audit`) when Phase 4B is implemented.
- Confirm remaining Phase 4B+ policy item (high-value reversal dual-control threshold/workflow) before implementing high-value reversals.

## Related Documents

- [AUTHORIZATION_MODEL.md](../AUTHORIZATION_MODEL.md)
- [APPROVAL_MODEL.md](../APPROVAL_MODEL.md)
- [EXECUTION_AND_RECOVERY.md](../EXECUTION_AND_RECOVERY.md)
- [ADR 0006: Principal Categories and Route-Level Authorization](0006-principal-authorization.md)
- [ADR 0010: Signed, Payload-Bound Human Approvals](0010-signed-payload-bound-approvals.md)
