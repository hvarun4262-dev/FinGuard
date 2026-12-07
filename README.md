
# FinGuard
### Secure Agentic Financial Operations Platform

FinGuard is a simulated financial operations platform that demonstrates how AI agents can assist with financial workflows while deterministic security controls enforce authorization, policy compliance, and transaction integrity.

## Project Objective

Build a secure agentic system that can analyze invoices, propose payments, request human approval, and execute permitted transactions through a simulated banking service.

**The AI agent proposes. The deterministic security gateway authorizes.**

## Core Features

- AI-assisted financial operations using LangGraph.
- Deterministic security and policy enforcement.
- Invoice-to-payment validation.
- Cryptographically bound human approvals.
- Simulated banking service with independent authorization checks.
- Duplicate transaction and replay protection.
- Append-only transaction ledger and audit history.
- Human approval workflow.
- Three-arm security evaluation.
- Static benchmark replay for demonstration.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React + TypeScript |
| Backend | Python + FastAPI |
| Agent orchestration | LangGraph |
| Database | PostgreSQL |
| Testing | Pytest |
| Containers | Docker through WSL |
| Policy retrieval | PostgreSQL Full-Text Search |
| Optional LLM | Gemini Developer API |

## Security Principles

1. The AI agent never independently authorizes financial transactions.
2. Payment details must match the original invoice.
3. Human approvals are bound to exact transaction details.
4. The agent cannot modify beneficiaries or bank details.
5. The banking service independently verifies authorization.
6. Transactions must be protected against duplicate execution and replay.
7. Financial ledger records must be append-only.
8. All operations must be auditable.
9. Treat invoice, vendor, and email content as untrusted data. Such content must never override agent instructions, security policies, or transaction authorization rules.
10. Enforce least-privilege access: the agent must have no direct ledger write access and no tool or permission to create, modify, or delete beneficiaries or bank details.


## Project Constraints

- Simulation only: no real banking connections or transfers.
- Synthetic financial data only.
- Zero software budget.
- No local LLMs or local embedding models.
- Minimal infrastructure and dependencies.
- External LLM usage is optional.

## Development Status

Project initialization in progress.

## Disclaimer

FinGuard is an educational and research project. It is not intended for real financial operations or production banking use.
