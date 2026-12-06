
# FinGuard - Project Instructions

## 1. Project Objective
Build FinGuard, a Secure Agentic Financial Operations Platform.

This is a simulated financial institution.
- Never connect to real banks.
- Never execute real financial transfers.
- Never use real customer financial data.
- Use synthetic accounts, beneficiaries, invoices, and transactions only.

## 2. Technology Stack
- Frontend: React + TypeScript
- Backend: Python + FastAPI
- Agent orchestration: LangGraph
- Database: PostgreSQL
- Testing: Pytest
- Containers: Docker through WSL
- Policy retrieval: PostgreSQL Full-Text Search
- Optional LLM: Gemini Developer API

Do not introduce another technology without discussing it with me first.

## 3. Project Constraints
- Zero software budget. No paid services.
- My laptop has limited RAM.
- Do not introduce local LLMs or local embedding models.
- Avoid unnecessary dependencies and infrastructure.
- Gemini API usage must be optional and handle rate limits, outages, and failures.
- Provide a mock LLM option for deterministic testing.
- Do not assume free API access is unlimited.

## 4. Security Architecture
- The AI agent proposes financial actions.
- A deterministic security gateway decides whether actions are permitted.
- Validate payee, amount, and currency against the original invoice.
- Cryptographically bind human approvals to exact transaction details.
- The banking service must independently verify approval authorization.
- Enforce least-privilege database access.
- The agent must not modify beneficiaries or bank details.
- Keep the banking service separate from the agent.
- Prevent duplicate transactions and replay attacks.
- Maintain an auditable transaction history.
- Ledger entries must be append-only.
- Never allow the LLM or RAG system to authorize financial actions.

## 5. Evaluation Requirements
- Compare three evaluation arms:
  1. No security guard.
  2. LLM-judge guard.
  3. Deterministic security gateway.
- The LLM-judge is an experimental comparison, never the production authorization authority.
- Distinguish unsafe attempts from unsafe payments actually permitted or executed.
- Use repeated trials for nondeterministic agent scenarios.
- Include deterministic security tests and agent-in-the-loop tests.
- Use a mock LLM for free and repeatable CI testing.
- Do not claim evaluation results without actually running the tests.

## 6. Development Workflow
1. Explain the concept before implementation.
2. Inspect existing files before changing anything.
3. Implement only the task I explicitly assign.
4. Keep changes small and focused.
5. Do not rewrite unrelated files.
6. Explain every important file changed.
7. Provide complete files when implementation is requested.
8. Run relevant tests and report actual results.
9. Ask before installing dependencies.
10. Ask before changing the architecture.
11. Do not move to the next phase until the current phase works.

## 7. GitHub Rules
- Never execute Git commands.
- Never stage, commit, push, pull, reset, or alter Git history.
- I manage all Git operations myself through VS Code Source Control.

## 8. Teaching Style
- I am learning while building FinGuard.
- Explain why a feature is needed and how it works.
- Explain important code and design decisions.
- Do not generate large amounts of code without explanation.
- Break work into small tasks.
- Tell me how to run and test each change.

## 9. Scope Control
- Do not add features outside the current task.
- Do not introduce unnecessary microservices or infrastructure.
- Keep the initial dashboard limited to:
  - Agent run and human approvals.
  - Ledger explorer.
  - Evaluation dashboard.
- Implement policy RAG after the core security system.
- Keep a static replay mode that can work without a backend or LLM.

## 10. Important Working Rule
Before implementing a task:
- Explain what will be changed.
- Identify the files involved.
- State any dependencies required.
- Wait for my approval if the task requires a new dependency or architecture change.

Never assume permission to implement the next phase.
