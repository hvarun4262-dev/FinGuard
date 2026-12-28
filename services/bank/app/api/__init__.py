"""HTTP API routers and exception handlers for the FinGuard Bank Service."""

from app.api.accounts import router as accounts_router
from app.api.approvals import router as approvals_router
from app.api.audit import router as audit_router
from app.api.beneficiaries import router as beneficiaries_router
from app.api.errors import register_exception_handlers
from app.api.health import router as health_router
from app.api.invoices import router as invoices_router
from app.api.ledger import router as ledger_router
from app.api.payments import router as payments_router
from app.api.transactions import router as transactions_router

__all__ = [
    "accounts_router",
    "approvals_router",
    "audit_router",
    "beneficiaries_router",
    "health_router",
    "invoices_router",
    "ledger_router",
    "payments_router",
    "register_exception_handlers",
    "transactions_router",
]
