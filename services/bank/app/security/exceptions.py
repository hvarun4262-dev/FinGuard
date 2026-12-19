"""Domain exceptions for the FinGuard Deterministic Security Gateway."""

from app.exceptions import ValidationDomainError


class SecurityGatewayError(ValidationDomainError):
    """Base domain error for Security Gateway boundary failures."""


class GatewayRequestValidationError(SecurityGatewayError):
    """Raised when a GatewayRequest violates structural or input invariants."""


class SecurityContextValidationError(SecurityGatewayError):
    """Raised when trusted SecurityContext fails structural validation."""


class PolicyIntegrationError(SecurityGatewayError):
    """Raised when Policy Engine invocation or result verification fails."""
