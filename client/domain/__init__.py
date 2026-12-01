"""Client models and contracts, independent of transport and persistence."""

from client.domain.context import AccountScope, AccountScopeError
from client.domain.messages import EnvelopeValidationError, MessageEnvelope

__all__ = ["AccountScope", "AccountScopeError", "EnvelopeValidationError", "MessageEnvelope"]
