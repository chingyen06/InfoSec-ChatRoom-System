class ProtocolError(ValueError):
    """Base exception for protocol-related errors."""


class EnvelopeValidationError(ProtocolError):
    """Invalid secure message envelope."""


class UnsupportedVersionError(EnvelopeValidationError):
    """Unsupported protocol or frame version."""


class InvalidMessageTypeError(EnvelopeValidationError):
    """Unsupported or invalid message type."""


class MissingFieldError(EnvelopeValidationError):
    """Required envelope field is missing."""


class UnexpectedFieldError(EnvelopeValidationError):
    """Unexpected envelope field."""


class InvalidFieldError(EnvelopeValidationError):
    """Invalid field type, format or value."""

class CanonicalEncodingError(ProtocolError):
    """Data cannot be encoded in canonical form."""


class InvalidJSONError(ProtocolError):
    """Invalid or unsupported JSON input."""


class DuplicateJSONKeyError(InvalidJSONError):
    """JSON contains duplicate object keys."""

class SessionError(ProtocolError):
    """Base exception for session management."""


class SessionStateError(SessionError):
    """Invalid session state or state transition."""


class SessionExpiredError(SessionStateError):
    """Session lifetime has expired."""


class SessionIdentityError(SessionError):
    """Invalid or mismatched session identity."""


class SessionKeyError(SessionError):
    """Invalid or unavailable session key."""


class SessionLimitError(SessionError):
    """Session message limit has been reached."""


class SessionNotFoundError(SessionError):
    """Requested session does not exist."""


class DuplicateSessionError(SessionError):
    """Session identifier is already registered."""


class ReplayRejectedError(SessionError):
    """Message sequence was rejected."""

class HandshakeError(ProtocolError):
    """Base exception for authenticated key exchange."""


class HandshakeValidationError(HandshakeError):
    """Invalid handshake message."""


class HandshakeAuthenticationError(HandshakeError):
    """Handshake signature verification failed."""


class HandshakeIdentityError(HandshakeError):
    """Handshake identity or transcript mismatch."""


class HandshakeStateError(HandshakeError):
    """Invalid handshake operation or state."""


class KeyAgreementError(HandshakeError):
    """X25519 shared secret establishment failed."""


class KeyDerivationError(HandshakeError):
    """Directional session key derivation failed."""


class ConfirmationError(HandshakeError):
    """Base exception for key confirmation."""


class ConfirmationValidationError(ConfirmationError):
    """Invalid confirmation message or key material."""


class ConfirmationAuthenticationError(ConfirmationError):
    """Key confirmation proof verification failed."""


class ConfirmationIdentityError(ConfirmationError):
    """Confirmation identity or transcript mismatch."""


class ConfirmationStateError(ConfirmationError):
    """Invalid key confirmation state."""


class SecureMessagingError(ProtocolError):
    """Base exception for secure messaging operations."""


class MessageEncryptionError(SecureMessagingError):
    """Secure message encryption or signing failed."""


class InvalidPlaintextError(SecureMessagingError):
    """Invalid plaintext type or size."""


class InvalidSigningKeyError(SecureMessagingError):
    """Invalid message signing key."""


class MessageDecryptionError(SecureMessagingError):
    """Secure message decryption failed."""


class MessageAuthenticationError(MessageDecryptionError):
    """Message signature or authentication tag is invalid."""


class InvalidVerificationKeyError(SecureMessagingError):
    """Invalid Ed25519 verification public key."""


class KeyExchangeFrameError(ProtocolError):
    """Invalid key exchange WebSocket frame."""


class KeyExchangeFrameValidationError(KeyExchangeFrameError):
    """Invalid key exchange frame structure."""


class KeyExchangeFrameIdentityError(KeyExchangeFrameError):
    """Key exchange routing identity mismatch."""


class AmbiguousSessionError(SessionError):
    """Multiple active sessions match the peer."""


class SessionManagerClosedError(SessionStateError):
    """The session manager has been closed."""