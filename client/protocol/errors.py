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