from .envelope import (
    AuthenticatedHeader,
    SecureMessageEnvelope,
)

from .canonical import (
    canonical_json_bytes,
    strict_json_loads,
    canonical_header_bytes,
    canonical_envelope_bytes,
    parse_envelope_json,
    parse_receive_frame_json,
)

from .errors import (
    ProtocolError,
    EnvelopeValidationError,
    UnsupportedVersionError,
    InvalidMessageTypeError,
    MissingFieldError,
    UnexpectedFieldError,
    InvalidFieldError,

    CanonicalEncodingError,
    InvalidJSONError,
    DuplicateJSONKeyError,

    SessionError,
    SessionStateError,
    SessionExpiredError,
    SessionIdentityError,
    SessionKeyError,
    SessionLimitError,
    SessionNotFoundError,
    DuplicateSessionError,
    ReplayRejectedError,
)

from .aad import build_aad

from .signing import (
    build_signature_input,
    build_envelope_signature_input,
)

from .session import (
    SessionRole,
    SessionState,
    SessionIdentity,
    SecureSession,
    SessionRegistry,
)

__all__ = [
    "AuthenticatedHeader",
    "SecureMessageEnvelope",
    
    "build_aad",
    "build_signature_input",
    "build_envelope_signature_input",

    "canonical_json_bytes",
    "strict_json_loads",
    "canonical_header_bytes",
    "canonical_envelope_bytes",
    "parse_envelope_json",
    "parse_receive_frame_json",

    "ProtocolError",
    "EnvelopeValidationError",
    "UnsupportedVersionError",
    "InvalidMessageTypeError",
    "MissingFieldError",
    "UnexpectedFieldError",
    "InvalidFieldError",

    "CanonicalEncodingError",
    "InvalidJSONError",
    "DuplicateJSONKeyError",

    "SessionRole",
    "SessionState",
    "SessionIdentity",
    "SecureSession",
    "SessionRegistry",

    "SessionError",
    "SessionStateError",
    "SessionExpiredError",
    "SessionIdentityError",
    "SessionKeyError",
    "SessionLimitError",
    "SessionNotFoundError",
    "DuplicateSessionError",
    "ReplayRejectedError",
]