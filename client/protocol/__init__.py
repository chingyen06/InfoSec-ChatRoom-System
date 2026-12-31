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

    HandshakeError,
    HandshakeValidationError,
    HandshakeAuthenticationError,
    HandshakeIdentityError,
    HandshakeStateError,
    KeyAgreementError,

    KeyDerivationError,

    ConfirmationError,
    ConfirmationValidationError,
    ConfirmationAuthenticationError,
    ConfirmationIdentityError,
    ConfirmationStateError,

    SecureMessagingError,
    MessageEncryptionError,
    InvalidPlaintextError,
    InvalidSigningKeyError,
    MessageDecryptionError,
    MessageAuthenticationError,
    InvalidVerificationKeyError,

    KeyExchangeFrameError,
    KeyExchangeFrameValidationError,
    KeyExchangeFrameIdentityError,

    AmbiguousSessionError,
    SessionManagerClosedError,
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

from .handshake import (
    HandshakeMessage,
    HandshakeResult,
    InitiatorHandshake,
    respond_to_handshake,

    build_handshake_signature_input,
    sign_handshake_message,
    verify_handshake_message,
    validate_handshake_identity,
    compute_transcript_hash,
)

from .session_keys import (
    DirectionalSessionKeys,

    derive_directional_session_keys,
    install_directional_session_keys,
    establish_session_keys,
)

from .confirmation import (
    ConfirmationMessage,
    KeyConfirmationController,

    build_confirmation_input,
    generate_confirmation_proof,
    verify_confirmation_proof,
)

from .secure_messaging import (
    encrypt_secure_message,
    build_secure_send_frame,

    decrypt_secure_message,
    decrypt_secure_receive_frame,
)

from .handshake_frames import (
    build_key_exchange_send_frame,
    parse_key_exchange_receive_frame,
)

from .session_manager import (
    SessionManager,
    SessionInfo,
)

from .handshake_orchestrator import (
    HandshakeOrchestrator,
    HandshakeAction,
)

from .frame_dispatcher import (
    ErrorReference,
    FrameDispatcher,
    TransportNotice,
    UnverifiedMessage,
    TrustedKeyResolver,
)

from .messaging_adapter import (
    MessagingAdapter,
    AuthenticatedMessage,
    SenderEcho,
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

    "HandshakeMessage",
    "HandshakeResult",
    "InitiatorHandshake",
    "respond_to_handshake",

    "build_handshake_signature_input",
    "sign_handshake_message",
    "verify_handshake_message",
    "validate_handshake_identity",
    "compute_transcript_hash",

    "HandshakeError",
    "HandshakeValidationError",
    "HandshakeAuthenticationError",
    "HandshakeIdentityError",
    "HandshakeStateError",
    "KeyAgreementError",

    "DirectionalSessionKeys",

    "derive_directional_session_keys",
    "install_directional_session_keys",
    "establish_session_keys",

    "KeyDerivationError",

    "ConfirmationMessage",
    "KeyConfirmationController",

    "build_confirmation_input",
    "generate_confirmation_proof",
    "verify_confirmation_proof",

    "ConfirmationError",
    "ConfirmationValidationError",
    "ConfirmationAuthenticationError",
    "ConfirmationIdentityError",
    "ConfirmationStateError",

    "encrypt_secure_message",
    "build_secure_send_frame",

    "SecureMessagingError",
    "MessageEncryptionError",
    "InvalidPlaintextError",
    "InvalidSigningKeyError",
    "decrypt_secure_message",
    "decrypt_secure_receive_frame",
    "MessageDecryptionError",
    "MessageAuthenticationError",
    "InvalidVerificationKeyError",

    "build_key_exchange_send_frame",
    "parse_key_exchange_receive_frame",

    "KeyExchangeFrameError",
    "KeyExchangeFrameValidationError",
    "KeyExchangeFrameIdentityError",

    "SessionManager",
    "SessionInfo",

    "AmbiguousSessionError",
    "SessionManagerClosedError",

    "HandshakeOrchestrator",
    "HandshakeAction",

    "MessagingAdapter",
    "AuthenticatedMessage",
    "SenderEcho",

    "FrameDispatcher",
    "ErrorReference",
    "TransportNotice",
    "UnverifiedMessage",
    "TrustedKeyResolver",
]