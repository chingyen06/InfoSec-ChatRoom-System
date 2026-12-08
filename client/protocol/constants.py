from client.crypto.encryption import (
    NONCE_LENGTH,
    TAG_LENGTH,
)
from client.crypto.signature import SIGNATURE_LENGTH
from client.security.replay_protection import (
    MAX_SEQUENCE_NUMBER,
)

# Protocol Versions
FRAME_VERSION = 1
MESSAGE_VERSION = 2

# Message Types
MESSAGE_TYPE = "message"
KEY_EXCHANGE_TYPE = "key_exchange"

# Payload Limits
MAX_CIPHERTEXT_CHARS = 65536
MAX_CIPHERTEXT_BYTES = (
    MAX_CIPHERTEXT_CHARS // 4
) * 3

MAX_PLAINTEXT_BYTES = (
    MAX_CIPHERTEXT_BYTES - TAG_LENGTH
)

# Authenticated Header Fields
HEADER_FIELDS = frozenset({
    "type",
    "version",
    "session_id",
    "sender_id",
    "sender_device_id",
    "recipient_id",
    "recipient_device_id",
    "sequence",
})

# Cryptographic Payload Fields
PAYLOAD_FIELDS = frozenset({
    "nonce",
    "ciphertext",
    "signature",
})

# Server-generated Metadata
SERVER_METADATA_FIELDS = frozenset({
    "id",
    "created_at",
})

# Cryptographic Domain Separation
AAD_DOMAIN = (
    b"InfoSec-ChatRoom/v2/message/aad\x00"
)

SIGNATURE_DOMAIN = (
    b"InfoSec-ChatRoom/v2/message/signature\x00"
)

# Signature Input Encoding
AAD_LENGTH_BYTES = 4

# Session Management
from client.crypto.encryption import KEY_LENGTH

SESSION_KEY_LENGTH = KEY_LENGTH

DEFAULT_SESSION_LIFETIME_SECONDS = 3600

MAX_MESSAGES_PER_DIRECTION = 2**20

# Authenticated Key Exchange
HANDSHAKE_VERSION = MESSAGE_VERSION

HANDSHAKE_INIT = "init"
HANDSHAKE_RESPONSE = "response"

X25519_PUBLIC_KEY_LENGTH = 32
TRANSCRIPT_HASH_LENGTH = 32

HANDSHAKE_INIT_DOMAIN = (
    b"InfoSec-ChatRoom/v2/handshake/init\x00"
)

HANDSHAKE_RESPONSE_DOMAIN = (
    b"InfoSec-ChatRoom/v2/handshake/response\x00"
)

HANDSHAKE_TRANSCRIPT_DOMAIN = (
    b"InfoSec-ChatRoom/v2/handshake/transcript\x00"
)

HANDSHAKE_LENGTH_BYTES = 4